"""R1-WP19a 回归：Compose/K8s 最小凭据隔离、停机宽限与 verify 脚本默认失败门禁。"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

_REPO_ROOT = Path(__file__).resolve().parents[1]
_FORBIDDEN_SECRET_ENV_KEYS = (
    "APIPILOT_SECRET_KEY",
    "APIPILOT_ENCRYPTION_KEY",
    "INITIAL_ADMIN_PASSWORD",
    "OIDC_CLIENT_SECRET",
    "METRICS_AUTH_TOKEN",
    "LLM_API_KEY",
    "REDIS_URL",
)
_MIGRATE_CONFIG_KEYS = {
    "APP_ENV",
    "DB_CONNECT_TIMEOUT_SECONDS",
    "DB_STATEMENT_TIMEOUT_MS",
    "DB_IDLE_IN_TRANSACTION_TIMEOUT_MS",
}
_BACKUP_CONFIG_KEYS = {
    "APP_ENV",
    "BACKUPS_DIR",
    "CASES_DIR",
    "BACKUP_KEEP_COUNT",
    "BACKUP_STORAGE_SHARED",
    "DB_CONNECT_TIMEOUT_SECONDS",
    "DB_STATEMENT_TIMEOUT_MS",
    "DB_IDLE_IN_TRANSACTION_TIMEOUT_MS",
}


def _duration_seconds(value: str) -> int:
    match = re.fullmatch(r"(\d+)([smh])", str(value).strip())
    assert match, f"Unsupported duration format: {value!r}"
    multiplier = {"s": 1, "m": 60, "h": 3600}[match.group(2)]
    return int(match.group(1)) * multiplier


def test_compose_minimal_credentials_and_stop_grace_periods() -> None:
    compose = yaml.safe_load((_REPO_ROOT / "docker-compose.yml").read_text("utf-8"))
    services = compose["services"]

    postgres = services["postgres"]
    assert not postgres.get("env_file")
    assert set((postgres.get("environment") or {}).keys()) == {
        "POSTGRES_USER",
        "POSTGRES_PASSWORD",
        "POSTGRES_DB",
    }
    redis = services["redis"]
    assert not redis.get("env_file")
    assert set((redis.get("environment") or {}).keys()) == {"REDIS_PASSWORD"}

    for svc_name in ("migrate", "api", "worker"):
        assert ".env.production" in (services[svc_name].get("env_file") or [])
        env_map = services[svc_name].get("environment") or {}
        for forbidden_key in ("DATABASE_URL", "REDIS_URL", "DB_POOL_SIZE", "DB_MAX_OVERFLOW"):
            assert forbidden_key not in env_map, f"{svc_name}.environment 覆盖了 {forbidden_key}"

    assert _duration_seconds(services["api"]["stop_grace_period"]) >= 90
    assert _duration_seconds(services["worker"]["stop_grace_period"]) >= 60
    assert _duration_seconds(services["postgres"]["stop_grace_period"]) > 0
    assert _duration_seconds(services["redis"]["stop_grace_period"]) > 0

    # 守护既有健康检查与 Redis 防驱逐/免明文密码参数约定
    pg_healthcheck = " ".join(postgres["healthcheck"]["test"])
    assert "$${POSTGRES_USER:-apipilot}" in pg_healthcheck
    assert "--maxmemory-policy noeviction" in " ".join(redis["command"])
    redis_healthcheck = " ".join(redis["healthcheck"]["test"])
    assert "REDISCLI_AUTH" in redis_healthcheck
    assert " -a " not in f" {redis_healthcheck} "


def _load_pod_spec_and_container(path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    docs = [
        doc
        for doc in yaml.safe_load_all(path.read_text("utf-8"))
        if isinstance(doc, dict)
    ]
    workload = next(doc for doc in docs if doc.get("kind") in {"Job", "CronJob"})
    if workload["kind"] == "Job":
        pod_spec = workload["spec"]["template"]["spec"]
    else:
        pod_spec = workload["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    return pod_spec, pod_spec["containers"][0]


def _assert_minimal_k8s_env(path: Path, expected_config_keys: set[str]) -> None:
    raw_text = path.read_text("utf-8")
    for forbidden_key in _FORBIDDEN_SECRET_ENV_KEYS:
        assert forbidden_key not in raw_text, f"{path.name} 出现禁止注入的 {forbidden_key}"

    pod_spec, container = _load_pod_spec_and_container(path)
    assert pod_spec["automountServiceAccountToken"] is False
    assert "envFrom" not in container

    env_entries = container.get("env") or []
    env_by_name = {entry["name"]: entry for entry in env_entries}
    assert set(env_by_name) == {"DATABASE_URL"} | expected_config_keys

    db_source = env_by_name["DATABASE_URL"].get("valueFrom", {})
    assert set(db_source) == {"secretKeyRef"}
    assert db_source["secretKeyRef"] == {
        "name": "apipilot-secrets",
        "key": "DATABASE_URL",
    }

    for key in expected_config_keys:
        value_from = env_by_name[key].get("valueFrom", {})
        assert set(value_from) == {"configMapKeyRef"}
        assert value_from["configMapKeyRef"] == {
            "name": "apipilot-config",
            "key": key,
        }


def test_k8s_migrate_and_backup_jobs_inject_minimal_credentials() -> None:
    _assert_minimal_k8s_env(
        _REPO_ROOT / "deploy" / "k8s" / "migrate-job.yaml",
        _MIGRATE_CONFIG_KEYS,
    )
    _assert_minimal_k8s_env(
        _REPO_ROOT / "deploy" / "k8s" / "backup-cronjob.example.yaml",
        _BACKUP_CONFIG_KEYS,
    )


def _make_verify_temp_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    scripts_dir = repo / "scripts"
    scripts_dir.mkdir(parents=True)
    shutil.copy2(_REPO_ROOT / "scripts" / "verify.ps1", scripts_dir / "verify.ps1")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    if os.name == "nt":
        for name in ("uv", "npm"):
            (bin_dir / f"{name}.cmd").write_bytes(b"@exit /b 0\r\n")
    else:
        for name in ("uv", "npm"):
            stub = bin_dir / name
            stub.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            stub.chmod(0o755)
    return repo, bin_dir


def _run_verify_ps1(
    ps_exe: str,
    script: Path,
    cwd: Path,
    bin_dir: Path,
    *args: str,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    command = [ps_exe, "-NoProfile"]
    if os.name == "nt":
        command.extend(["-ExecutionPolicy", "Bypass"])
    command.extend(["-File", str(script), *args])
    return subprocess.run(
        command,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )


def test_verify_ps1_requires_frontend_or_explicit_skip(tmp_path: Path) -> None:
    text = (_REPO_ROOT / "scripts" / "verify.ps1").read_text("utf-8")
    assert "[switch]$SkipFrontend" in text
    assert "==> [4/4] Frontend checks skipped explicitly via -SkipFrontend." in text
    assert (
        "ERROR: frontend/node_modules not found. Install dependencies "
        "(cd frontend && npm ci) or pass -SkipFrontend explicitly."
    ) in text
    assert "==> Backend checks passed (frontend skipped via -SkipFrontend)." in text
    assert (
        "    if ($SkipFrontend) {\n"
        '        Write-Host "==> Backend checks passed (frontend skipped via -SkipFrontend)."'
        " -ForegroundColor Yellow\n"
        "    } else {\n"
        '        Write-Host "==> All checks passed!" -ForegroundColor Green\n'
        "    }"
    ) in text
    assert "exit 1" in text

    ps_exe = shutil.which("powershell") or shutil.which("pwsh")
    if ps_exe is None:
        pytest.skip("PowerShell is not available for runtime verification")

    repo, bin_dir = _make_verify_temp_repo(tmp_path)
    script = repo / "scripts" / "verify.ps1"

    missing = _run_verify_ps1(ps_exe, script, repo, bin_dir)
    missing_output = missing.stdout + missing.stderr
    assert missing.returncode == 1, missing_output
    assert "frontend/node_modules not found" in missing_output
    assert "All checks passed!" not in missing_output

    skipped = _run_verify_ps1(ps_exe, script, repo, bin_dir, "-SkipFrontend")
    skipped_output = skipped.stdout + skipped.stderr
    assert skipped.returncode == 0, skipped_output
    assert "Backend checks passed (frontend skipped via -SkipFrontend)." in skipped_output
    assert "All checks passed!" not in skipped_output

    (repo / "frontend" / "node_modules").mkdir(parents=True)
    normal = _run_verify_ps1(ps_exe, script, repo, bin_dir)
    normal_output = normal.stdout + normal.stderr
    assert normal.returncode == 0, normal_output
    assert "All checks passed!" in normal_output


def _run_verify_sh(
    bash_exe: str,
    script: Path,
    cwd: Path,
    bin_dir: Path,
    *args: str,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    return subprocess.run(
        [bash_exe, str(script), *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )


def test_verify_sh_explicit_skip_and_missing_node_modules_gate(tmp_path: Path) -> None:
    script = _REPO_ROOT / "scripts" / "verify.sh"
    raw = script.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    assert b"\r\n" not in raw
    text = raw.decode("utf-8")
    assert 'export LLM_MODE="mock"' in text
    assert "--skip-frontend" in text
    assert "SKIP_FRONTEND" in text
    assert "Usage: bash scripts/verify.sh [--fast] [--skip-frontend]" in text
    assert "==> [4/4] Frontend checks skipped explicitly via --skip-frontend." in text
    assert "==> Backend checks passed (frontend skipped via --skip-frontend)." in text
    assert (
        "ERROR: frontend/node_modules not found. Install dependencies "
        "(cd frontend && npm ci) or pass --skip-frontend explicitly."
    ) in text
    assert (
        'if [[ "$SKIP_FRONTEND" -eq 1 ]]; then\n'
        '  echo "==> Backend checks passed (frontend skipped via --skip-frontend)."\n'
        "else\n"
        '  echo "==> All checks passed!"\n'
        "fi"
    ) in text

    gate_match = re.search(
        r'if \[\[ "\$SKIP_FRONTEND" -eq 1 \]\]; then\n'
        r".*?"
        r'elif \[\[ -d "frontend/node_modules" \]\]; then\n'
        r".*?"
        r"else\n"
        r'  echo "ERROR: frontend/node_modules not found\.[^\n]*'
        r'pass --skip-frontend explicitly\." >&2\n'
        r"  exit 1\n"
        r"fi",
        text,
        re.DOTALL,
    )
    assert gate_match, "verify.sh 缺少缺省失败门禁分支"

    bash_exe = shutil.which("bash")
    if os.name == "nt" or bash_exe is None:
        return

    repo = tmp_path / "repo"
    scripts_dir = repo / "scripts"
    scripts_dir.mkdir(parents=True)
    copied = scripts_dir / "verify.sh"
    copied.write_bytes(raw)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("uv", "npm"):
        stub = bin_dir / name
        stub.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        stub.chmod(0o755)

    missing = _run_verify_sh(bash_exe, copied, repo, bin_dir)
    missing_output = missing.stdout + missing.stderr
    assert missing.returncode == 1, missing_output
    assert "frontend/node_modules not found" in missing_output
    assert "All checks passed!" not in missing_output

    skipped = _run_verify_sh(bash_exe, copied, repo, bin_dir, "--skip-frontend")
    skipped_output = skipped.stdout + skipped.stderr
    assert skipped.returncode == 0, skipped_output
    assert "Backend checks passed (frontend skipped via --skip-frontend)." in skipped_output
    assert "All checks passed!" not in skipped_output

    (repo / "frontend" / "node_modules").mkdir(parents=True)
    normal = _run_verify_sh(bash_exe, copied, repo, bin_dir)
    normal_output = normal.stdout + normal.stderr
    assert normal.returncode == 0, normal_output
    assert "All checks passed!" in normal_output
