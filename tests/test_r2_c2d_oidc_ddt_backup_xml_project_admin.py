"""R2-C2d P2 回归：OIDC single-flight、CSV 限长、备份配额与版本守卫、XML 非 BMP、末位管理员。"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from helpers import init_isolated_db, make_test_settings, override_app_env

from api_pilot.core.config import Settings
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION
from api_pilot.main import app
from api_pilot.models import Project, ProjectMember, User
from api_pilot.services import maintenance_service, oidc_service
from api_pilot.services.auth_service import create_access_token, hash_password
from api_pilot.services.maintenance_service import (
    create_online_backup,
    restore_from_backup,
    restore_logical_snapshot_backup,
    verify_backup_archive,
)
from api_pilot.services.report_exporter import _sanitize_xml_text
from api_pilot.services.tabular_ddt import TabularDdtError, parse_tabular_ddt_bytes


def _write_tar(path: Path, entries: list[tuple[str, bytes]]) -> Path:
    with tarfile.open(path, "w:gz") as tar:
        for name, data in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


def _build_logical_archive(
    path: Path,
    schema_version: str | None,
    snapshot_obj: dict[str, Any] | None = None,
) -> Path:
    snapshot_obj = snapshot_obj or {"format": "logical_snapshot", "tables": {}}
    snapshot_bytes = json.dumps(snapshot_obj, ensure_ascii=False).encode("utf-8")
    manifest: dict[str, Any] = {
        "backup_format": "logical_snapshot",
        "db_sha256": hashlib.sha256(snapshot_bytes).hexdigest(),
    }
    if schema_version is not None:
        manifest["schema_version"] = schema_version
    manifest_bytes = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
    return _write_tar(
        path,
        [
            ("logical_snapshot.json", snapshot_bytes),
            ("manifest.json", manifest_bytes),
        ],
    )


@pytest.mark.asyncio
async def test_p2_069_oidc_jwks_single_flight_and_failure_cooldown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    oidc_service.clear_oidc_caches()
    settings = Settings(
        oidc_enabled=True,
        oidc_discovery_url="https://idp.example.com/.well-known/openid-configuration",
        oidc_client_id="r2-c2d-client",
        oidc_redirect_uri="https://app.example.com/api/v1/auth/oidc/callback",
    )
    jwks_uri = "https://idp.example.com/oauth2/jwks"
    calls: list[str] = []
    state: dict[str, Any] = {"fail": False, "kid": "key-v1"}

    async def _handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        await asyncio.sleep(0.05)
        if state["fail"]:
            return httpx.Response(500, json={"error": "idp unavailable"})
        return httpx.Response(200, json={"keys": [{"kid": state["kid"], "kty": "RSA"}]})

    transport = httpx.MockTransport(_handler)
    monkeypatch.setattr(
        oidc_service,
        "_build_oidc_http_client",
        lambda *_args, **_kwargs: httpx.AsyncClient(transport=transport),
    )

    initial = await oidc_service._fetch_oidc_jwks_keys(jwks_uri, settings)
    assert [item["kid"] for item in initial] == ["key-v1"]
    assert len(calls) == 1

    state["kid"] = "key-v2"
    refreshed = await asyncio.gather(
        *[
            oidc_service._fetch_oidc_jwks_keys(jwks_uri, settings, force_refresh=True)
            for _ in range(5)
        ]
    )
    assert len(calls) == 2
    assert all(keys[0]["kid"] == "key-v2" for keys in refreshed)

    oidc_service.clear_oidc_caches()
    calls.clear()
    state["kid"] = "key-v3"
    state["fail"] = False
    cached = await oidc_service._fetch_oidc_jwks_keys(jwks_uri, settings)
    assert cached[0]["kid"] == "key-v3"
    assert len(calls) == 1

    state["fail"] = True
    with pytest.raises(oidc_service.OIDCAuthError, match="HTTP 500"):
        await oidc_service._fetch_oidc_jwks_keys(jwks_uri, settings, force_refresh=True)
    assert len(calls) == 2
    cooldown_cached = await oidc_service._fetch_oidc_jwks_keys(
        jwks_uri,
        settings,
        force_refresh=True,
    )
    assert cooldown_cached[0]["kid"] == "key-v3"
    assert len(calls) == 2


def test_p2_072_csv_streaming_bounds_and_yaml_limits() -> None:
    huge_field = "a" * 200_000
    raw_huge = f"name,value\nx,{huge_field}\n".encode()
    with pytest.raises(TabularDdtError):
        parse_tabular_ddt_bytes(raw_huge, "huge.csv")

    many_rows = "name,value\n" + "".join(f"r{i},v{i}\n" for i in range(2100))
    with pytest.raises(TabularDdtError, match="CSV 数据行数"):
        parse_tabular_ddt_bytes(many_rows.encode(), "many.csv")

    over_cell = "b" * 33_000
    raw_cell = f"name,value\nx,{over_cell}\n".encode()
    with pytest.raises(TabularDdtError):
        parse_tabular_ddt_bytes(raw_cell, "cell.csv")

    wide_header = ",".join(f"c{i}" for i in range(201))
    wide_row = ",".join("v" for _ in range(201))
    raw_wide = f"{wide_header}\n{wide_row}\n".encode()
    with pytest.raises(TabularDdtError, match="列数"):
        parse_tabular_ddt_bytes(raw_wide, "wide.csv")

    yaml_too_long = ("- " + "x" * 2048 + "\n") * 2100
    with pytest.raises(TabularDdtError, match="YAML 文本长度"):
        parse_tabular_ddt_bytes(yaml_too_long.encode(), "huge.yaml")

    yaml_many_lines = "- a\n" * 50_001
    with pytest.raises(TabularDdtError, match="YAML 行数"):
        parse_tabular_ddt_bytes(yaml_many_lines.encode(), "lines.yaml")


def test_p2_073_backup_tar_quotas_size_caps_and_streaming_hash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = make_test_settings(tmp_path, "r2_c2d_backup.db")
    engine, _factory = init_isolated_db(settings, with_admin=True)
    try:
        record = create_online_backup(settings=settings)
        archive_path = Path(settings.backups_dir) / record.filename

        def _forbid_read_bytes(self_path: Path) -> bytes:
            raise AssertionError(f"Path.read_bytes forbidden: {self_path}")

        with monkeypatch.context() as mp:
            mp.setattr(Path, "read_bytes", _forbid_read_bytes)
            verified = verify_backup_archive(archive_path)
        assert verified["ok"] is True
        assert verified["integrity_check"] == "ok"
    finally:
        engine.dispose()

    many_tar = _write_tar(
        tmp_path / "many.tar.gz",
        [("manifest.json", b"{}"), ("api_pilot.db", b""), ("extra.txt", b"")],
    )
    with monkeypatch.context() as mp:
        mp.setattr(maintenance_service, "MAX_BACKUP_TAR_MEMBERS", 2)
        with pytest.raises(ValueError, match="too many entries"):
            verify_backup_archive(many_tar)

    big_tar = _write_tar(
        tmp_path / "big.tar.gz",
        [("manifest.json", b"{}"), ("logical_snapshot.json", b"x" * 64)],
    )
    with monkeypatch.context() as mp:
        mp.setattr(maintenance_service, "MAX_BACKUP_SINGLE_FILE_BYTES", 16)
        with pytest.raises(ValueError, match="single-file size limit"):
            verify_backup_archive(big_tar)
    with monkeypatch.context() as mp:
        mp.setattr(maintenance_service, "MAX_BACKUP_TOTAL_EXTRACTED_BYTES", 20)
        with pytest.raises(ValueError, match="extracted size"):
            verify_backup_archive(big_tar)

    oversized_manifest = _write_tar(
        tmp_path / "big_manifest.tar.gz",
        [
            (
                "manifest.json",
                b'{"backup_format":"logical_snapshot","pad":"' + b"x" * 64 + b'"}',
            ),
            ("logical_snapshot.json", b"{}"),
        ],
    )
    with monkeypatch.context() as mp:
        mp.setattr(maintenance_service, "MAX_BACKUP_MANIFEST_BYTES", 32)
        with pytest.raises(ValueError, match="manifest.json exceeds size limit"):
            verify_backup_archive(oversized_manifest)

    oversized_snapshot = _write_tar(
        tmp_path / "big_snapshot.tar.gz",
        [
            ("manifest.json", b'{"backup_format":"logical_snapshot"}'),
            ("logical_snapshot.json", b'{"tables": {}}'),
        ],
    )
    with monkeypatch.context() as mp:
        mp.setattr(maintenance_service, "MAX_BACKUP_LOGICAL_SNAPSHOT_BYTES", 8)
        with pytest.raises(ValueError, match="logical_snapshot.json exceeds size limit"):
            verify_backup_archive(oversized_snapshot)


def test_p2_073_backup_schema_version_guard(tmp_path: Path) -> None:
    settings = make_test_settings(tmp_path, "r2_c2d_schema.db")
    engine, factory = init_isolated_db(settings, with_admin=True)
    try:
        next_version = f"V{int(HEAD_MIGRATION_VERSION[1:]) + 1:03d}"
        future_archive = _build_logical_archive(tmp_path / "future.tar.gz", next_version)
        verified = verify_backup_archive(future_archive)
        assert verified["ok"] is True
        assert verified["schema_version"] == next_version

        with factory() as db:
            with pytest.raises(ValueError, match="schema_version"):
                restore_logical_snapshot_backup(
                    db,
                    future_archive,
                    dry_run=True,
                    settings=settings,
                )
            with pytest.raises(ValueError, match="schema_version"):
                restore_from_backup(
                    future_archive,
                    database_url=settings.database_url,
                    dry_run=True,
                    settings=settings,
                )
            allowed = restore_logical_snapshot_backup(
                db,
                future_archive,
                dry_run=True,
                allow_schema_mismatch=True,
                settings=settings,
            )
            assert allowed["dry_run"] is True
            assert allowed["restored"] is False
            allowed_from = restore_from_backup(
                future_archive,
                database_url=settings.database_url,
                dry_run=True,
                allow_schema_mismatch=True,
                settings=settings,
            )
            assert allowed_from["dry_run"] is True
    finally:
        engine.dispose()


def test_p2_074_sanitize_xml_text_keeps_non_bmp_characters() -> None:
    cleaned = _sanitize_xml_text("用例🚀𠀀\x00\x0b\x0c\x1f\ufffe\uffff非法")
    assert cleaned == "用例🚀𠀀非法"
    assert "\x00" not in cleaned
    assert "\ufffe" not in cleaned


def test_p2_140_last_active_project_admin_protection(tmp_path: Path) -> None:
    settings = make_test_settings(
        tmp_path,
        "r2_c2d_admin.db",
        {
            "auth_enabled": True,
            "apipilot_secret_key": "r2-c2d-jwt-signing-secret-key-at-least-32-bytes",
            "apipilot_encryption_key": "r2-c2d-aes-encryption-secret-key-at-least-32-bytes",
            "allow_private_network_urls": True,
        },
    )
    engine, factory = init_isolated_db(settings, with_admin=False)
    try:
        with factory() as db:
            alice = User(
                username="r2_alice",
                email="alice@r2.local",
                password_hash=hash_password("AlicePass123!"),
                is_superadmin=False,
                is_active=True,
            )
            bob = User(
                username="r2_bob",
                email="bob@r2.local",
                password_hash=hash_password("BobPass123!"),
                is_superadmin=False,
                is_active=True,
            )
            db.add_all([alice, bob])
            db.flush()
            project = Project(name="R2 Last Admin Guard Project")
            db.add(project)
            db.flush()
            db.add(
                ProjectMember(project_id=project.id, user_id=alice.id, role="admin")
            )
            db.commit()
            alice_id = alice.id
            bob_id = bob.id
            project_id = project.id
            alice_token, _ = create_access_token(alice, settings=settings)
            bob_token, _ = create_access_token(bob, settings=settings)

        alice_hdr = {"Authorization": f"Bearer {alice_token}"}
        bob_hdr = {"Authorization": f"Bearer {bob_token}"}
        with override_app_env(settings, factory):
            client = TestClient(app)
            denied_upsert = client.post(
                f"/api/v1/projects/{project_id}/members",
                headers=alice_hdr,
                json={"user_id": alice_id, "role": "viewer"},
            )
            assert denied_upsert.status_code == 400
            assert "last active project admin" in denied_upsert.json()["detail"]

            denied_update = client.put(
                f"/api/v1/projects/{project_id}/members/{alice_id}",
                headers=alice_hdr,
                json={"role": "viewer"},
            )
            assert denied_update.status_code == 400
            assert "last active project admin" in denied_update.json()["detail"]

            denied_remove = client.delete(
                f"/api/v1/projects/{project_id}/members/{alice_id}",
                headers=alice_hdr,
            )
            assert denied_remove.status_code == 400
            assert "last active project admin" in denied_remove.json()["detail"]

            add_second = client.post(
                f"/api/v1/projects/{project_id}/members",
                headers=alice_hdr,
                json={"user_id": bob_id, "role": "admin"},
            )
            assert add_second.status_code == 201
            assert add_second.json()["role"] == "admin"

            allowed_update = client.put(
                f"/api/v1/projects/{project_id}/members/{bob_id}",
                headers=bob_hdr,
                json={"role": "viewer"},
            )
            assert allowed_update.status_code == 200
            assert allowed_update.json()["role"] == "viewer"

            readd_bob = client.post(
                f"/api/v1/projects/{project_id}/members",
                headers=alice_hdr,
                json={"user_id": bob_id, "role": "admin"},
            )
            assert readd_bob.status_code == 201

            allowed_remove = client.delete(
                f"/api/v1/projects/{project_id}/members/{bob_id}",
                headers=bob_hdr,
            )
            assert allowed_remove.status_code == 200

            readd_bob_again = client.post(
                f"/api/v1/projects/{project_id}/members",
                headers=alice_hdr,
                json={"user_id": bob_id, "role": "admin"},
            )
            assert readd_bob_again.status_code == 201
            allowed_upsert = client.post(
                f"/api/v1/projects/{project_id}/members",
                headers=bob_hdr,
                json={"user_id": bob_id, "role": "viewer"},
            )
            assert allowed_upsert.status_code == 201
            assert allowed_upsert.json()["role"] == "viewer"
    finally:
        engine.dispose()
