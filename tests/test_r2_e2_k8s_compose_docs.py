"""R2-E2a 回归：Compose/K8s 数据面加固、Prometheus job 契约与 NetworkPolicy 收紧。"""

import json
from pathlib import Path
from typing import Any, cast

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_yaml_docs(rel_path: str) -> list[dict[str, Any]]:
    raw_docs = yaml.safe_load_all((_REPO_ROOT / rel_path).read_text(encoding="utf-8"))
    return cast(
        list[dict[str, Any]],
        [doc for doc in raw_docs if isinstance(doc, dict)],
    )


def _load_single_yaml(rel_path: str) -> dict[str, Any]:
    docs = _load_yaml_docs(rel_path)
    assert len(docs) == 1, f"Expected single YAML document in {rel_path}"
    return docs[0]


def _egress_ports(rule: dict[str, Any]) -> set[int]:
    return {
        int(port["port"])
        for port in (rule.get("ports") or [])
        if isinstance(port, dict) and "port" in port
    }


def _selects_pod(rule: dict[str, Any], app_name: str) -> bool:
    for target in rule.get("to") or []:
        if not isinstance(target, dict):
            continue
        namespace = (target.get("namespaceSelector") or {}).get("matchLabels") or {}
        pod_labels = (target.get("podSelector") or {}).get("matchLabels") or {}
        if (
            namespace.get("kubernetes.io/metadata.name") == "apipilot"
            and pod_labels.get("app.kubernetes.io/name") == app_name
        ):
            return True
    return False


def test_compose_data_plane_security_context_and_tmpfs_limits() -> None:
    services = _load_single_yaml("docker-compose.yml")["services"]

    for svc_name in ("postgres", "redis"):
        svc = services[svc_name]
        assert svc.get("read_only") is True, svc_name
        assert "ALL" in (svc.get("cap_drop") or []), svc_name
        assert "no-new-privileges:true" in (svc.get("security_opt") or []), svc_name

    postgres_caps = set(services["postgres"].get("cap_add") or [])
    assert {"CHOWN", "SETGID", "SETUID"} <= postgres_caps
    postgres_tmpfs = " ".join(str(entry) for entry in services["postgres"].get("tmpfs") or [])
    assert "/tmp" in postgres_tmpfs
    assert "/var/run/postgresql" in postgres_tmpfs
    assert services["redis"].get("user") == "999:999"
    assert any(
        str(entry).startswith("/tmp:") and "size=" in str(entry)
        for entry in (services["redis"].get("tmpfs") or [])
    )

    expected_tmp_sizes = {"migrate": "size=256m", "api": "size=512m", "worker": "size=1024m"}
    for svc_name, expected_size in expected_tmp_sizes.items():
        tmpfs_entries = [
            str(entry)
            for entry in (services[svc_name].get("tmpfs") or [])
            if str(entry).startswith("/tmp:")
        ]
        assert tmpfs_entries, f"{svc_name} missing /tmp tmpfs"
        assert all("size=" in entry for entry in tmpfs_entries), svc_name
        assert expected_size in tmpfs_entries[0], f"{svc_name} tmpfs size mismatch"


def test_configmap_trusted_proxy_ips_is_narrowed() -> None:
    docs = _load_yaml_docs("deploy/k8s/configmap-secret.example.yaml")
    configmap = next(doc for doc in docs if doc.get("kind") == "ConfigMap")
    trusted = str(configmap["data"]["TRUSTED_PROXY_IPS"])
    assert trusted == "127.0.0.1/32"
    raw_text = (_REPO_ROOT / "deploy/k8s/configmap-secret.example.yaml").read_text(
        encoding="utf-8"
    )
    assert "10.0.0.0/8" not in raw_text
    assert "172.16.0.0/12" not in raw_text


def test_servicemonitor_job_relabel_matches_grafana_variable() -> None:
    monitor = _load_single_yaml("deploy/k8s/servicemonitor.example.yaml")
    endpoints = monitor["spec"]["endpoints"]
    assert endpoints
    relabelings = endpoints[0].get("relabelings") or []
    job_relabels = [
        rule for rule in relabelings if isinstance(rule, dict) and rule.get("targetLabel") == "job"
    ]
    assert len(job_relabels) == 1
    assert job_relabels[0].get("action") == "replace"
    expected_job = job_relabels[0].get("replacement")
    assert expected_job == "apipilot-api-process"

    dashboard = json.loads(
        (_REPO_ROOT / "deploy/monitoring/grafana-dashboard-apipilot.json").read_text(
            encoding="utf-8"
        )
    )
    variables = dashboard["templating"]["list"]
    job_process = next(var for var in variables if var.get("name") == "job_process")
    assert job_process["current"]["value"] == expected_job
    assert job_process["current"]["text"] == expected_job
    assert job_process["query"] == expected_job


def test_networkpolicy_restricts_api_ingress_and_database_egress() -> None:
    docs = _load_yaml_docs("deploy/k8s/networkpolicy.yaml")
    by_name = {doc["metadata"]["name"]: doc for doc in docs}
    assert {
        "apipilot-api-netpol",
        "apipilot-worker-netpol",
        "apipilot-migrate-netpol",
        "apipilot-backup-netpol",
    } <= set(by_name)

    api_ingress = by_name["apipilot-api-netpol"]["spec"]["ingress"]
    sources = [src for rule in api_ingress for src in (rule.get("from") or [])]
    assert sources
    for source in sources:
        assert source != {"podSelector": {}}, "empty podSelector allows whole namespace"
        if "podSelector" in source:
            labels = (source.get("podSelector") or {}).get("matchLabels") or {}
            assert labels, "same-namespace podSelector must be label-scoped"
    allowed_namespaces = {
        (source.get("namespaceSelector") or {}).get("matchLabels", {}).get(
            "kubernetes.io/metadata.name"
        )
        for source in sources
        if "namespaceSelector" in source
    }
    assert {"ingress-nginx", "monitoring"} <= allowed_namespaces

    for policy_name in (
        "apipilot-api-netpol",
        "apipilot-worker-netpol",
        "apipilot-migrate-netpol",
        "apipilot-backup-netpol",
    ):
        egress = by_name[policy_name]["spec"]["egress"]
        for rule in egress:
            targets = rule.get("to") or []
            has_world = any(
                isinstance(target, dict)
                and (target.get("ipBlock") or {}).get("cidr") in {"0.0.0.0/0", "::/0"}
                for target in targets
            )
            if has_world:
                assert not (_egress_ports(rule) & {5432, 6379}), (
                    f"{policy_name} 0.0.0.0/0 egress must not expose DB/Redis ports"
                )

    expected_db_targets = {
        "apipilot-api-netpol": {5432: "postgres", 6379: "redis"},
        "apipilot-worker-netpol": {5432: "postgres", 6379: "redis"},
        "apipilot-migrate-netpol": {5432: "postgres"},
        "apipilot-backup-netpol": {5432: "postgres"},
    }
    for policy_name, port_targets in expected_db_targets.items():
        egress = by_name[policy_name]["spec"]["egress"]
        for port, app_name in port_targets.items():
            assert any(
                port in _egress_ports(rule) and _selects_pod(rule, app_name) for rule in egress
            ), f"{policy_name} missing scoped egress for {app_name}:{port}"
