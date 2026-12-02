"""Comprehensive tests for nxtflow Helm chart, branding assets, dashboard, CI workflows, and security audit."""

from __future__ import annotations

import importlib.util
import json
import shutil
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CHART_DIR = REPO_ROOT / "charts" / "nxtflow"
EXAMPLES_DIR = REPO_ROOT / "examples"


def _load_security_audit_module():
    spec = importlib.util.spec_from_file_location("security_audit", REPO_ROOT / "scripts" / "security_audit.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _require_helm() -> str:
    helm_bin = shutil.which("helm")
    assert helm_bin is not None, "helm binary is required in PATH for Helm chart tests"
    return helm_bin


def _render_chart(release: str, *extra_args: str) -> list[dict[str, Any]]:
    helm_bin = _require_helm()
    subcharts = list((CHART_DIR / "charts").glob("*.tgz"))
    assert len(subcharts) >= 3, "Missing vendored subcharts in charts/nxtflow/charts/. Run 'helm dependency build charts/nxtflow'."
    cmd = [helm_bin, "template", release, str(CHART_DIR), *extra_args]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"helm template failed: {res.stderr}"
    docs = [doc for doc in yaml.safe_load_all(res.stdout) if isinstance(doc, dict)]
    assert docs, "helm template produced zero YAML documents"
    return docs


def test_security_audit_clean_and_catches_violations(tmp_path: Path) -> None:
    mod = _load_security_audit_module()
    assert mod.scan_directory(REPO_ROOT) == []

    dirty_dir = tmp_path / "dirty"
    dirty_dir.mkdir()
    (dirty_dir / "leak1.yaml").write_text("password: " + "Super" + "Secret\n", encoding="utf-8")
    (dirty_dir / "leak2.pem").write_text("-----BEGIN RSA " + "PRIVATE" + " KEY-----\n", encoding="utf-8")
    (dirty_dir / "leak3.txt").write_text("token: " + "ghp" + "_" + "A" * 24 + "\n", encoding="utf-8")
    hits = mod.scan_directory(dirty_dir)
    assert len(hits) >= 3
    joined = "\n".join(hits)
    for fname in ("leak1.yaml", "leak2.pem", "leak3.txt"):
        assert fname in joined

    safe_dir = tmp_path / "safe"
    safe_dir.mkdir()
    (safe_dir / "rfc.md").write_text(
        "192.0.2.10\n198.51.100.5\n203.0.113.42\n10.0.0.1\n"
        "192.168.1.1\n172.16.0.1\n2001:db8::1\nhttps://loki.example.com\n",
        encoding="utf-8",
    )
    assert mod.scan_directory(safe_dir) == []


def test_branding_assets_and_chart_icon() -> None:
    expected_pngs = {
        "nxtflow-icon.png": (512, 512),
        "nxtflow-icon-256.png": (256, 256),
        "nxtflow-logo.png": (960, 256),
    }
    expected_svgs = ["nxtflow-icon.svg", "nxtflow-logo.svg"]

    for base in (REPO_ROOT / "assets", REPO_ROOT / "docs" / "assets"):
        for svg_name in expected_svgs:
            svg_path = base / svg_name
            assert svg_path.is_file(), f"Missing {svg_path}"
            assert not svg_path.is_symlink(), f"{svg_path} must be a real file, not a symlink"
            root = ET.fromstring(svg_path.read_text(encoding="utf-8"))
            assert root.tag.endswith("svg")

        for png_name, (exp_w, exp_h) in expected_pngs.items():
            png_path = base / png_name
            assert png_path.is_file(), f"Missing {png_path}"
            assert not png_path.is_symlink(), f"{png_path} must be a real file, not a symlink"
            raw = png_path.read_bytes()
            assert raw[:8] == b"\x89PNG\r\n\x1a\n"
            w, h = struct.unpack(">II", raw[16:24])
            assert (w, h) == (exp_w, exp_h), f"{png_path} dimensions {(w, h)} != {(exp_w, exp_h)}"

    chart = yaml.safe_load((CHART_DIR / "Chart.yaml").read_text(encoding="utf-8"))
    assert chart["apiVersion"] == "v2"
    assert chart["icon"].startswith("https://")
    assert chart["icon"].endswith("nxtflow-icon.png")
    deps = {d["name"]: d for d in chart["dependencies"]}
    assert set(deps) == {"loki", "prometheus", "grafana"}
    for dep in deps.values():
        assert "standalone" in dep["tags"]


def test_values_schema_valid_and_rejects_invalid() -> None:
    schema = json.loads((CHART_DIR / "values.schema.json").read_text(encoding="utf-8"))
    default_values = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
    jsonschema.validate(instance=default_values, schema=schema)

    for fname in (
        "values-standalone.yaml",
        "values-loki.yaml",
        "values-integrated.yaml",
        "values-collector-only.yaml",
        "values-victorialogs.yaml",
        "values-clickhouse.yaml",
    ):
        overlay = yaml.safe_load((EXAMPLES_DIR / fname).read_text(encoding="utf-8"))
        jsonschema.validate(instance=overlay, schema=schema)

    invalid_cases = [
        {"enricher": {"shipper": {"mode": "kafka"}}},
        {"mcp": {"port": -5}},
        {"ui": {"port": -5}},
        {"ui": {"service": {"type": "Invalid"}}},
        {"grafana": {"sankey": {"engine": "unknown"}}},
        {"collector": {"goflow2": {"transport": "kafka"}}},
        {"storage": {"backend": "opensearch"}},
        {"externalClickHouse": {"database": "bad-db!"}},
        {"clickhouse": {"table": "123invalid"}},
        {"externalVictoriaLogs": {"auth": {"type": "oauth"}}},
    ]
    for bad in invalid_cases:
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(instance=bad, schema=schema)


def test_grafana_dashboard_json() -> None:
    dash_path = CHART_DIR / "files" / "dashboards" / "nxtflow-overview.json"
    raw = dash_path.read_text(encoding="utf-8")
    dash = json.loads(raw)

    input_names = {item["name"] for item in dash["__inputs"]}
    assert {"DS_LOKI", "DS_PROMETHEUS"} <= input_names

    vars_by_name = {v["name"]: v for v in dash["templating"]["list"]}
    assert vars_by_name["DS_LOKI"]["type"] == "datasource"
    assert vars_by_name["DS_PROMETHEUS"]["type"] == "datasource"
    assert vars_by_name["site"]["type"] == "query"
    assert vars_by_name["site"]["query"]["label"] == "site"
    assert vars_by_name["dir"]["type"] == "custom"
    assert vars_by_name["search"]["type"] == "textbox"

    collector_panel = next(p for p in dash["panels"] if p["id"] == 3)
    assert collector_panel["targets"][0]["expr"] == 'max(up{service=~".*nxtflow.*"})'
    ports_panel = next(p for p in dash["panels"] if p["id"] == 15)
    assert "dst_port =~ `.{1,4}` | __error__=``" in ports_panel["targets"][0]["expr"]

    sankey_panel = next(p for p in dash["panels"] if p["id"] == 14)
    assert sankey_panel["type"] == "volkovlabs-echarts-panel"
    assert '"s:"' in sankey_panel["options"]["getOption"]
    assert '"d:"' in sankey_panel["options"]["getOption"]


def test_helm_dependencies_present() -> None:
    assert (CHART_DIR / "Chart.lock").is_file(), "Missing charts/nxtflow/Chart.lock; run 'helm dependency build charts/nxtflow'"
    tgzs = {p.name for p in (CHART_DIR / "charts").glob("*.tgz")}
    assert any(n.startswith("loki-") for n in tgzs), "Missing loki tgz; run 'helm dependency build charts/nxtflow'"
    assert any(n.startswith("prometheus-") for n in tgzs), "Missing prometheus tgz; run 'helm dependency build charts/nxtflow'"
    assert any(n.startswith("grafana-") for n in tgzs), "Missing grafana tgz; run 'helm dependency build charts/nxtflow'"


def test_helm_lint_all_modes() -> None:
    helm_bin = _require_helm()
    commands = [
        [helm_bin, "lint", str(CHART_DIR)],
        [helm_bin, "lint", str(CHART_DIR), "-f", str(EXAMPLES_DIR / "values-standalone.yaml")],
        [helm_bin, "lint", str(CHART_DIR), "-f", str(EXAMPLES_DIR / "values-loki.yaml")],
        [helm_bin, "lint", str(CHART_DIR), "-f", str(EXAMPLES_DIR / "values-integrated.yaml")],
        [helm_bin, "lint", str(CHART_DIR), "-f", str(EXAMPLES_DIR / "values-collector-only.yaml")],
        [helm_bin, "lint", str(CHART_DIR), "-f", str(EXAMPLES_DIR / "values-victorialogs.yaml")],
        [helm_bin, "lint", str(CHART_DIR), "-f", str(EXAMPLES_DIR / "values-clickhouse.yaml")],
    ]
    for cmd in commands:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        assert res.returncode == 0, f"{' '.join(cmd)} failed:\n{res.stdout}\n{res.stderr}"


def test_helm_template_standalone_integrated_collector_and_variants() -> None:
    # 1. Standalone mode (VictoriaLogs default)
    sa_docs = _render_chart("nxt", "-f", str(EXAMPLES_DIR / "values-standalone.yaml"))
    sa_names = {(d.get("kind"), d.get("metadata", {}).get("name")) for d in sa_docs}
    assert ("StatefulSet", "nxt-nxtflow-victorialogs") in sa_names
    assert not any(k == "StatefulSet" and n.endswith("-loki") for k, n in sa_names if n)
    assert ("Deployment", "nxt-grafana") in sa_names
    assert ("Deployment", "nxt-prometheus-server") in sa_names
    assert ("Deployment", "nxt-nxtflow-collector") in sa_names
    assert ("Deployment", "nxt-nxtflow-mcp") in sa_names
    assert ("Secret", "nxt-nxtflow-grafana-datasources") in sa_names
    assert ("ConfigMap", "nxt-nxtflow-grafana-datasources") not in sa_names
    assert ("ConfigMap", "nxt-nxtflow-dashboard") in sa_names

    collector_dep = next(d for d in sa_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "nxt-nxtflow-collector")
    assert collector_dep["spec"]["template"]["spec"]["securityContext"]["fsGroup"] == 65533
    containers = {c["name"]: c for c in collector_dep["spec"]["template"]["spec"]["containers"]}
    assert containers["goflow2"]["image"] == "netsampler/goflow2:v2.2.7"
    assert "-transport=file" in containers["goflow2"]["args"]
    assert "-transport.file=/var/log/goflow2/raw.jsonl" in containers["goflow2"]["args"]
    assert containers["goflow2"]["securityContext"]["runAsUser"] == 100
    assert containers["goflow2"]["securityContext"]["runAsGroup"] == 65533

    enricher_cm = next(d for d in sa_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "nxt-nxtflow-enricher")
    enricher_cfg = yaml.safe_load(enricher_cm["data"]["enricher.yaml"])
    assert enricher_cfg["ingest"]["file"]["enabled"] is True
    assert enricher_cfg["ingest"]["http"]["enabled"] is True
    assert enricher_cfg["shipper"]["backend"] == "victorialogs"
    assert enricher_cfg["shipper"]["victorialogs"]["url"] == "http://nxt-nxtflow-victorialogs:9428"

    sa_dash_cm = next(d for d in sa_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "nxt-nxtflow-dashboard")
    sa_dash = json.loads(sa_dash_cm["data"]["nxtflow-overview-victorialogs.json"])
    assert sa_dash["panels"][0]["datasource"]["uid"] == "victorialogs"

    # 1b. Standalone Loki mode (explicit values-loki.yaml)
    loki_docs = _render_chart("rel", "-f", str(EXAMPLES_DIR / "values-loki.yaml"))
    loki_names = {(d.get("kind"), d.get("metadata", {}).get("name")) for d in loki_docs}
    assert ("StatefulSet", "rel-loki") in loki_names
    assert ("StatefulSet", "rel-nxtflow-victorialogs") not in loki_names
    loki_enr_cm = next(d for d in loki_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "rel-nxtflow-enricher")
    loki_enr_cfg = yaml.safe_load(loki_enr_cm["data"]["enricher.yaml"])
    assert loki_enr_cfg["shipper"]["backend"] == "loki"
    assert loki_enr_cfg["shipper"]["loki"]["url"] == "http://rel-loki:3100"
    loki_dash_cm = next(d for d in loki_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "rel-nxtflow-dashboard")
    loki_dash = json.loads(loki_dash_cm["data"]["nxtflow-overview.json"])
    assert loki_dash["panels"][0]["datasource"]["uid"] == "loki"

    # 2. Integrated mode
    int_docs = _render_chart("rel", "-f", str(EXAMPLES_DIR / "values-integrated.yaml"))
    int_names = {(d.get("kind"), d.get("metadata", {}).get("name")) for d in int_docs}
    assert not any("loki" in (n or "") and k == "StatefulSet" for k, n in int_names)
    assert not any("grafana" in (n or "") and k == "Deployment" for k, n in int_names)
    assert not any("prometheus-server" in (n or "") for _, n in int_names)
    assert ("ServiceMonitor", "rel-nxtflow") in int_names
    assert ("PrometheusRule", "rel-nxtflow") in int_names
    assert ("ConfigMap", "rel-nxtflow-dashboard") in int_names
    assert ("Deployment", "rel-nxtflow-mcp") in int_names

    netflow_svc = next(d for d in int_docs if d.get("kind") == "Service" and d["metadata"]["name"] == "rel-nxtflow-netflow")
    assert netflow_svc["spec"]["externalTrafficPolicy"] == "Local"

    # 3. Collector-only mode
    col_docs = _render_chart("edge", "-f", str(EXAMPLES_DIR / "values-collector-only.yaml"))
    col_names = {(d.get("kind"), d.get("metadata", {}).get("name")) for d in col_docs}
    assert ("Deployment", "edge-nxtflow-collector") in col_names
    assert ("Deployment", "edge-nxtflow-mcp") not in col_names
    assert ("ServiceMonitor", "edge-nxtflow") not in col_names
    assert ("PrometheusRule", "edge-nxtflow") not in col_names
    assert ("ConfigMap", "edge-nxtflow-dashboard") not in col_names

    # 4. Alloy sidecar + NetSage Sankey + custom job/excludedHosts
    alt_docs = _render_chart(
        "alt",
        "-f",
        str(EXAMPLES_DIR / "values-integrated.yaml"),
        "--set",
        "enricher.shipper.mode=alloy",
        "--set",
        "grafana.sankey.engine=netsage",
        "--set",
        "collector.job=customflow",
    )
    alt_names = {(d.get("kind"), d.get("metadata", {}).get("name")) for d in alt_docs}
    assert ("ConfigMap", "alt-nxtflow-alloy") in alt_names
    alt_dep = next(d for d in alt_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "alt-nxtflow-collector")
    assert any(c["name"] == "alloy" for c in alt_dep["spec"]["template"]["spec"]["containers"])
    alt_dash_cm = next(d for d in alt_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "alt-nxtflow-dashboard")
    alt_dash_text = alt_dash_cm["data"]["nxtflow-overview.json"]
    alt_dash = json.loads(alt_dash_text)
    sankey = next(p for p in alt_dash["panels"] if p["id"] == 14)
    assert sankey["type"] == "netsage-sankey-panel"
    assert alt_dash["panels"][0]["targets"][0]["expr"].startswith('sum(sum_over_time({job="customflow"')


def test_helm_negative_fail_guards() -> None:
    helm_bin = _require_helm()
    bad_cases = [
        ["--set", "tags.standalone=false"],
        ["--set", "tags.standalone=true", "--set", "externalVictoriaLogs.url=https://vl.example.com"],
        ["--set", "tags.standalone=false", "--set", "enricher.shipper.mode=file", "--set", "mcp.enabled=true"],
        ["--set", "tags.standalone=false", "--set", "storage.backend=loki"],
        ["--set", "tags.standalone=true", "--set", "storage.backend=loki"],
        [
            "--set", "tags.standalone=true",
            "--set", "storage.backend=loki",
            "--set", "bundled.loki.enabled=true",
            "--set", "externalLoki.url=https://loki.example.com",
        ],
        ["--set", "tags.standalone=false", "--set", "storage.backend=victorialogs"],
        ["--set", "storage.backend=victorialogs", "--set", "enricher.shipper.mode=alloy"],
        ["--set", "tags.standalone=false", "--set", "storage.backend=clickhouse"],
        [
            "--set", "tags.standalone=true",
            "--set", "storage.backend=clickhouse",
            "--set", "externalClickHouse.url=https://ch.example.com:8443",
        ],
        ["--set", "storage.backend=clickhouse", "--set", "enricher.shipper.mode=alloy"],
        [
            "--set", "tags.standalone=true",
            "--set", "storage.backend=victorialogs",
            "--set", "bundled.loki.enabled=true",
        ],
        [
            "--set", "tags.standalone=true",
            "--set", "storage.backend=clickhouse",
            "--set", "bundled.loki.enabled=true",
        ],
        [
            "--set", "tags.standalone=false",
            "--set", "storage.backend=victorialogs",
            "--set", "bundled.loki.enabled=true",
            "--set", "externalVictoriaLogs.url=https://vl.example.com",
        ],
    ]
    for args in bad_cases:
        res = subprocess.run([helm_bin, "template", "bad", str(CHART_DIR), *args], capture_output=True, text=True, check=False)
        assert res.returncode != 0, f"Expected failure for {args}, but succeeded"

    # CRITICAL #2: Verify error message explains bundled.loki.enabled=false and default/examples set it
    vl_guard = subprocess.run(
        [
            helm_bin, "template", "bad", str(CHART_DIR),
            "--set", "tags.standalone=true",
            "--set", "storage.backend=victorialogs",
            "--set", "bundled.loki.enabled=true",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert vl_guard.returncode != 0
    assert "bundled.loki.enabled=false" in vl_guard.stderr
    default_vals = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
    assert default_vals["storage"]["backend"] == "victorialogs"
    assert default_vals["bundled"]["loki"]["enabled"] is False
    assert default_vals["bundled"]["victorialogs"]["enabled"] is None
    assert "victoriametrics-logs-datasource" in default_vals["grafana"]["plugins"]
    for example_file in ("values-victorialogs.yaml", "values-clickhouse.yaml"):
        example_vals = yaml.safe_load((EXAMPLES_DIR / example_file).read_text(encoding="utf-8"))
        assert example_vals["bundled"]["loki"]["enabled"] is False


def test_ci_workflow_yaml_and_required_check_names() -> None:
    yaml_files = sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml")) + [
        REPO_ROOT / ".github" / "dependabot.yml",
        REPO_ROOT / "ct.yaml",
        REPO_ROOT / ".coderabbit.yaml",
    ]
    for path in yaml_files:
        assert path.is_file(), f"Missing {path}"
        parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)

    ci = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job_names = {job["name"] for job in ci["jobs"].values()}
    assert {
        "Lint, Syntax & Security Audit",
        "Python Lint & Unit Tests",
        "Helm Lint, Schema & Template",
    } <= job_names
def test_helm_partial_standalone_datasources() -> None:
    docs = _render_chart(
        "rel",
        "--set",
        "tags.standalone=true",
        "--set",
        "storage.backend=loki",
        "--set",
        "bundled.loki.enabled=false",
        "--set",
        "bundled.prometheus.enabled=false",
        "--set",
        "externalLoki.url=https://loki.example.com",
        "--set",
        "externalLoki.tenantId=tenant-a",
        "--set",
        "externalLoki.tls.insecureSkipVerify=true",
        "--set",
        "externalLoki.auth.bearerToken=tok-123",
    )
    ds_sec = next(d for d in docs if d.get("kind") == "Secret" and d["metadata"]["name"] == "rel-nxtflow-grafana-datasources")
    ds_cfg = yaml.safe_load(ds_sec["stringData"]["nxtflow-datasources.yaml"])
    datasources = {d["name"]: d for d in ds_cfg["datasources"]}
    assert "Prometheus" not in datasources
    loki_ds = datasources["Loki"]
    assert loki_ds["url"] == "https://loki.example.com"
    assert "rel-loki:3100" not in loki_ds["url"]
    assert loki_ds["jsonData"]["tlsSkipVerify"] is True
    assert loki_ds["jsonData"]["httpHeaderName1"] == "X-Scope-OrgID"
    assert loki_ds["jsonData"]["httpHeaderName2"] == "Authorization"
    assert loki_ds["secureJsonData"]["httpHeaderValue1"] == "tenant-a"
    assert loki_ds["secureJsonData"]["httpHeaderValue2"] == "Bearer tok-123"

    # External Prometheus URL option + basic auth
    docs_prom = _render_chart(
        "rel",
        "--set",
        "tags.standalone=true",
        "--set",
        "storage.backend=loki",
        "--set",
        "bundled.loki.enabled=false",
        "--set",
        "bundled.prometheus.enabled=false",
        "--set",
        "externalLoki.url=https://loki.example.com",
        "--set",
        "externalLoki.auth.username=alice",
        "--set",
        "externalLoki.auth.password=s3cr3t",
        "--set",
        "grafana.externalPrometheusUrl=https://prom.example.com/",
    )
    ds_sec2 = next(d for d in docs_prom if d.get("kind") == "Secret" and d["metadata"]["name"] == "rel-nxtflow-grafana-datasources")
    ds_cfg2 = yaml.safe_load(ds_sec2["stringData"]["nxtflow-datasources.yaml"])
    datasources2 = {d["name"]: d for d in ds_cfg2["datasources"]}
    assert datasources2["Prometheus"]["url"] == "https://prom.example.com"
    assert datasources2["Loki"]["basicAuth"] is True
    assert datasources2["Loki"]["basicAuthUser"] == "alice"
    assert datasources2["Loki"]["secureJsonData"]["basicAuthPassword"] == "s3cr3t"


def test_helm_enricher_http_ingest_disabled_moves_probes_to_metrics() -> None:
    docs = _render_chart("rel", "--set", "enricher.ingest.http.enabled=false")
    dep = next(d for d in docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "rel-nxtflow-collector")
    enricher = next(c for c in dep["spec"]["template"]["spec"]["containers"] if c["name"] == "enricher")
    port_names = [p["name"] for p in enricher["ports"]]
    assert "http-ingest" not in port_names
    assert "metrics" in port_names
    assert enricher["livenessProbe"]["httpGet"] == {"path": "/healthz", "port": "metrics"}
    assert enricher["readinessProbe"]["httpGet"] == {"path": "/healthz", "port": "metrics"}


def test_helm_alloy_auth_ca_and_mcp_tls_forwarding() -> None:
    docs = _render_chart(
        "rel",
        "--set",
        "tags.standalone=false",
        "--set",
        "storage.backend=loki",
        "--set",
        "externalLoki.url=https://loki.example.com",
        "--set",
        "externalLoki.tenantId=org1",
        "--set",
        "externalLoki.auth.username=u1",
        "--set",
        "externalLoki.auth.password=p1",
        "--set",
        "externalLoki.tls.caFile=/etc/nxtflow/ca/ca.crt",
        "--set",
        "externalLoki.tls.existingCaConfigMap=custom-loki-ca",
        "--set",
        "enricher.shipper.mode=alloy",
    )
    alloy_cm = next(d for d in docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "rel-nxtflow-alloy")
    alloy_cfg = alloy_cm["data"]["config.alloy"]
    assert "basic_auth {" in alloy_cfg
    assert 'sys.env("NXTFLOW_LOKI_USERNAME")' in alloy_cfg
    assert 'sys.env("NXTFLOW_LOKI_PASSWORD")' in alloy_cfg
    assert 'ca_file = "/etc/nxtflow/ca/ca.crt"' in alloy_cfg
    assert 'tenant_id = "org1"' in alloy_cfg

    col_dep = next(d for d in docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "rel-nxtflow-collector")
    col_containers = {c["name"]: c for c in col_dep["spec"]["template"]["spec"]["containers"]}
    alloy_env = {e["name"]: e for e in col_containers["alloy"]["env"]}
    assert alloy_env["NXTFLOW_LOKI_USERNAME"]["valueFrom"]["secretKeyRef"]["name"] == "rel-nxtflow-loki-auth"
    assert alloy_env["NXTFLOW_LOKI_PASSWORD"]["valueFrom"]["secretKeyRef"]["name"] == "rel-nxtflow-loki-auth"
    assert any(v["name"] == "external-loki-ca" for v in col_dep["spec"]["template"]["spec"]["volumes"])

    mcp_dep = next(d for d in docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "rel-nxtflow-mcp")
    mcp_c = mcp_dep["spec"]["template"]["spec"]["containers"][0]
    mcp_env = {e["name"]: e["value"] for e in mcp_c["env"] if "value" in e}
    assert mcp_env["NXTFLOW_TLS_VERIFY"] == "/etc/nxtflow/ca/ca.crt"
    assert any(v["name"] == "external-loki-ca" for v in mcp_dep["spec"]["template"]["spec"]["volumes"])

    # Bearer token mode in Alloy
    docs_bearer = _render_chart(
        "rel",
        "--set",
        "tags.standalone=false",
        "--set",
        "storage.backend=loki",
        "--set",
        "externalLoki.url=https://loki.example.com",
        "--set",
        "externalLoki.auth.bearerToken=tok-xyz",
        "--set",
        "enricher.shipper.mode=alloy",
    )
    alloy_cm_b = next(d for d in docs_bearer if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "rel-nxtflow-alloy")
    assert 'bearer_token = sys.env("NXTFLOW_LOKI_TOKEN")' in alloy_cm_b["data"]["config.alloy"]


def test_helm_transport_ingest_mismatch_fails() -> None:
    helm_bin = _require_helm()
    for args in (
        ["--set", "collector.goflow2.transport=http", "--set", "enricher.ingest.http.enabled=false"],
        ["--set", "collector.goflow2.transport=file", "--set", "enricher.ingest.file.enabled=false"],
    ):
        res = subprocess.run([helm_bin, "template", "bad", str(CHART_DIR), *args], capture_output=True, text=True, check=False)
        assert res.returncode != 0, f"Expected failure for {args}, but succeeded"


def test_sync_gh_pages_rewrites_relative_examples_links(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("sync_gh_pages", REPO_ROOT / ".github" / "scripts" / "sync_gh_pages.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)

    exporters_md = (REPO_ROOT / "docs" / "exporters.md").read_text(encoding="utf-8")
    rewritten = mod.rewrite_links(exporters_md)
    assert "../" not in rewritten
    assert "https://github.com/nertwork/nxtflow/blob/main/examples/exporters/mikrotik-routeros.rsc" in rewritten


def test_tier5_helm_subchart_names_ingress_ca_dashboard_ports_and_tags() -> None:
    helm_bin = _require_helm()

    # H1: Release names containing loki, prometheus, grafana match subchart service naming
    for rel, expected_loki, expected_prom, expected_graf in (
        ("loki", "http://loki:3100", "http://loki-prometheus-server:80", "svc/loki-grafana"),
        ("prometheus", "http://prometheus-loki:3100", "http://prometheus-server:80", "svc/prometheus-grafana"),
        ("grafana", "http://grafana-loki:3100", "http://grafana-prometheus-server:80", "svc/grafana"),
    ):
        docs = _render_chart(
            rel,
            "--set",
            "tags.standalone=true",
            "--set",
            "storage.backend=loki",
            "--set",
            "bundled.loki.enabled=true",
        )
        ds_sec = next(d for d in docs if d.get("kind") == "Secret" and d["metadata"]["name"].endswith("-grafana-datasources"))
        ds_cfg = yaml.safe_load(ds_sec["stringData"]["nxtflow-datasources.yaml"])
        by_name = {d["name"]: d for d in ds_cfg["datasources"]}
        assert by_name["Loki"]["url"] == expected_loki
        assert by_name["Prometheus"]["url"] == expected_prom
        enr_cm = next(d for d in docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"].endswith("-enricher"))
        assert yaml.safe_load(enr_cm["data"]["enricher.yaml"])["shipper"]["loki"]["url"] == expected_loki
        svc_names = {d["metadata"]["name"] for d in docs if d.get("kind") == "Service"}
        assert expected_loki.removeprefix("http://").split(":", 1)[0] in svc_names
        assert expected_prom.removeprefix("http://").split(":", 1)[0] in svc_names
        assert expected_graf.removeprefix("svc/") in svc_names
        notes_tpl = (CHART_DIR / "templates" / "NOTES.txt").read_text(encoding="utf-8")
        assert 'include "nxtflow.bundledGrafanaService"' in notes_tpl
        assert 'include "nxtflow.bundledLokiService"' in notes_tpl

    # H3: mcp.ingress.enabled=true requires non-empty hosts and paths
    for bad_args in (
        ["--set", "mcp.enabled=true", "--set", "mcp.ingress.enabled=true"],
        ["--set", "mcp.enabled=true", "--set", "mcp.ingress.enabled=true", "--set", "mcp.ingress.hosts[0].host=mcp.example.com"],
    ):
        res = subprocess.run([helm_bin, "template", "bad", str(CHART_DIR), *bad_args], capture_output=True, text=True, check=False)
        assert res.returncode != 0
    ok_ing = _render_chart(
        "ok",
        "--set", "mcp.enabled=true",
        "--set", "mcp.ingress.enabled=true",
        "--set", "mcp.ingress.hosts[0].host=mcp.example.com",
        "--set", "mcp.ingress.hosts[0].paths[0].path=/",
        "--set", "mcp.ingress.hosts[0].paths[0].pathType=Prefix",
    )
    assert any(d.get("kind") == "Ingress" for d in ok_ing)

    # H4: existingCaConfigMap without explicit caFile defaults to /etc/nxtflow/ca/ca.crt across all templates
    ca_docs = _render_chart(
        "rel",
        "--set", "tags.standalone=false",
        "--set", "storage.backend=loki",
        "--set", "externalLoki.url=https://loki.example.com",
        "--set", "externalLoki.tls.existingCaConfigMap=corp-ca",
        "--set", "enricher.shipper.mode=alloy",
    )
    enr_yaml = yaml.safe_load(
        next(d for d in ca_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "rel-nxtflow-enricher")["data"]["enricher.yaml"]
    )
    assert enr_yaml["shipper"]["loki"]["caFile"] == "/etc/nxtflow/ca/ca.crt"
    alloy_txt = next(d for d in ca_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "rel-nxtflow-alloy")["data"]["config.alloy"]
    assert 'ca_file = "/etc/nxtflow/ca/ca.crt"' in alloy_txt
    mcp_dep = next(d for d in ca_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "rel-nxtflow-mcp")
    mcp_env = {e["name"]: e.get("value") for e in mcp_dep["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert mcp_env["NXTFLOW_TLS_VERIFY"] == "/etc/nxtflow/ca/ca.crt"

    # M1: Dashboard JSON escaping with quotes/backslashes, <fullname>-metrics selector, Prometheus UID guard
    for engine in ("echarts", "netsage"):
        m1_docs = _render_chart(
            "rel",
            "--set", "tags.standalone=true",
            "--set", "storage.backend=loki",
            "--set", "bundled.loki.enabled=true",
            "--set", "bundled.prometheus.enabled=false",
            "--set", f"grafana.sankey.engine={engine}",
            "--set", r'collector.job=bad"job	est',
            "--set", r'enricher.classification.excludedHosts={a"b,c\d}',
        )
        dash_cm = next(d for d in m1_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "rel-nxtflow-dashboard")
        parsed_dash = json.loads(dash_cm["data"]["nxtflow-overview.json"])
        col_panel = next(p for p in parsed_dash["panels"] if p.get("title") == "Collector")
        assert col_panel["targets"][0]["expr"] == 'max(up{service=~"rel-nxtflow-metrics"})'
        # Prometheus disabled + no externalPrometheusUrl -> ${DS_PROMETHEUS} preserved
        assert col_panel["datasource"]["uid"] == "${DS_PROMETHEUS}"

    # M2: Custom NetFlow/sFlow/Enricher ports propagate across Service, Deployment, ConfigMap
    m2_docs = _render_chart(
        "rel",
        "--set", "collector.goflow2.transport=http",
        "--set", "collector.service.netflowPort=9995",
        "--set", "collector.service.sflowPort=6344",
        "--set", "collector.metricsService.enricherPort=9191",
        "--set", "enricher.ingest.http.listenAddr=0.0.0.0:8091",
    )
    col_dep = next(d for d in m2_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "rel-nxtflow-collector")
    containers = {c["name"]: c for c in col_dep["spec"]["template"]["spec"]["containers"]}
    assert "-listen=sflow://:6344,netflow://:9995" in containers["goflow2"]["args"]
    assert "-transport.http.destination=http://127.0.0.1:8091/ingest" in containers["goflow2"]["args"]
    enr_ports = {p["name"]: p["containerPort"] for p in containers["enricher"]["ports"]}
    assert enr_ports == {"http-ingest": 8091, "metrics": 9191}
    m2_enr = yaml.safe_load(
        next(d for d in m2_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "rel-nxtflow-enricher")["data"]["enricher.yaml"]
    )
    assert m2_enr["metrics"]["listenAddr"] == "0.0.0.0:9191"

    # M4: Image tags default to v<Chart.AppVersion> when empty in values.yaml
    chart_meta = yaml.safe_load((CHART_DIR / "Chart.yaml").read_text(encoding="utf-8"))
    expected_tag = f"v{chart_meta['appVersion']}"
    default_docs = _render_chart("rel")
    d_col = next(d for d in default_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "rel-nxtflow-collector")
    d_mcp = next(d for d in default_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "rel-nxtflow-mcp")
    d_enr_img = next(c["image"] for c in d_col["spec"]["template"]["spec"]["containers"] if c["name"] == "enricher")
    assert d_enr_img.endswith(f":{expected_tag}")
    assert d_mcp["spec"]["template"]["spec"]["containers"][0]["image"].endswith(f":{expected_tag}")


def test_tier5_security_audit_patterns_and_sync_gh_pages_anchors(tmp_path: Path) -> None:
    mod_sec = _load_security_audit_module()

    dirty_dir = tmp_path / "dirty"
    dirty_dir.mkdir()
    sample = "\n".join(
        [
            "github_" + "pat_" + "A" * 24,
            "xox" + "b-" + "1234567890-abcdef",
            "hv" + "s." + "A1B2C3D4E5F6G7H8I9J0K1",
        ]
    )
    (dirty_dir / "leak.txt").write_text(sample, encoding="utf-8")
    hits = mod_sec.scan_directory(dirty_dir)
    assert len(hits) == 3

    spec_gh = importlib.util.spec_from_file_location("sync_gh_pages", REPO_ROOT / ".github" / "scripts" / "sync_gh_pages.py")
    assert spec_gh is not None and spec_gh.loader is not None
    mod_gh = importlib.util.module_from_spec(spec_gh)
    sys.modules[spec_gh.name] = mod_gh
    spec_gh.loader.exec_module(mod_gh)

    md = (
        "[Arch](architecture.md#loki) "
        "[DocsArch](docs/architecture.md#sankey) "
        "[Values](../charts/nxtflow/values.yaml) "
        "[Logo](../assets/logo.svg)"
    )
    out = mod_gh.rewrite_links(md)
    assert "(architecture.html#loki)" in out
    assert "(architecture.html#sankey)" in out
    assert "(https://github.com/nertwork/nxtflow/blob/main/charts/nxtflow/values.yaml)" in out
    assert "(../assets/logo.svg)" in out


def test_helm_grafana_datasource_sidecar_label_parameterized() -> None:
    default_docs = _render_chart("rel", "-f", str(EXAMPLES_DIR / "values-standalone.yaml"))
    default_ds = next(d for d in default_docs if d.get("kind") == "Secret" and d["metadata"]["name"] == "rel-nxtflow-grafana-datasources")
    assert default_ds["metadata"]["labels"]["grafana_datasource"] == "1"

    custom_docs = _render_chart(
        "rel",
        "-f", str(EXAMPLES_DIR / "values-standalone.yaml"),
        "--set", "grafana.sidecar.datasources.label=custom_ds_label",
        "--set", "grafana.sidecar.datasources.labelValue=custom_val",
    )
    custom_ds = next(d for d in custom_docs if d.get("kind") == "Secret" and d["metadata"]["name"] == "rel-nxtflow-grafana-datasources")
    assert "grafana_datasource" not in custom_ds["metadata"]["labels"]
    assert custom_ds["metadata"]["labels"]["custom_ds_label"] == "custom_val"


def test_grafana_backend_dashboards_json() -> None:
    vl_dash = json.loads((CHART_DIR / "files" / "dashboards" / "nxtflow-overview-victorialogs.json").read_text(encoding="utf-8"))
    assert vl_dash["uid"] == "nxtflow-overview"
    assert {"DS_VICTORIALOGS", "DS_PROMETHEUS"} <= {item["name"] for item in vl_dash["__inputs"]}
    vl_vars = {v["name"]: v for v in vl_dash["templating"]["list"]}
    assert vl_vars["site"]["query"]["field"] == "site"
    assert vl_vars["site"]["datasource"]["type"] == "victoriametrics-logs-datasource"
    vl_col = next(p for p in vl_dash["panels"] if p["id"] == 3)
    assert vl_col["targets"][0]["expr"] == 'max(up{service=~".*nxtflow.*"})'
    vl_sankey = next(p for p in vl_dash["panels"] if p["id"] == 14)
    assert vl_sankey["type"] == "volkovlabs-echarts-panel"
    assert vl_sankey["targets"][0]["queryType"] == "stats"
    assert "sum(bytes) as Value" in vl_sankey["targets"][0]["expr"]
    vl_bw = next(p for p in vl_dash["panels"] if p["id"] == 4)
    assert vl_bw["targets"][0]["queryType"] == "statsRange"

    ch_dash = json.loads((CHART_DIR / "files" / "dashboards" / "nxtflow-overview-clickhouse.json").read_text(encoding="utf-8"))
    assert ch_dash["uid"] == "nxtflow-overview"
    assert {"DS_CLICKHOUSE", "DS_PROMETHEUS"} <= {item["name"] for item in ch_dash["__inputs"]}
    ch_vars = {v["name"]: v for v in ch_dash["templating"]["list"]}
    assert ch_vars["site"]["datasource"]["type"] == "grafana-clickhouse-datasource"
    assert "nxtflow.flows" in ch_vars["site"]["query"]["rawSql"]
    ch_col = next(p for p in ch_dash["panels"] if p["id"] == 3)
    assert ch_col["targets"][0]["expr"] == 'max(up{service=~".*nxtflow.*"})'
    ch_sankey = next(p for p in ch_dash["panels"] if p["id"] == 14)
    assert ch_sankey["type"] == "volkovlabs-echarts-panel"
    assert "FROM nxtflow.flows" in ch_sankey["targets"][0]["rawSql"]
    assert "sum(bytes) AS Value" in ch_sankey["targets"][0]["rawSql"]


def test_helm_victorialogs_standalone_and_external() -> None:
    # 1. Standalone VictoriaLogs
    vl_docs = _render_chart(
        "vl",
        "-f",
        str(EXAMPLES_DIR / "values-victorialogs.yaml"),
        "--set",
        "monitoring.prometheusRule.enabled=true",
    )
    vl_names = {(d.get("kind"), d.get("metadata", {}).get("name")) for d in vl_docs}
    assert ("StatefulSet", "vl-nxtflow-victorialogs") in vl_names
    assert ("Service", "vl-nxtflow-victorialogs") in vl_names
    assert ("PersistentVolumeClaim", "vl-nxtflow-victorialogs") in vl_names
    assert not any(k == "StatefulSet" and n.endswith("-loki") for k, n in vl_names if n)
    assert ("StatefulSet", "vl-nxtflow-clickhouse") not in vl_names

    vl_sts = next(d for d in vl_docs if d.get("kind") == "StatefulSet" and d["metadata"]["name"] == "vl-nxtflow-victorialogs")
    vl_c = vl_sts["spec"]["template"]["spec"]["containers"][0]
    assert vl_c["image"] == "victoriametrics/victoria-logs:v1.24.0-victorialogs"
    assert "-retentionPeriod=7d" in vl_c["args"]
    assert vl_c["ports"][0]["containerPort"] == 9428

    graf_cm = next(d for d in vl_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "vl-grafana")
    assert "victoriametrics-logs-datasource" in graf_cm["data"]["plugins"]
    assert "volkovlabs-echarts-panel" in graf_cm["data"]["plugins"]

    ds_sec = next(d for d in vl_docs if d.get("kind") == "Secret" and d["metadata"]["name"] == "vl-nxtflow-grafana-datasources")
    ds_cfg = yaml.safe_load(ds_sec["stringData"]["nxtflow-datasources.yaml"])
    ds_by_name = {d["name"]: d for d in ds_cfg["datasources"]}
    assert ds_by_name["VictoriaLogs"]["type"] == "victoriametrics-logs-datasource"
    assert ds_by_name["VictoriaLogs"]["uid"] == "victorialogs"
    assert ds_by_name["VictoriaLogs"]["url"] == "http://vl-nxtflow-victorialogs:9428"
    assert "Prometheus" in ds_by_name

    dash_cm = next(d for d in vl_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "vl-nxtflow-dashboard")
    parsed_dash = json.loads(dash_cm["data"]["nxtflow-overview-victorialogs.json"])
    assert parsed_dash["panels"][0]["datasource"]["uid"] == "victorialogs"

    enr_cm = next(d for d in vl_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "vl-nxtflow-enricher")
    enr_cfg = yaml.safe_load(enr_cm["data"]["enricher.yaml"])
    assert enr_cfg["shipper"]["backend"] == "victorialogs"
    assert enr_cfg["shipper"]["victorialogs"]["url"] == "http://vl-nxtflow-victorialogs:9428"

    col_dep = next(d for d in vl_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "vl-nxtflow-collector")
    enr_c = next(c for c in col_dep["spec"]["template"]["spec"]["containers"] if c["name"] == "enricher")
    enr_env = {e["name"]: e.get("value") for e in enr_c["env"]}
    assert enr_env["NXTFLOW_BACKEND"] == "victorialogs"
    assert enr_env["NXTFLOW_VICTORIALOGS_URL"] == "http://vl-nxtflow-victorialogs:9428"

    mcp_dep = next(d for d in vl_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "vl-nxtflow-mcp")
    mcp_env = {e["name"]: e.get("value") for e in mcp_dep["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert mcp_env["NXTFLOW_BACKEND"] == "victorialogs"
    assert mcp_env["NXTFLOW_VICTORIALOGS_URL"] == "http://vl-nxtflow-victorialogs:9428"

    prule = next(d for d in vl_docs if d.get("kind") == "PrometheusRule" and d["metadata"]["name"] == "vl-nxtflow")
    alert_names = {r["alert"] for r in prule["spec"]["groups"][0]["rules"]}
    assert {"NxtflowLokiPushErrors", "NxtflowBackendPushErrors"} <= alert_names

    # Persistence toggle
    vl_nopvc = _render_chart("vl", "-f", str(EXAMPLES_DIR / "values-victorialogs.yaml"), "--set", "victorialogs.persistence.enabled=false")
    assert not any(d.get("kind") == "PersistentVolumeClaim" and d["metadata"]["name"] == "vl-nxtflow-victorialogs" for d in vl_nopvc)

    # 1b. Partial standalone (tags.standalone=false + bundled.victorialogs.enabled=true, e.g. reusing external Prometheus/Grafana)
    partial_vl_docs = _render_chart(
        "nxtflow",
        "--set", "tags.standalone=false",
        "--set", "bundled.victorialogs.enabled=true",
    )
    partial_vl_names = {(d.get("kind"), d.get("metadata", {}).get("name")) for d in partial_vl_docs}
    assert ("StatefulSet", "nxtflow-victorialogs") in partial_vl_names
    assert ("Deployment", "nxtflow-grafana") not in partial_vl_names
    assert ("Deployment", "nxtflow-prometheus-server") not in partial_vl_names

    # 2. External VictoriaLogs with auth, multitenancy, CA, and NetSage Sankey
    ext_docs = _render_chart(
        "extvl",
        "--set", "tags.standalone=false",
        "--set", "storage.backend=victorialogs",
        "--set", "externalVictoriaLogs.url=https://vl.example.com/",
        "--set", "externalVictoriaLogs.accountId=42",
        "--set", "externalVictoriaLogs.projectId=7",
        "--set", "externalVictoriaLogs.auth.username=vluser",
        "--set", "externalVictoriaLogs.auth.password=vlpass",
        "--set", "externalVictoriaLogs.auth.bearerToken=vltok",
        "--set", "externalVictoriaLogs.tls.existingCaConfigMap=vl-ca-cm",
        "--set", "grafana.dashboardConfigMap.enabled=true",
        "--set", "grafana.sankey.engine=netsage",
        "--set", "collector.job=customvl",
        "--set", r'enricher.classification.excludedHosts={a"b,c\d}',
    )
    ext_names = {(d.get("kind"), d.get("metadata", {}).get("name")) for d in ext_docs}
    assert ("StatefulSet", "extvl-nxtflow-victorialogs") not in ext_names
    assert ("Secret", "extvl-nxtflow-backend-auth") in ext_names

    ext_sec = next(d for d in ext_docs if d.get("kind") == "Secret" and d["metadata"]["name"] == "extvl-nxtflow-backend-auth")
    assert ext_sec["stringData"] == {"username": "vluser", "password": "vlpass", "bearerToken": "vltok"}

    ext_mcp = next(d for d in ext_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "extvl-nxtflow-mcp")
    ext_mcp_c = ext_mcp["spec"]["template"]["spec"]["containers"][0]
    ext_mcp_env = {e["name"]: e for e in ext_mcp_c["env"]}
    assert ext_mcp_env["NXTFLOW_VICTORIALOGS_URL"]["value"] == "https://vl.example.com"
    assert ext_mcp_env["NXTFLOW_VICTORIALOGS_ACCOUNT_ID"]["value"] == "42"
    assert ext_mcp_env["NXTFLOW_VICTORIALOGS_PROJECT_ID"]["value"] == "7"
    assert ext_mcp_env["NXTFLOW_VICTORIALOGS_USERNAME"]["valueFrom"]["secretKeyRef"]["name"] == "extvl-nxtflow-backend-auth"
    assert ext_mcp_env["NXTFLOW_VICTORIALOGS_PASSWORD"]["valueFrom"]["secretKeyRef"]["name"] == "extvl-nxtflow-backend-auth"
    assert ext_mcp_env["NXTFLOW_VICTORIALOGS_TOKEN"]["valueFrom"]["secretKeyRef"]["name"] == "extvl-nxtflow-backend-auth"
    assert ext_mcp_env["NXTFLOW_TLS_VERIFY"]["value"] == "/etc/nxtflow/ca/ca.crt"
    assert any(v["name"] == "external-backend-ca" for v in ext_mcp["spec"]["template"]["spec"]["volumes"])

    ext_dash_cm = next(d for d in ext_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "extvl-nxtflow-dashboard")
    ext_dash = json.loads(ext_dash_cm["data"]["nxtflow-overview-victorialogs.json"])
    ext_sankey = next(p for p in ext_dash["panels"] if p["id"] == 14)
    assert ext_sankey["type"] == "netsage-sankey-panel"
    assert 'job:="customvl"' in ext_sankey["targets"][0]["expr"]


def test_helm_clickhouse_standalone_and_external() -> None:
    # 1. Standalone ClickHouse
    ch_docs = _render_chart("ch", "-f", str(EXAMPLES_DIR / "values-clickhouse.yaml"))
    ch_names = {(d.get("kind"), d.get("metadata", {}).get("name")) for d in ch_docs}
    assert ("StatefulSet", "ch-nxtflow-clickhouse") in ch_names
    assert ("Service", "ch-nxtflow-clickhouse") in ch_names
    assert ("PersistentVolumeClaim", "ch-nxtflow-clickhouse") in ch_names
    assert not any(k == "StatefulSet" and n.endswith("-loki") for k, n in ch_names if n)
    assert ("StatefulSet", "ch-nxtflow-victorialogs") not in ch_names

    ch_sts = next(d for d in ch_docs if d.get("kind") == "StatefulSet" and d["metadata"]["name"] == "ch-nxtflow-clickhouse")
    ch_c = ch_sts["spec"]["template"]["spec"]["containers"][0]
    assert ch_c["image"] == "clickhouse/clickhouse-server:25.8-alpine"
    assert {p["containerPort"] for p in ch_c["ports"]} == {8123, 9000}

    graf_cm = next(d for d in ch_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "ch-grafana")
    assert "grafana-clickhouse-datasource" in graf_cm["data"]["plugins"]
    assert "volkovlabs-echarts-panel" in graf_cm["data"]["plugins"]

    ds_sec = next(d for d in ch_docs if d.get("kind") == "Secret" and d["metadata"]["name"] == "ch-nxtflow-grafana-datasources")
    ds_cfg = yaml.safe_load(ds_sec["stringData"]["nxtflow-datasources.yaml"])
    ds_by_name = {d["name"]: d for d in ds_cfg["datasources"]}
    ch_ds = ds_by_name["ClickHouse"]
    assert ch_ds["type"] == "grafana-clickhouse-datasource"
    assert ch_ds["uid"] == "clickhouse"
    assert ch_ds["jsonData"]["host"] == "ch-nxtflow-clickhouse"
    assert ch_ds["jsonData"]["port"] == 8123
    assert ch_ds["jsonData"]["protocol"] == "http"
    assert ch_ds["jsonData"]["defaultDatabase"] == "nxtflow"

    dash_cm = next(d for d in ch_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "ch-nxtflow-dashboard")
    parsed_dash = json.loads(dash_cm["data"]["nxtflow-overview-clickhouse.json"])
    assert parsed_dash["panels"][0]["datasource"]["uid"] == "clickhouse"

    enr_cm = next(d for d in ch_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "ch-nxtflow-enricher")
    enr_cfg = yaml.safe_load(enr_cm["data"]["enricher.yaml"])
    assert enr_cfg["shipper"]["backend"] == "clickhouse"
    assert enr_cfg["shipper"]["clickhouse"]["url"] == "http://ch-nxtflow-clickhouse:8123"
    assert enr_cfg["shipper"]["clickhouse"]["database"] == "nxtflow"
    assert enr_cfg["shipper"]["clickhouse"]["table"] == "flows"
    assert enr_cfg["shipper"]["clickhouse"]["ttlDays"] == 7

    col_dep = next(d for d in ch_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "ch-nxtflow-collector")
    enr_c = next(c for c in col_dep["spec"]["template"]["spec"]["containers"] if c["name"] == "enricher")
    enr_env = {e["name"]: e.get("value") for e in enr_c["env"]}
    assert enr_env["NXTFLOW_BACKEND"] == "clickhouse"
    assert enr_env["NXTFLOW_CLICKHOUSE_URL"] == "http://ch-nxtflow-clickhouse:8123"
    assert enr_env["NXTFLOW_CLICKHOUSE_DATABASE"] == "nxtflow"
    assert enr_env["NXTFLOW_CLICKHOUSE_TABLE"] == "flows"
    assert enr_env["NXTFLOW_CLICKHOUSE_TTL_DAYS"] == "7"
    assert enr_env["NXTFLOW_CLICKHOUSE_USERNAME"] == "default"

    mcp_dep = next(d for d in ch_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "ch-nxtflow-mcp")
    mcp_env = {e["name"]: e.get("value") for e in mcp_dep["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert mcp_env["NXTFLOW_BACKEND"] == "clickhouse"
    assert mcp_env["NXTFLOW_CLICKHOUSE_URL"] == "http://ch-nxtflow-clickhouse:8123"

    # Persistence toggle
    ch_nopvc = _render_chart("ch", "-f", str(EXAMPLES_DIR / "values-clickhouse.yaml"), "--set", "clickhouse.persistence.enabled=false")
    assert not any(d.get("kind") == "PersistentVolumeClaim" and d["metadata"]["name"] == "ch-nxtflow-clickhouse" for d in ch_nopvc)

    # 2. External ClickHouse with custom DB/table/TTL, auth, TLS skip verify, and NetSage Sankey
    ext_docs = _render_chart(
        "extch",
        "--set", "tags.standalone=false",
        "--set", "storage.backend=clickhouse",
        "--set", "externalClickHouse.url=https://ch.example.com:8443",
        "--set", "externalClickHouse.database=netflow_db",
        "--set", "externalClickHouse.table=records",
        "--set", "externalClickHouse.ttlDays=30",
        "--set", "externalClickHouse.auth.username=writer",
        "--set", "externalClickHouse.auth.password=pw123",
        "--set", "externalClickHouse.tls.insecureSkipVerify=true",
        "--set", "grafana.dashboardConfigMap.enabled=true",
        "--set", "grafana.sankey.engine=netsage",
        "--set", "collector.job=customch",
    )
    ext_names = {(d.get("kind"), d.get("metadata", {}).get("name")) for d in ext_docs}
    assert ("StatefulSet", "extch-nxtflow-clickhouse") not in ext_names
    assert ("Secret", "extch-nxtflow-backend-auth") in ext_names

    ext_mcp = next(d for d in ext_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "extch-nxtflow-mcp")
    ext_mcp_env = {e["name"]: e for e in ext_mcp["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert ext_mcp_env["NXTFLOW_CLICKHOUSE_URL"]["value"] == "https://ch.example.com:8443"
    assert ext_mcp_env["NXTFLOW_CLICKHOUSE_DATABASE"]["value"] == "netflow_db"
    assert ext_mcp_env["NXTFLOW_CLICKHOUSE_TABLE"]["value"] == "records"
    assert ext_mcp_env["NXTFLOW_CLICKHOUSE_TTL_DAYS"]["value"] == "30"
    assert ext_mcp_env["NXTFLOW_CLICKHOUSE_USERNAME"]["valueFrom"]["secretKeyRef"]["name"] == "extch-nxtflow-backend-auth"
    assert ext_mcp_env["NXTFLOW_CLICKHOUSE_PASSWORD"]["valueFrom"]["secretKeyRef"]["name"] == "extch-nxtflow-backend-auth"
    assert ext_mcp_env["NXTFLOW_TLS_VERIFY"]["value"] == "false"

    ext_dash_cm = next(d for d in ext_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "extch-nxtflow-dashboard")
    ext_dash = json.loads(ext_dash_cm["data"]["nxtflow-overview-clickhouse.json"])
    ext_sankey = next(p for p in ext_dash["panels"] if p["id"] == 14)
    assert ext_sankey["type"] == "netsage-sankey-panel"
    assert "netflow_db.records" in ext_sankey["targets"][0]["rawSql"]
    assert "job = 'customch'" in ext_sankey["targets"][0]["rawSql"]


def test_helm_review_hardening_regressions() -> None:
    # HIGH #1: Plaintext passwords/tokens never appear in any ConfigMap; datasources live in a Secret
    for extra in (
        [
            "--set", "tags.standalone=true",
            "--set", "storage.backend=clickhouse",
            "--set", "bundled.loki.enabled=false",
            "--set", "clickhouse.password=ch-bundled-secret-pw",
        ],
        [
            "--set", "tags.standalone=true",
            "--set", "storage.backend=clickhouse",
            "--set", "bundled.loki.enabled=false",
            "--set", "bundled.clickhouse.enabled=false",
            "--set", "externalClickHouse.url=https://ch.example.com:8443",
            "--set", "externalClickHouse.auth.username=chuser",
            "--set", "externalClickHouse.auth.password=ch-ext-secret-pw",
        ],
        [
            "--set", "tags.standalone=true",
            "--set", "storage.backend=victorialogs",
            "--set", "bundled.loki.enabled=false",
            "--set", "bundled.victorialogs.enabled=false",
            "--set", "externalVictoriaLogs.url=https://vl.example.com",
            "--set", "externalVictoriaLogs.auth.username=vluser",
            "--set", "externalVictoriaLogs.auth.password=vl-ext-secret-pw",
            "--set", "externalVictoriaLogs.auth.bearerToken=vl-ext-secret-tok",
        ],
    ):
        docs = _render_chart("sec", *extra)
        configmaps = [d for d in docs if d.get("kind") == "ConfigMap"]
        for cm in configmaps:
            cm_text = yaml.safe_dump(cm)
            for secret_val in ("ch-bundled-secret-pw", "ch-ext-secret-pw", "vl-ext-secret-pw", "vl-ext-secret-tok"):
                assert secret_val not in cm_text, f"Secret leaked into ConfigMap {cm['metadata']['name']}"
        ds_sec = next(d for d in docs if d.get("kind") == "Secret" and d["metadata"]["name"] == "sec-nxtflow-grafana-datasources")
        assert ds_sec["metadata"]["labels"]["grafana_datasource"] == "1"
        assert "nxtflow-datasources.yaml" in ds_sec["stringData"]

    # HIGH #2: StatefulSet podSecurityContext & container securityContext for VictoriaLogs and ClickHouse
    vl_docs = _render_chart("vlsec", "-f", str(EXAMPLES_DIR / "values-victorialogs.yaml"))
    vl_sts = next(d for d in vl_docs if d.get("kind") == "StatefulSet" and d["metadata"]["name"] == "vlsec-nxtflow-victorialogs")
    vl_pod_sc = vl_sts["spec"]["template"]["spec"]["securityContext"]
    vl_c_sc = vl_sts["spec"]["template"]["spec"]["containers"][0]["securityContext"]
    assert vl_pod_sc["runAsNonRoot"] is True
    assert vl_pod_sc["runAsUser"] == 65534
    assert vl_pod_sc["fsGroup"] == 65534
    assert vl_pod_sc["seccompProfile"]["type"] == "RuntimeDefault"
    assert vl_c_sc["allowPrivilegeEscalation"] is False
    assert vl_c_sc["capabilities"]["drop"] == ["ALL"]

    ch_docs = _render_chart("chsec", "-f", str(EXAMPLES_DIR / "values-clickhouse.yaml"))
    ch_sts = next(d for d in ch_docs if d.get("kind") == "StatefulSet" and d["metadata"]["name"] == "chsec-nxtflow-clickhouse")
    ch_pod_sc = ch_sts["spec"]["template"]["spec"]["securityContext"]
    ch_c_sc = ch_sts["spec"]["template"]["spec"]["containers"][0]["securityContext"]
    assert ch_pod_sc["runAsNonRoot"] is True
    assert ch_pod_sc["runAsUser"] == 101
    assert ch_pod_sc["runAsGroup"] == 101
    assert ch_pod_sc["fsGroup"] == 101
    assert ch_pod_sc["seccompProfile"]["type"] == "RuntimeDefault"
    assert ch_c_sc["allowPrivilegeEscalation"] is False
    assert ch_c_sc["capabilities"]["drop"] == ["ALL"]

    # Configurable overrides work for podSecurityContext / securityContext
    custom_sc_docs = _render_chart(
        "chcust",
        "-f", str(EXAMPLES_DIR / "values-clickhouse.yaml"),
        "--set", "clickhouse.podSecurityContext.fsGroup=2000",
        "--set", "clickhouse.securityContext.readOnlyRootFilesystem=false",
    )
    ch_cust_sts = next(d for d in custom_sc_docs if d.get("kind") == "StatefulSet" and d["metadata"]["name"] == "chcust-nxtflow-clickhouse")
    assert ch_cust_sts["spec"]["template"]["spec"]["securityContext"]["fsGroup"] == 2000
    assert ch_cust_sts["spec"]["template"]["spec"]["containers"][0]["securityContext"]["readOnlyRootFilesystem"] is False

    # HIGH #3: ClickHouse dashboard escaping with quotes/apostrophes/backslashes in collector.job & excludedHosts
    for engine in ("echarts", "netsage"):
        ch_esc_docs = _render_chart(
            "chesc",
            "-f", str(EXAMPLES_DIR / "values-clickhouse.yaml"),
            "--set", f"grafana.sankey.engine={engine}",
            "--set", r'collector.job=foo"bar',
            "--set", r"""enricher.classification.excludedHosts={a'b,c"d,e\\f}""",
        )
        ch_dash_cm = next(d for d in ch_esc_docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "chesc-nxtflow-dashboard")
        raw_json = ch_dash_cm["data"]["nxtflow-overview-clickhouse.json"]
        assert r"\'" not in raw_json
        parsed = json.loads(raw_json)
        site_var = next(v for v in parsed["templating"]["list"] if v["name"] == "site")
        assert """job = 'foo"bar'""" in site_var["query"]["rawSql"]
        top_src_panel = next(p for p in parsed["panels"] if p["id"] == 9)
        top_src_sql = top_src_panel["targets"][0]["rawSql"]
        assert """'a''b'""" in top_src_sql
        assert """'c"d'""" in top_src_sql
        assert r"'e\\f'" in top_src_sql

    # HIGH #4: deployment-collector mirrors deployment-mcp existingSecret + inline username fallback
    vl_ex_docs = _render_chart(
        "vlex",
        "--set", "tags.standalone=false",
        "--set", "storage.backend=victorialogs",
        "--set", "externalVictoriaLogs.url=https://vl.example.com",
        "--set", "externalVictoriaLogs.auth.existingSecret=my-vl-secret",
        "--set", "externalVictoriaLogs.auth.username=inline-vl-user",
    )
    vl_col = next(d for d in vl_ex_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "vlex-nxtflow-collector")
    vl_enr = next(c for c in vl_col["spec"]["template"]["spec"]["containers"] if c["name"] == "enricher")
    vl_env = {e["name"]: e for e in vl_enr["env"]}
    assert vl_env["NXTFLOW_VICTORIALOGS_USERNAME"] == {"name": "NXTFLOW_VICTORIALOGS_USERNAME", "value": "inline-vl-user"}
    assert vl_env["NXTFLOW_VICTORIALOGS_PASSWORD"]["valueFrom"]["secretKeyRef"]["name"] == "my-vl-secret"
    assert vl_env["NXTFLOW_VICTORIALOGS_TOKEN"]["valueFrom"]["secretKeyRef"]["name"] == "my-vl-secret"

    ch_ex_docs = _render_chart(
        "chex",
        "--set", "tags.standalone=false",
        "--set", "storage.backend=clickhouse",
        "--set", "externalClickHouse.url=https://ch.example.com:8443",
        "--set", "externalClickHouse.auth.existingSecret=my-ch-secret",
        "--set", "externalClickHouse.auth.username=inline-ch-user",
    )
    ch_col = next(d for d in ch_ex_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "chex-nxtflow-collector")
    ch_enr = next(c for c in ch_col["spec"]["template"]["spec"]["containers"] if c["name"] == "enricher")
    ch_env = {e["name"]: e for e in ch_enr["env"]}
    assert ch_env["NXTFLOW_CLICKHOUSE_USERNAME"] == {"name": "NXTFLOW_CLICKHOUSE_USERNAME", "value": "inline-ch-user"}
    assert ch_env["NXTFLOW_CLICKHOUSE_PASSWORD"]["valueFrom"]["secretKeyRef"]["name"] == "my-ch-secret"

    # MEDIUM #4: Bracketed IPv6 URLs parse cleanly into host + port
    for ch_url, exp_host, exp_port, exp_secure in (
        ("https://[::1]:8443", "::1", 8443, True),
        ("http://[2001:db8::1]", "2001:db8::1", 8123, False),
    ):
        ipv6_docs = _render_chart(
            "chv6",
            "--set", "tags.standalone=true",
            "--set", "storage.backend=clickhouse",
            "--set", "bundled.loki.enabled=false",
            "--set", "bundled.clickhouse.enabled=false",
            "--set", f"externalClickHouse.url={ch_url}",
        )
        ds_sec = next(d for d in ipv6_docs if d.get("kind") == "Secret" and d["metadata"]["name"] == "chv6-nxtflow-grafana-datasources")
        ds_cfg = yaml.safe_load(ds_sec["stringData"]["nxtflow-datasources.yaml"])
        ch_ds = next(d for d in ds_cfg["datasources"] if d["name"] == "ClickHouse")
        assert ch_ds["jsonData"]["host"] == exp_host
        assert ch_ds["jsonData"]["port"] == exp_port
        assert ch_ds["jsonData"]["secure"] is exp_secure


def test_helm_ui_deployment_service_ingress_and_notes() -> None:
    helm_bin = _require_helm()

    # Default render keeps UI disabled (zero regression)
    default_docs = _render_chart("rel")
    default_names = {(d.get("kind"), d.get("metadata", {}).get("name")) for d in default_docs}
    assert ("Deployment", "rel-nxtflow-ui") not in default_names
    assert ("Service", "rel-nxtflow-ui") not in default_names
    assert ("Ingress", "rel-nxtflow-ui") not in default_names

    # UI enabled in default standalone VictoriaLogs mode with custom port
    ui_docs = _render_chart(
        "rel",
        "--set", "ui.enabled=true",
        "--set", "ui.port=8088",
        "--set", "ui.service.port=8088",
    )
    ui_names = {(d.get("kind"), d.get("metadata", {}).get("name")) for d in ui_docs}
    assert ("Deployment", "rel-nxtflow-ui") in ui_names
    assert ("Service", "rel-nxtflow-ui") in ui_names
    assert ("Ingress", "rel-nxtflow-ui") not in ui_names

    ui_dep = next(d for d in ui_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "rel-nxtflow-ui")
    ui_c = ui_dep["spec"]["template"]["spec"]["containers"][0]
    assert ui_c["command"] == ["nxtflow-ui"]
    assert ui_c["args"] == ["--host", "0.0.0.0", "--port", "8088"]
    assert ui_c["ports"][0]["containerPort"] == 8088
    assert ui_c["livenessProbe"]["httpGet"] == {"path": "/healthz", "port": "http"}
    assert ui_c["readinessProbe"]["httpGet"] == {"path": "/healthz", "port": "http"}
    assert ui_c["securityContext"]["runAsNonRoot"] is True
    assert ui_c["securityContext"]["allowPrivilegeEscalation"] is False
    assert ui_c["securityContext"]["capabilities"]["drop"] == ["ALL"]
    assert ui_c["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
    ui_env = {e["name"]: e.get("value") for e in ui_c["env"]}
    assert ui_env["NXTFLOW_BACKEND"] == "victorialogs"
    assert ui_env["NXTFLOW_VICTORIALOGS_URL"] == "http://rel-nxtflow-victorialogs:9428"

    ui_svc = next(d for d in ui_docs if d.get("kind") == "Service" and d["metadata"]["name"] == "rel-nxtflow-ui")
    assert ui_svc["spec"]["type"] == "ClusterIP"
    assert ui_svc["spec"]["ports"][0]["port"] == 8088
    assert ui_svc["spec"]["ports"][0]["targetPort"] == "http"

    # UI enabled with Loki & ClickHouse + external CA ConfigMap
    loki_ui_docs = _render_chart(
        "rel",
        "-f", str(EXAMPLES_DIR / "values-loki.yaml"),
        "--set", "ui.enabled=true",
    )
    loki_ui_dep = next(d for d in loki_ui_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "rel-nxtflow-ui")
    loki_ui_env = {e["name"]: e.get("value") for e in loki_ui_dep["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert loki_ui_env["NXTFLOW_BACKEND"] == "loki"
    assert loki_ui_env["NXTFLOW_LOKI_URL"] == "http://rel-loki:3100"

    vl_ui_docs = _render_chart(
        "vlui",
        "-f", str(EXAMPLES_DIR / "values-victorialogs.yaml"),
        "--set", "ui.enabled=true",
    )
    vl_ui_dep = next(d for d in vl_ui_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "vlui-nxtflow-ui")
    vl_ui_env = {e["name"]: e.get("value") for e in vl_ui_dep["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert vl_ui_env["NXTFLOW_BACKEND"] == "victorialogs"
    assert vl_ui_env["NXTFLOW_VICTORIALOGS_URL"] == "http://vlui-nxtflow-victorialogs:9428"

    ch_ui_docs = _render_chart(
        "chui",
        "--set", "tags.standalone=false",
        "--set", "storage.backend=clickhouse",
        "--set", "externalClickHouse.url=https://ch.example.com:8443",
        "--set", "externalClickHouse.tls.existingCaConfigMap=ch-ca-cm",
        "--set", "ui.enabled=true",
    )
    ch_ui_dep = next(d for d in ch_ui_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "chui-nxtflow-ui")
    ch_ui_c = ch_ui_dep["spec"]["template"]["spec"]["containers"][0]
    ch_ui_env = {e["name"]: e.get("value") for e in ch_ui_c["env"]}
    assert ch_ui_env["NXTFLOW_BACKEND"] == "clickhouse"
    assert ch_ui_env["NXTFLOW_CLICKHOUSE_URL"] == "https://ch.example.com:8443"
    assert ch_ui_env["NXTFLOW_TLS_VERIFY"] == "/etc/nxtflow/ca/ca.crt"
    assert any(v["name"] == "external-backend-ca" for v in ch_ui_dep["spec"]["template"]["spec"]["volumes"])

    # UI ingress validation & rendering
    for bad_args in (
        ["--set", "ui.enabled=true", "--set", "ui.ingress.enabled=true"],
        ["--set", "ui.enabled=true", "--set", "ui.ingress.enabled=true", "--set", "ui.ingress.hosts[0].host=ui.example.com"],
    ):
        res = subprocess.run([helm_bin, "template", "bad", str(CHART_DIR), *bad_args], capture_output=True, text=True, check=False)
        assert res.returncode != 0

    ing_docs = _render_chart(
        "rel",
        "--set", "ui.enabled=true",
        "--set", "ui.ingress.enabled=true",
        "--set", "ui.ingress.className=nginx",
        "--set", "ui.ingress.hosts[0].host=nxtflow.example.com",
        "--set", "ui.ingress.hosts[0].paths[0].path=/",
        "--set", "ui.ingress.hosts[0].paths[0].pathType=Prefix",
    )
    ui_ing = next(d for d in ing_docs if d.get("kind") == "Ingress" and d["metadata"]["name"] == "rel-nxtflow-ui")
    assert ui_ing["spec"]["ingressClassName"] == "nginx"
    assert ui_ing["spec"]["rules"][0]["host"] == "nxtflow.example.com"
    assert ui_ing["spec"]["rules"][0]["http"]["paths"][0]["backend"]["service"]["name"] == "rel-nxtflow-ui"
    assert ui_ing["spec"]["rules"][0]["http"]["paths"][0]["backend"]["service"]["port"]["number"] == 8080

    notes_tpl = (CHART_DIR / "templates" / "NOTES.txt").read_text(encoding="utf-8")
    assert ".Values.ui.enabled" in notes_tpl
    assert "-ui" in notes_tpl


def test_grafana_dashboards_click_to_drill_down() -> None:
    for fname in (
        "nxtflow-overview.json",
        "nxtflow-overview-victorialogs.json",
        "nxtflow-overview-clickhouse.json",
    ):
        dash = json.loads((CHART_DIR / "files" / "dashboards" / fname).read_text(encoding="utf-8"))
        by_id = {p["id"]: p for p in dash["panels"]}

        for pid in (7, 8, 15):
            links = by_id[pid]["fieldConfig"]["defaults"]["links"]
            assert links, f"{fname} panel {pid} missing dataLinks"
            assert "var-search=" in links[0]["url"]
            assert "d/nxtflow-overview?" in links[0]["url"]

        for pid, expected_cols in ((9, {"Source", "Destination"}), (16, {"Source", "Destination", "Port"})):
            overrides = by_id[pid]["fieldConfig"]["overrides"]
            linked_cols = {
                ov["matcher"]["options"]: ov["properties"][0]["value"][0]["url"]
                for ov in overrides
                if ov.get("properties") and ov["properties"][0].get("id") == "links"
            }
            assert expected_cols <= set(linked_cols), f"{fname} panel {pid} missing link overrides for {expected_cols}"
            for col in expected_cols:
                assert "var-search=${__value.text}" in linked_cols[col]

        deep_dive = by_id[20]
        assert deep_dive["title"] == "Host & Flow Deep-Dive"
        assert deep_dive["type"] == "table"
        assert deep_dive["gridPos"]["y"] == 62
        assert "search" in json.dumps(deep_dive["targets"])

