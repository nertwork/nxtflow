"""Tests for standalone Docker Compose stack, multi-backend provisioning, and scripts."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_demo_flows_module():
    spec = importlib.util.spec_from_file_location("demo_flows", REPO_ROOT / "scripts" / "demo-flows.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_compose_files_and_env_example_valid() -> None:
    compose_path = REPO_ROOT / "docker-compose.yml"
    env_example_path = REPO_ROOT / ".env.example"
    assert compose_path.is_file()
    assert env_example_path.is_file()

    compose_data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = compose_data["services"]
    expected_services = {
        "init-volumes",
        "loki",
        "victorialogs",
        "clickhouse",
        "prometheus",
        "goflow2",
        "enricher",
        "grafana",
        "nxtflow-mcp",
        "nxtflow-ui",
        "demo-generator",
    }
    assert expected_services <= set(services)
    assert services["loki"]["profiles"] == ["loki"]
    assert "profiles" not in services["victorialogs"]
    assert services["victorialogs"]["image"].startswith("victoriametrics/victoria-logs:")
    assert "/health" in " ".join(services["victorialogs"]["healthcheck"]["test"])
    assert services["clickhouse"]["profiles"] == ["clickhouse"]
    assert services["clickhouse"]["image"].startswith("clickhouse/clickhouse-server:")
    assert "/ping" in " ".join(services["clickhouse"]["healthcheck"]["test"])
    assert services["clickhouse"]["environment"]["CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT"] == "1"
    assert services["nxtflow-ui"]["profiles"] == ["ui"]
    assert services["nxtflow-ui"]["entrypoint"] == []
    assert services["nxtflow-ui"]["command"] == ["nxtflow-ui", "--host", "0.0.0.0", "--port", "8080"]
    assert "/healthz" in " ".join(services["nxtflow-ui"]["healthcheck"]["test"])
    assert services["demo-generator"]["profiles"] == ["demo"]

    for svc_name in ("enricher", "grafana", "nxtflow-mcp", "nxtflow-ui"):
        assert services[svc_name]["environment"]["NXTFLOW_BACKEND"] == "${NXTFLOW_BACKEND:-victorialogs}"

    for svc_name in ("enricher", "nxtflow-mcp", "nxtflow-ui"):
        env = services[svc_name]["environment"]
        for key in (
            "NXTFLOW_BACKEND",
            "NXTFLOW_VICTORIALOGS_URL",
            "NXTFLOW_CLICKHOUSE_URL",
            "NXTFLOW_CLICKHOUSE_DATABASE",
            "NXTFLOW_CLICKHOUSE_TABLE",
        ):
            assert key in env, f"Missing {key} on {svc_name}"

    env_text = env_example_path.read_text(encoding="utf-8")
    assert "NXTFLOW_BACKEND=victorialogs" in env_text
    for var in (
        "NXTFLOW_BACKEND",
        "NXTFLOW_GRAFANA_PORT",
        "NXTFLOW_LOKI_PORT",
        "NXTFLOW_VICTORIALOGS_PORT",
        "NXTFLOW_VICTORIALOGS_URL",
        "NXTFLOW_CLICKHOUSE_PORT",
        "NXTFLOW_CLICKHOUSE_URL",
        "NXTFLOW_CLICKHOUSE_DATABASE",
        "NXTFLOW_CLICKHOUSE_TABLE",
        "NXTFLOW_CLICKHOUSE_USER",
        "NXTFLOW_CLICKHOUSE_PASSWORD",
        "NXTFLOW_NETFLOW_PORT",
        "NXTFLOW_SFLOW_PORT",
        "NXTFLOW_GOFLOW2_METRICS_PORT",
        "NXTFLOW_ENRICHER_HTTP_PORT",
        "NXTFLOW_ENRICHER_METRICS_PORT",
        "NXTFLOW_PROMETHEUS_PORT",
        "NXTFLOW_MCP_PORT",
        "NXTFLOW_UI_PORT",
        "NXTFLOW_SITE",
        "NXTFLOW_JOB",
        "NXTFLOW_GRAFANA_ADMIN_USER",
        "NXTFLOW_GRAFANA_ADMIN_PASSWORD",
        "NXTFLOW_LOKI_RETENTION",
    ):
        assert f"{var}=" in env_text, f"Missing {var} in .env.example"


def test_compose_and_helm_backend_image_parity() -> None:
    """Ensure Docker Compose and Helm chart default backend image tags stay in sync."""
    compose_data = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    values_data = yaml.safe_load((REPO_ROOT / "charts" / "nxtflow" / "values.yaml").read_text(encoding="utf-8"))
    services = compose_data["services"]

    for backend in ("victorialogs", "clickhouse"):
        compose_image = services[backend]["image"]
        helm_image = f"{values_data[backend]['image']['repository']}:{values_data[backend]['image']['tag']}"
        assert compose_image == helm_image, f"{backend} image drift: compose={compose_image!r} vs helm={helm_image!r}"

def test_docker_compose_config_renders_cleanly() -> None:
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        pytest.skip("docker binary not installed")
    res = subprocess.run(
        [docker_bin, "compose", "--env-file", str(REPO_ROOT / ".env.example"), "config", "-q"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0 and "is not a docker command" in res.stderr:
        pytest.skip("docker compose plugin not installed")
    assert res.returncode == 0, f"docker compose config failed: {res.stderr}"

    res_custom = subprocess.run(
        [docker_bin, "compose", "--env-file", str(REPO_ROOT / ".env.example"), "config"],
        cwd=REPO_ROOT,
        env={**os.environ, "NXTFLOW_GRAFANA_PORT": "3030", "NXTFLOW_MCP_PORT": "18000"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_custom.returncode == 0, res_custom.stderr
    rendered = yaml.safe_load(res_custom.stdout)
    assert str(rendered["services"]["grafana"]["environment"]["GF_SERVER_HTTP_PORT"]) == "3030"
    assert rendered["services"]["grafana"]["ports"][0]["target"] == 3030
    assert rendered["services"]["nxtflow-mcp"]["ports"][0]["target"] == 18000
    assert "18000" in rendered["services"]["nxtflow-mcp"]["command"]
    assert "victorialogs" in rendered["services"]
    assert rendered["services"]["enricher"]["environment"]["NXTFLOW_BACKEND"] == "victorialogs"
    assert rendered["services"]["nxtflow-mcp"]["environment"]["NXTFLOW_BACKEND"] == "victorialogs"
    assert rendered["services"]["grafana"]["environment"]["NXTFLOW_BACKEND"] == "victorialogs"
    assert "loki" not in rendered["services"]
    assert "clickhouse" not in rendered["services"]
    assert "nxtflow-ui" not in rendered["services"]

    res_ui = subprocess.run(
        [
            docker_bin,
            "compose",
            "--env-file",
            str(REPO_ROOT / ".env.example"),
            "--profile",
            "ui",
            "config",
        ],
        cwd=REPO_ROOT,
        env={**os.environ, "NXTFLOW_UI_PORT": "18082", "NXTFLOW_BACKEND": "clickhouse"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ui.returncode == 0, res_ui.stderr
    rendered_ui = yaml.safe_load(res_ui.stdout)
    assert "nxtflow-ui" in rendered_ui["services"]
    assert rendered_ui["services"]["nxtflow-ui"]["ports"][0]["published"] == "18082"
    assert rendered_ui["services"]["nxtflow-ui"]["ports"][0]["target"] == 8080
    assert rendered_ui["services"]["nxtflow-ui"]["command"] == ["nxtflow-ui", "--host", "0.0.0.0", "--port", "8080"]
    assert rendered_ui["services"]["nxtflow-ui"]["environment"]["NXTFLOW_BACKEND"] == "clickhouse"

    res_loki = subprocess.run(
        [
            docker_bin,
            "compose",
            "--env-file",
            str(REPO_ROOT / ".env.example"),
            "--profile",
            "loki",
            "config",
        ],
        cwd=REPO_ROOT,
        env={**os.environ, "NXTFLOW_BACKEND": "loki"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_loki.returncode == 0, res_loki.stderr
    rendered_loki = yaml.safe_load(res_loki.stdout)
    assert "loki" in rendered_loki["services"]
    assert rendered_loki["services"]["enricher"]["environment"]["NXTFLOW_BACKEND"] == "loki"
    assert rendered_loki["services"]["nxtflow-mcp"]["environment"]["NXTFLOW_BACKEND"] == "loki"

    res_ch = subprocess.run(
        [
            docker_bin,
            "compose",
            "--env-file",
            str(REPO_ROOT / ".env.example"),
            "--profile",
            "clickhouse",
            "config",
        ],
        cwd=REPO_ROOT,
        env={**os.environ, "NXTFLOW_BACKEND": "clickhouse"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ch.returncode == 0, res_ch.stderr
    rendered_ch = yaml.safe_load(res_ch.stdout)
    assert "clickhouse" in rendered_ch["services"]
    assert rendered_ch["services"]["enricher"]["environment"]["NXTFLOW_BACKEND"] == "clickhouse"
    assert rendered_ch["services"]["nxtflow-mcp"]["environment"]["NXTFLOW_BACKEND"] == "clickhouse"


def test_compose_supporting_configs_schema() -> None:
    loki_cfg = yaml.safe_load((REPO_ROOT / "docker" / "loki" / "loki-config.yaml").read_text(encoding="utf-8"))
    assert loki_cfg["auth_enabled"] is False
    assert loki_cfg["schema_config"]["configs"][0]["schema"] == "v13"
    assert loki_cfg["limits_config"]["max_query_series"] == 5000

    enricher_cfg = yaml.safe_load((REPO_ROOT / "docker" / "enricher" / "enricher.yaml").read_text(encoding="utf-8"))
    assert enricher_cfg["ingest"]["file"]["enabled"] is True
    assert enricher_cfg["ingest"]["file"]["path"] == "/var/log/goflow2/raw.jsonl"
    assert enricher_cfg["shipper"]["mode"] == "direct"
    assert enricher_cfg["shipper"]["backend"] == "victorialogs"
    assert enricher_cfg["shipper"]["loki"]["url"] == "http://loki:3100"
    assert enricher_cfg["shipper"]["victorialogs"]["url"] == "http://victorialogs:9428"
    assert enricher_cfg["shipper"]["clickhouse"]["url"] == "http://clickhouse:8123"
    assert enricher_cfg["shipper"]["clickhouse"]["database"] == "nxtflow"
    assert enricher_cfg["shipper"]["clickhouse"]["table"] == "flows"

    prom_cfg = yaml.safe_load((REPO_ROOT / "docker" / "prometheus" / "prometheus.yml").read_text(encoding="utf-8"))
    jobs = {sc["job_name"]: sc for sc in prom_cfg["scrape_configs"]}
    assert jobs["nxtflow-enricher"]["static_configs"][0]["labels"]["service"] == "nxtflow-metrics"

    ds_cfg = yaml.safe_load(
        (REPO_ROOT / "docker" / "grafana" / "provisioning" / "datasources" / "datasources.yaml").read_text(
            encoding="utf-8"
        )
    )
    by_uid = {ds["uid"]: ds for ds in ds_cfg["datasources"]}
    assert by_uid["loki"]["type"] == "loki"
    assert by_uid["loki"]["url"] == "http://loki:3100"
    assert by_uid["prometheus"]["type"] == "prometheus"
    assert by_uid["prometheus"]["url"] == "http://prometheus:9090"

    vl_ds_cfg = yaml.safe_load(
        (REPO_ROOT / "docker" / "grafana" / "datasources" / "victorialogs.yaml").read_text(encoding="utf-8")
    )
    vl_by_uid = {ds["uid"]: ds for ds in vl_ds_cfg["datasources"]}
    assert vl_by_uid["victorialogs"]["type"] == "victoriametrics-logs-datasource"
    assert vl_by_uid["prometheus"]["type"] == "prometheus"

    ch_ds_cfg = yaml.safe_load(
        (REPO_ROOT / "docker" / "grafana" / "datasources" / "clickhouse.yaml").read_text(encoding="utf-8")
    )
    ch_by_uid = {ds["uid"]: ds for ds in ch_ds_cfg["datasources"]}
    assert ch_by_uid["clickhouse"]["type"] == "grafana-clickhouse-datasource"
    assert ch_by_uid["prometheus"]["type"] == "prometheus"

    dash_prov = yaml.safe_load(
        (REPO_ROOT / "docker" / "grafana" / "provisioning" / "dashboards" / "dashboards.yaml").read_text(
            encoding="utf-8"
        )
    )
    assert dash_prov["providers"][0]["options"]["path"] == "/var/lib/grafana/dashboards"


def _run_grafana_entrypoint(
    tmp_path: Path, backend: str, extra_env: dict[str, str] | None = None, *, expect_ok: bool = True
) -> tuple[Path, subprocess.CompletedProcess[str]]:
    dash_src = tmp_path / "dashboards-src"
    dash_src.mkdir(parents=True, exist_ok=True)
    real_dash_dir = REPO_ROOT / "charts" / "nxtflow" / "files" / "dashboards"
    for fname in ("nxtflow-overview.json", "nxtflow-overview-victorialogs.json", "nxtflow-overview-clickhouse.json"):
        real_file = real_dash_dir / fname
        if real_file.is_file():
            shutil.copy2(real_file, dash_src / fname)
        else:
            # Fallback fixture only if sibling dashboard file has not been generated yet
            placeholder = "${DS_VICTORIALOGS}" if "victorialogs" in fname else "${DS_CLICKHOUSE}"
            expr = 'job:="nxtflow"' if "victorialogs" in fname else "job = 'nxtflow' FROM nxtflow.flows"
            (dash_src / fname).write_text(
                json.dumps({"uid": "nxtflow-overview", "ds": placeholder, "prom": "${DS_PROMETHEUS}", "q": expr}),
                encoding="utf-8",
            )

    dst_root = tmp_path / "grafana-data"
    dst_dash_dir = dst_root / "dashboards"
    dst_prov_dir = dst_root / "provisioning"

    entrypoint = (REPO_ROOT / "docker" / "grafana" / "entrypoint.sh").read_text(encoding="utf-8")
    patched = (
        entrypoint.replace("/etc/grafana/dashboards-src", str(dash_src))
        .replace("/var/lib/grafana/dashboards", str(dst_dash_dir))
        .replace("/etc/grafana/provisioning-src", str(REPO_ROOT / "docker" / "grafana" / "provisioning"))
        .replace("/etc/grafana/datasources-src", str(REPO_ROOT / "docker" / "grafana" / "datasources"))
        .replace("/var/lib/grafana/provisioning", str(dst_prov_dir))
        .replace('exec /run.sh "$@"', 'printf "PLUGINS=%s\\n" "${GF_INSTALL_PLUGINS:-}"')
    )
    env = {
        "PATH": "/usr/bin:/bin",
        "NXTFLOW_BACKEND": backend,
        "NXTFLOW_JOB": "edgejob",
        "GF_INSTALL_PLUGINS": "volkovlabs-echarts-panel",
        **(extra_env or {}),
    }
    res = subprocess.run(
        ["sh", "-c", patched],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if expect_ok:
        assert res.returncode == 0, res.stderr
    return dst_root, res


def test_grafana_entrypoint_substitutes_datasources_and_job(tmp_path: Path) -> None:
    # Default Loki backend
    loki_root, loki_res = _run_grafana_entrypoint(tmp_path / "loki", "loki")
    loki_out = loki_res.stdout
    raw_loki = (loki_root / "dashboards" / "nxtflow-overview.json").read_text(encoding="utf-8")
    assert "${DS_LOKI}" not in raw_loki
    assert "${DS_PROMETHEUS}" not in raw_loki
    assert 'job=\\"edgejob\\"' in raw_loki
    assert json.loads(raw_loki)["uid"] == "nxtflow-overview"
    loki_ds = yaml.safe_load((loki_root / "provisioning" / "datasources" / "datasources.yaml").read_text(encoding="utf-8"))
    assert {ds["uid"] for ds in loki_ds["datasources"]} == {"loki", "prometheus"}
    assert "PLUGINS=volkovlabs-echarts-panel" in loki_out

    # VictoriaLogs backend
    vl_root, vl_res = _run_grafana_entrypoint(
        tmp_path / "vl",
        "victorialogs",
        {"NXTFLOW_VICTORIALOGS_URL": "http://vl.internal:9428"},
    )
    vl_out = vl_res.stdout
    raw_vl = (vl_root / "dashboards" / "nxtflow-overview.json").read_text(encoding="utf-8")
    assert "${DS_VICTORIALOGS}" not in raw_vl
    assert "${DS_PROMETHEUS}" not in raw_vl
    assert json.loads(raw_vl)["uid"] == "nxtflow-overview"
    vl_ds = yaml.safe_load((vl_root / "provisioning" / "datasources" / "datasources.yaml").read_text(encoding="utf-8"))
    vl_by_uid = {ds["uid"]: ds for ds in vl_ds["datasources"]}
    assert vl_by_uid["victorialogs"]["url"] == "http://vl.internal:9428"
    assert "victoriametrics-logs-datasource" in vl_out

    # ClickHouse backend
    ch_root, ch_res = _run_grafana_entrypoint(
        tmp_path / "ch",
        "clickhouse",
        {
            "NXTFLOW_CLICKHOUSE_URL": "http://ch.internal:8123",
            "NXTFLOW_CLICKHOUSE_DATABASE": "netflow_db",
            "NXTFLOW_CLICKHOUSE_TABLE": "records",
            "NXTFLOW_CLICKHOUSE_USER": "reader",
            "NXTFLOW_CLICKHOUSE_PASSWORD": "secret",
        },
    )
    ch_out = ch_res.stdout
    raw_ch = (ch_root / "dashboards" / "nxtflow-overview.json").read_text(encoding="utf-8")
    assert "${DS_CLICKHOUSE}" not in raw_ch
    assert "${DS_PROMETHEUS}" not in raw_ch
    assert json.loads(raw_ch)["uid"] == "nxtflow-overview"
    ch_ds = yaml.safe_load((ch_root / "provisioning" / "datasources" / "datasources.yaml").read_text(encoding="utf-8"))
    ch_by_uid = {ds["uid"]: ds for ds in ch_ds["datasources"]}
    assert ch_by_uid["clickhouse"]["jsonData"]["host"] == "ch.internal"
    assert ch_by_uid["clickhouse"]["jsonData"]["port"] == 8123
    assert ch_by_uid["clickhouse"]["jsonData"]["protocol"] == "http"
    assert ch_by_uid["clickhouse"]["jsonData"]["defaultDatabase"] == "netflow_db"
    assert ch_by_uid["clickhouse"]["jsonData"]["username"] == "reader"
    assert ch_by_uid["clickhouse"]["secureJsonData"]["password"] == "secret"
    assert "grafana-clickhouse-datasource" in ch_out

    # ClickHouse HTTPS endpoint keeps protocol=http and sets secure=true, and preserves numeric/special password types
    ch_tls_root, _ = _run_grafana_entrypoint(
        tmp_path / "ch_tls",
        "clickhouse",
        {
            "NXTFLOW_CLICKHOUSE_URL": "https://ch.internal:8443",
            "NXTFLOW_CLICKHOUSE_USER": "1234",
            "NXTFLOW_CLICKHOUSE_PASSWORD": '01234"pass',
        },
    )
    ch_tls_ds = yaml.safe_load(
        (ch_tls_root / "provisioning" / "datasources" / "datasources.yaml").read_text(encoding="utf-8")
    )
    ch_tls_entry = next(ds for ds in ch_tls_ds["datasources"] if ds["uid"] == "clickhouse")
    assert ch_tls_entry["jsonData"]["host"] == "ch.internal"
    assert ch_tls_entry["jsonData"]["port"] == 8443
    assert ch_tls_entry["jsonData"]["protocol"] == "http"
    assert ch_tls_entry["jsonData"]["secure"] is True
    assert ch_tls_entry["jsonData"]["username"] == "1234"
    assert ch_tls_entry["secureJsonData"]["password"] == '01234"pass'


def test_grafana_entrypoint_hardening_and_ipv6(tmp_path: Path) -> None:
    # HIGH #6: Reject invalid ClickHouse DB/table identifiers before SQL interpolation
    for env_key, bad_val in (
        ("NXTFLOW_CLICKHOUSE_DATABASE", "bad;db"),
        ("NXTFLOW_CLICKHOUSE_DATABASE", "123bad"),
        ("NXTFLOW_CLICKHOUSE_TABLE", "flows;DROP"),
        ("NXTFLOW_CLICKHOUSE_TABLE", "bad-table"),
    ):
        _, res = _run_grafana_entrypoint(
            tmp_path / f"bad_{env_key}_{bad_val}",
            "clickhouse",
            {env_key: bad_val},
            expect_ok=False,
        )
        assert res.returncode != 0
        assert "Invalid" in res.stderr

    # HIGH #6: Special characters (', ", \, &, /, \r, \n) in NXTFLOW_JOB produce valid JSON across all backends
    special_job = "foo'bar\"baz\\qux&1/2\r\n"
    for backend in ("loki", "victorialogs", "clickhouse"):
        root, _ = _run_grafana_entrypoint(
            tmp_path / f"job_{backend}",
            backend,
            {"NXTFLOW_JOB": special_job},
        )
        raw_dash = (root / "dashboards" / "nxtflow-overview.json").read_text(encoding="utf-8")
        assert "\\'" not in raw_dash
        parsed = json.loads(raw_dash)
        assert parsed["uid"] == "nxtflow-overview"
        if backend == "clickhouse":
            site_var = next(v for v in parsed["templating"]["list"] if v["name"] == "site")
            assert r"""job = 'foo''bar"baz\\qux&1/2'""" in site_var["query"]["rawSql"]
        elif backend == "victorialogs":
            assert """job:="foo'bar\\"baz\\\\qux&1/2\"""" in parsed["panels"][0]["targets"][0]["expr"]
        else:
            assert """job="foo'bar\\"baz\\\\qux&1/2\"""" in parsed["panels"][0]["targets"][0]["expr"]

    # HIGH #6: escape_yaml_dq strips \r and \n so passwords/URLs cannot inject YAML keys
    nl_root, _ = _run_grafana_entrypoint(
        tmp_path / "ch_newlines",
        "clickhouse",
        {
            "NXTFLOW_CLICKHOUSE_URL": "http://ch.internal:8123",
            "NXTFLOW_CLICKHOUSE_PASSWORD": "pass\r\ninjected: true",
        },
    )
    nl_ds = yaml.safe_load((nl_root / "provisioning" / "datasources" / "datasources.yaml").read_text(encoding="utf-8"))
    nl_entry = next(ds for ds in nl_ds["datasources"] if ds["uid"] == "clickhouse")
    assert nl_entry["secureJsonData"]["password"] == "passinjected: true"
    assert "injected" not in nl_entry["secureJsonData"]

    # MEDIUM #4: Bracketed IPv6 URLs parse host & port cleanly
    for label, ch_url, exp_host, exp_port, exp_secure in (
        ("v6_port", "https://[::1]:8443", "::1", 8443, True),
        ("v6_noport", "http://[2001:db8::1]", "2001:db8::1", 8123, False),
    ):
        v6_root, _ = _run_grafana_entrypoint(
            tmp_path / label,
            "clickhouse",
            {"NXTFLOW_CLICKHOUSE_URL": ch_url},
        )
        v6_ds = yaml.safe_load((v6_root / "provisioning" / "datasources" / "datasources.yaml").read_text(encoding="utf-8"))
        v6_entry = next(ds for ds in v6_ds["datasources"] if ds["uid"] == "clickhouse")
        assert v6_entry["jsonData"]["host"] == exp_host
        assert v6_entry["jsonData"]["port"] == exp_port
        assert v6_entry["jsonData"]["secure"] is exp_secure


def test_up_verify_scripts_and_makefile_targets(tmp_path: Path) -> None:
    for script_name in ("up.sh", "verify-stack.sh"):
        script = REPO_ROOT / "scripts" / script_name
        help_res = subprocess.run([str(script), "--help"], capture_output=True, text=True, check=False)
        assert help_res.returncode == 0, help_res.stderr
        assert "victorialogs|loki|clickhouse" in help_res.stdout

        bad_res = subprocess.run([str(script), "--backend", "invalid"], capture_output=True, text=True, check=False)
        assert bad_res.returncode != 0

    verify_script = REPO_ROOT / "scripts" / "verify-stack.sh"
    verify_text = verify_script.read_text(encoding="utf-8")
    iso_dir = tmp_path / "verify_iso"
    (iso_dir / "scripts").mkdir(parents=True)
    iso_script = iso_dir / "scripts" / "verify-stack.sh"
    iso_script.write_text(verify_text, encoding="utf-8")
    iso_script.chmod(0o755)
    (iso_dir / ".env").write_text("NXTFLOW_CLICKHOUSE_DATABASE='bad;db'\n", encoding="utf-8")
    bad_ch = subprocess.run(
        [str(iso_script), "--backend", "clickhouse"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_ch.returncode == 2
    assert "Invalid ClickHouse identifier" in bad_ch.stderr

    assert "escape_logsql_dq" in verify_text
    assert 'query=job:=\\"${JOB_ESCAPED}\\" site:=\\"${SITE_ESCAPED}\\"' in verify_text
    func_start = verify_text.index("escape_logsql_dq() {")
    func_end = verify_text.index("}\n", func_start) + 1
    func_def = verify_text[func_start:func_end]
    esc_res = subprocess.run(
        [
            "bash",
            "-c",
            f'{func_def}\nescape_logsql_dq "$1"',
            "_",
            'a"b\\c\r\n',
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert esc_res.returncode == 0, esc_res.stderr
    assert esc_res.stdout == 'a\\"b\\\\c'

    makefile_text = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    for target in (
        "up-loki:",
        "up-victorialogs:",
        "up-clickhouse:",
        "verify-loki:",
        "verify-victorialogs:",
        "verify-clickhouse:",
    ):
        assert target in makefile_text, f"Missing Makefile target {target}"


def test_demo_flows_packet_encoding() -> None:
    mod = _load_demo_flows_module()
    samples = mod.generate_flow_samples(10)
    assert len(samples) == 10

    v5 = mod.build_netflow_v5_packet(samples, sequence=7, uptime_ms=5000, unix_secs=1700000000)
    ver5, cnt5 = struct.unpack("!HH", v5[:4])
    assert ver5 == 5
    assert cnt5 == 10
    assert len(v5) == 24 + 10 * 48

    v9 = mod.build_netflow_v9_packet(samples, sequence=7, uptime_ms=5000, unix_secs=1700000000)
    ver9, cnt9 = struct.unpack("!HH", v9[:4])
    assert ver9 == 9
    assert cnt9 == 11
    assert len(v9) % 4 == 0
    tpl_id, tpl_len = struct.unpack("!HH", v9[20:24])
    assert tpl_id == 0
    assert tpl_len % 4 == 0
    data_id, data_len = struct.unpack("!HH", v9[20 + tpl_len : 24 + tpl_len])
    assert data_id == 256
    assert data_len % 4 == 0


def test_docs_and_pages_build_includes_docker_compose_and_screenshots(tmp_path: Path) -> None:
    pytest.importorskip("markdown")
    assert (REPO_ROOT / "docs" / "docker-compose.md").is_file()
    for name in ("grafana-overview.png", "grafana-flow-analytics.png", "grafana-overview-full.png"):
        assert (REPO_ROOT / "assets" / "screenshots" / name).is_file()
        assert (REPO_ROOT / "docs" / "assets" / "screenshots" / name).is_file()

    site_dir = tmp_path / "_site"
    res = subprocess.run(
        [__import__("sys").executable, str(REPO_ROOT / ".github" / "scripts" / "sync_gh_pages.py"), str(site_dir)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert (site_dir / "index.html").is_file()
    assert (site_dir / "docker-compose.html").is_file()
    assert (site_dir / "assets" / "screenshots" / "grafana-overview.png").is_file()
    assert (site_dir / "assets" / "screenshots" / "grafana-flow-analytics.png").is_file()
    assert (site_dir / "assets" / "screenshots" / "grafana-overview-full.png").is_file()
