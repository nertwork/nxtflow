"""Unit tests for nxtflow-ui Starlette dashboard server, endpoints, validation, and CLI args."""

from __future__ import annotations

from importlib import resources
from unittest.mock import MagicMock, patch

import pytest
from starlette.testclient import TestClient

from nxtflow import __version__
from nxtflow.backends import BackendError
from nxtflow.clickhouse import ClickHouseError
from nxtflow.config import NxtflowConfig
from nxtflow.loki import LokiError
from nxtflow.ui.app import create_app, parse_args
from nxtflow.victorialogs import VictoriaLogsError


def _make_mock_client() -> MagicMock:
    client = MagicMock()
    client.get_status_data.return_value = {
        "loki_url": "http://localhost:3100",
        "job": "nxtflow",
        "sites_registered": ["home1", "dhc1"],
        "active_streams": 6,
        "expected_streams": 6,
        "site_bytes": {"home1": 1024000.0, "dhc1": 512000.0},
        "streams": {"home1/down": 700000.0, "home1/up": 200000.0, "home1/lan": 124000.0},
        "range": "5m",
    }
    client.get_summary_data.return_value = {
        "download": {"bytes": 700000.0, "bps": 18666.7, "p95_bps": 24000.0, "max_bps": 30000.0, "share_pct": 70.0},
        "upload": {"bytes": 200000.0, "bps": 5333.3, "p95_bps": 8000.0, "max_bps": 10000.0, "share_pct": 20.0},
        "lan": {"bytes": 100000.0, "bps": 2666.7, "p95_bps": 4000.0, "max_bps": 5000.0, "share_pct": 10.0},
        "total": {"bytes": 1000000.0, "bps": 26666.7, "p95_bps": 32000.0, "max_bps": 40000.0, "share_pct": 100.0},
        "by_site": {"home1": {"bytes": 1000000.0, "bps": 26666.7, "share_pct": 100.0}},
        "window": {"range": "15m", "rate_window": "1m", "site": "all", "dir": "all"},
    }
    client.get_top_data.return_value = [
        {"name": "nas", "bits": 800000.0, "bytes": 100000.0, "share_pct": 80.0},
    ]
    client.get_top_connections_data.return_value = [
        {"src": "nas", "dst": "cloudflare", "bits": 640000.0, "bytes": 80000.0, "share_pct": 64.0},
    ]
    client.get_top_ports_data.return_value = [
        {"port": "443", "bits": 640000.0, "bytes": 80000.0, "share_pct": 80.0},
    ]
    client.get_host_data.return_value = {
        "host": "nas",
        "flows": 12,
        "bytes": 100000,
        "direction": {"down": 8, "up": 4},
        "sites": {"home1": 12},
        "top_peers": [{"name": "cloudflare", "bytes": 80000}],
        "top_ports": [{"port": 443, "bytes": 80000}],
    }
    client.get_sessions_data.return_value = [
        {"site": "home1", "src": "nas", "dst": "cloudflare", "port": "443", "proto": "TCP", "flows": 8, "bytes": 80000},
    ]
    client.get_search_data.return_value = (
        2,
        [{"site": "home1", "dir": "down", "src_host": "cloudflare", "dst_host": "nas", "dst_port": 443, "proto": "TCP", "bytes": 4096}],
    )
    client.get_directory_data.return_value = {"192.168.1.50": "nas", "1.1.1.1": "cloudflare"}
    return client


def test_ui_serves_html_and_healthz_across_backends() -> None:
    default_client = TestClient(create_app(NxtflowConfig()))
    default_health = default_client.get("/healthz")
    assert default_health.status_code == 200
    assert default_health.json() == {
        "status": "ok",
        "service": "nxtflow-ui",
        "version": __version__,
        "backend": "victorialogs",
    }

    for backend in ("loki", "victorialogs", "clickhouse"):
        app = create_app(NxtflowConfig(backend=backend))
        client = TestClient(app)

        html_resp = client.get("/")
        assert html_resp.status_code == 200
        assert html_resp.headers["content-type"].startswith("text/html")
        assert "charset=utf-8" in html_resp.headers["content-type"].lower()
        assert "nxtflow" in html_resp.text
        assert "echarts@5" in html_resp.text
        assert "explorer-sort-toggle" in html_resp.text
        assert "drawer-ips" in html_resp.text
        assert 'id="app-version"' in html_resp.text
        assert "setVersionBadge" in html_resp.text
        assert 'href="/favicon.svg"' in html_resp.text
        assert 'href="/favicon.ico"' in html_resp.text
        assert ".innerHTML" not in html_resp.text

        fav_svg = client.get("/favicon.svg")
        assert fav_svg.status_code == 200
        assert fav_svg.headers["content-type"].startswith("image/svg+xml")
        assert b"<svg" in fav_svg.content

        fav_ico = client.get("/favicon.ico")
        assert fav_ico.status_code == 200
        assert fav_ico.headers["content-type"].startswith("image/png")
        assert fav_ico.content[:8] == b"\x89PNG\r\n\x1a\n"

        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.json() == {
            "status": "ok",
            "service": "nxtflow-ui",
            "version": __version__,
            "backend": backend,
        }

    # Verify package resource static files are discoverable via importlib.resources
    static_dir = resources.files("nxtflow.ui").joinpath("static")
    assert static_dir.joinpath("index.html").is_file()
    assert static_dir.joinpath("favicon.svg").is_file()
    assert static_dir.joinpath("favicon.png").is_file()


def test_ui_all_api_endpoints_and_cache_control() -> None:
    mock_client = _make_mock_client()
    app = create_app(NxtflowConfig(backend="loki"))
    http = TestClient(app)

    with patch("nxtflow.ui.app.create_backend_client", return_value=mock_client):
        r_status = http.get("/api/status?range=5m")
        assert r_status.status_code == 200
        assert r_status.headers["cache-control"] == "no-store"
        assert r_status.json()["backend"] == "loki"
        assert r_status.json()["version"] == __version__
        assert r_status.json()["active_streams"] == 6
        mock_client.get_status_data.assert_called_with(range_str="5m")

        mock_client.get_status_data.return_value = {
            **mock_client.get_status_data.return_value,
            "backend": "victorialogs",
        }
        r_status_with_backend = http.get("/api/status?range=5m")
        assert r_status_with_backend.status_code == 200
        assert r_status_with_backend.json()["backend"] == "victorialogs"
        assert r_status_with_backend.json()["version"] == __version__

        r_sum = http.get("/api/summary?range=15m&site=&dir=")
        assert r_sum.status_code == 200
        assert r_sum.headers["cache-control"] == "no-store"
        assert r_sum.json()["total"]["bytes"] == 1000000.0
        mock_client.get_summary_data.assert_called_with(range_str="15m", dir_val=None, site_val=None)

        r_sum_filtered = http.get("/api/summary?range=1h&site=home1&dir=down")
        assert r_sum_filtered.status_code == 200
        mock_client.get_summary_data.assert_called_with(range_str="1h", dir_val="down", site_val="home1")

        r_src = http.get("/api/top-sources?range=15m&site=home1&dir=up&limit=999")
        assert r_src.status_code == 200
        assert r_src.headers["cache-control"] == "no-store"
        assert r_src.json()[0]["name"] == "nas"
        mock_client.get_top_data.assert_called_with(
            "src_host", n=100, range_str="15m", dir_val="up", site_val="home1"
        )

        r_dst = http.get("/api/top-destinations?range=15m&limit=0")
        assert r_dst.status_code == 200
        mock_client.get_top_data.assert_called_with(
            "dst_host", n=1, range_str="15m", dir_val=None, site_val=None
        )

        r_conn = http.get("/api/top-connections?range=15m&site=&dir=&limit=25")
        assert r_conn.status_code == 200
        assert r_conn.json()[0]["src"] == "nas"
        mock_client.get_top_connections_data.assert_called_with(
            n=25, range_str="15m", dir_val=None, site_val=None
        )

        r_ports = http.get("/api/top-ports?range=15m&limit=15")
        assert r_ports.status_code == 200
        assert r_ports.json()[0]["port"] == "443"
        mock_client.get_top_ports_data.assert_called_with(
            n=15, range_str="15m", dir_val=None, site_val=None
        )

        r_host = http.get("/api/host?target=nas&range=15m&site=home1")
        assert r_host.status_code == 200
        assert r_host.json()["flows"] == 12
        mock_client.get_host_data.assert_called_with(name="nas", range_str="15m", site_val="home1")

        mock_client.get_host_data.return_value = None
        r_host_empty = http.get("/api/host?target=unknown-host&range=15m")
        assert r_host_empty.status_code == 200
        assert r_host_empty.json()["host"] == "unknown-host"
        assert r_host_empty.json()["flows"] == 0
        assert r_host_empty.json()["top_peers"] == []

        r_sess = http.get("/api/sessions?target=nas&range=15m&site=&limit=50")
        assert r_sess.status_code == 200
        assert r_sess.json()[0]["port"] == "443"
        mock_client.get_sessions_data.assert_called_with(
            name="nas", range_str="15m", site_val=None, limit=50
        )

        r_search = http.get("/api/search?q=cloudflare&range=15m&site=&limit=50")
        assert r_search.status_code == 200
        assert r_search.json()["term"] == "cloudflare"
        assert r_search.json()["dir"] is None
        assert r_search.json()["peer"] is None
        assert r_search.json()["total_sampled"] == 2
        assert len(r_search.json()["flows"]) == 1
        mock_client.get_search_data.assert_called_with(
            term="cloudflare", range_str="15m", n=50, site_val=None, dir_val=None, peer_term=None
        )

        r_search_empty_q = http.get("/api/search?q=&dir=lan&site=site-a&range=1h&limit=25")
        assert r_search_empty_q.status_code == 200
        assert r_search_empty_q.json()["term"] == ""
        assert r_search_empty_q.json()["dir"] == "lan"
        mock_client.get_search_data.assert_called_with(
            term="", range_str="1h", n=25, site_val="site-a", dir_val="lan", peer_term=None
        )

        r_search_omitted_q = http.get("/api/search?dir=down&peer=workstation-1&range=15m")
        assert r_search_omitted_q.status_code == 200
        assert r_search_omitted_q.json()["term"] == ""
        assert r_search_omitted_q.json()["dir"] == "down"
        assert r_search_omitted_q.json()["peer"] == "workstation-1"
        mock_client.get_search_data.assert_called_with(
            term="", range_str="15m", n=50, site_val=None, dir_val="down", peer_term="workstation-1"
        )

        r_dir = http.get("/api/directory?range=15m&site=&limit=500")
        assert r_dir.status_code == 200
        assert r_dir.json()["192.168.1.50"] == "nas"
        mock_client.get_directory_data.assert_called_with(
            range_str="15m", site_val=None, limit=500
        )


def test_ui_validation_errors_return_400_with_no_store() -> None:
    mock_client = _make_mock_client()
    app = create_app(NxtflowConfig())
    http = TestClient(app)

    invalid_requests = [
        "/api/status?range=99d",
        "/api/status?range=",
        "/api/summary?range=invalid",
        "/api/summary?range=15m&dir=sideways",
        "/api/top-sources?range=15m&limit=abc",
        "/api/top-destinations?range=15m&dir=bad",
        "/api/top-connections?range=0m",
        "/api/top-ports?range=15m&limit=notint",
        "/api/host?range=15m",
        "/api/host?target=%20%20&range=15m",
        "/api/host?target=nas%0a&range=15m",
        "/api/sessions?range=15m",
        "/api/sessions?target=&range=15m",
        "/api/search?dir=sideways&range=15m",
        "/api/search?q=nas%0a&range=15m",
        "/api/search?peer=nas%0a&range=15m",
        "/api/summary?range=15m&site=home1%0d",
        "/api/directory?range=15m&limit=xyz",
    ]

    with patch("nxtflow.ui.app.create_backend_client", return_value=mock_client):
        for url in invalid_requests:
            resp = http.get(url)
            assert resp.status_code == 400, f"Expected 400 for {url}, got {resp.status_code}: {resp.text}"
            assert resp.headers.get("cache-control") == "no-store"
            assert "error" in resp.json()


def test_ui_backend_errors_return_502_with_no_store() -> None:
    for backend, err_cls in (
        ("loki", LokiError),
        ("victorialogs", VictoriaLogsError),
        ("clickhouse", ClickHouseError),
        ("loki", BackendError),
        ("loki", OSError),
    ):
        mock_client = _make_mock_client()
        mock_client.get_status_data.side_effect = err_cls(f"{backend} unreachable")
        mock_client.get_summary_data.side_effect = err_cls(f"{backend} timeout")
        mock_client.get_search_data.side_effect = err_cls(f"{backend} query failed")

        app = create_app(NxtflowConfig(backend=backend))
        http = TestClient(app)

        with patch("nxtflow.ui.app.create_backend_client", return_value=mock_client):
            for url in ("/api/status", "/api/summary", "/api/search?q=443"):
                resp = http.get(url)
                assert resp.status_code == 502, f"Expected 502 for {url} on {err_cls.__name__}"
                assert resp.headers.get("cache-control") == "no-store"
                assert "error" in resp.json()


def test_ui_invalid_tls_config_returns_502(tmp_path) -> None:
    bad_cfg = NxtflowConfig(tls_verify=str(tmp_path / "missing-ca.pem"))
    app = create_app(bad_cfg)
    http = TestClient(app)

    resp = http.get("/api/status")
    assert resp.status_code == 502
    assert resp.headers.get("cache-control") == "no-store"
    assert "Invalid TLS configuration" in resp.json()["error"]


def test_ui_parse_args_and_env_overrides(monkeypatch) -> None:
    monkeypatch.delenv("NXTFLOW_UI_HOST", raising=False)
    monkeypatch.delenv("NXTFLOW_UI_PORT", raising=False)

    defaults = parse_args([])
    assert defaults.host == "127.0.0.1"
    assert defaults.port == 8080
    assert defaults.backend is None

    cli = parse_args(["--host", "0.0.0.0", "--port", "9095", "--backend", "clickhouse"])
    assert cli.host == "0.0.0.0"
    assert cli.port == 9095
    assert cli.backend == "clickhouse"

    monkeypatch.setenv("NXTFLOW_UI_HOST", "0.0.0.0")
    monkeypatch.setenv("NXTFLOW_UI_PORT", "8888")
    env_args = parse_args([])
    assert env_args.host == "0.0.0.0"
    assert env_args.port == 8888

    for bad_port in ("tcp://10.96.12.34:8080", "\u00b2", "\u0662", "0", "65536", "-1", "abc", ""):
        monkeypatch.setenv("NXTFLOW_UI_PORT", bad_port)
        assert parse_args([]).port == 8080

    monkeypatch.setenv("NXTFLOW_UI_HOST", "tcp://10.96.12.34:8080")
    assert parse_args([]).host == "127.0.0.1"

    for bad_cli_port in ("0", "65536", "-1", "abc", "\u00b2"):
        with pytest.raises(SystemExit) as exc_info:
            parse_args(["--port", bad_cli_port])
        assert exc_info.value.code == 2


def test_ui_exclude_param_validation_forwarding_and_theme_controls() -> None:
    mock_client = _make_mock_client()
    app = create_app(NxtflowConfig(backend="loki"))
    http = TestClient(app)

    html = http.get("/").text
    assert ".innerHTML" not in html
    for marker in (
        "exclude-chips",
        "exclude-form",
        "exclude-input",
        "drawer-exclude-btn",
        "theme-toggle",
        ':root[data-theme="light"]',
    ):
        assert marker in html

    with patch("nxtflow.ui.app.create_backend_client", return_value=mock_client):
        r_src = http.get("/api/top-sources?range=15m&exclude=backblaze,%20fastly,%20backblaze")
        assert r_src.status_code == 200
        mock_client.get_top_data.assert_called_with(
            "src_host",
            n=15,
            range_str="15m",
            dir_val=None,
            site_val=None,
            exclude_hosts=["backblaze", "fastly"],
        )

        r_dst = http.get("/api/top-destinations?range=15m&exclude=backblaze&exclude=fastly")
        assert r_dst.status_code == 200
        mock_client.get_top_data.assert_called_with(
            "dst_host",
            n=15,
            range_str="15m",
            dir_val=None,
            site_val=None,
            exclude_hosts=["backblaze", "fastly"],
        )

        r_conn = http.get("/api/top-connections?range=15m&exclude=backblaze")
        assert r_conn.status_code == 200
        mock_client.get_top_connections_data.assert_called_with(
            n=25,
            range_str="15m",
            dir_val=None,
            site_val=None,
            exclude_hosts=["backblaze"],
        )

        r_ports = http.get("/api/top-ports?range=15m&exclude=backblaze,fastly")
        assert r_ports.status_code == 200
        mock_client.get_top_ports_data.assert_called_with(
            n=15,
            range_str="15m",
            dir_val=None,
            site_val=None,
            exclude_hosts=["backblaze", "fastly"],
        )

        r_search = http.get("/api/search?q=443&range=15m&exclude=backblaze")
        assert r_search.status_code == 200
        mock_client.get_search_data.assert_called_with(
            term="443",
            range_str="15m",
            n=50,
            site_val=None,
            dir_val=None,
            peer_term=None,
            exclude_hosts=["backblaze"],
        )

        r_empty = http.get("/api/top-sources?range=15m&exclude=%20,%20")
        assert r_empty.status_code == 200
        mock_client.get_top_data.assert_called_with(
            "src_host", n=15, range_str="15m", dir_val=None, site_val=None
        )

        too_many = ",".join(f"host-{i}" for i in range(21))
        for bad_url in (
            "/api/top-sources?exclude=backblaze%0a",
            f"/api/top-destinations?exclude={too_many}",
            f"/api/search?exclude={'a' * 254}",
        ):
            bad_resp = http.get(bad_url)
            assert bad_resp.status_code == 400
            assert bad_resp.headers.get("cache-control") == "no-store"
            assert "error" in bad_resp.json()
