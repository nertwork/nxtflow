"""Unit and integration tests for VictoriaLogs backend client and enricher shipper."""

from __future__ import annotations

import gzip
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Self

import pytest

from nxtflow.backends import BackendError, create_backend_client
from nxtflow.config import NxtflowConfig, escape_logsql_string, load_config, sanitize_logsql_regex
from nxtflow.enricher.app import EnricherPipeline, load_enricher_config
from nxtflow.victorialogs import VictoriaLogsClient, VictoriaLogsError


class _MockVictoriaLogsServer:
    def __init__(self) -> None:
        self.paths: list[str] = []
        self.queries: list[str] = []
        self.headers_seen: list[dict[str, str]] = []
        self.ingested_batches: list[list[dict[str, Any]]] = []
        self.ingest_query_params: list[dict[str, list[str]]] = []
        self.error_mode: str = ""
        self.ingest_mode: str = "ok"
        self.ingest_attempts: int = 0
        self.empty_logs: bool = False
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                parent.paths.append(parsed.path)
                parent.headers_seen.append({k.lower(): v for k, v in self.headers.items()})
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)

                if parsed.path == "/insert/jsonline":
                    parent.ingest_attempts += 1
                    parent.ingest_query_params.append(urllib.parse.parse_qs(parsed.query))
                    if parent.ingest_mode == "503_once" and parent.ingest_attempts == 1:
                        self.send_response(503)
                        self.end_headers()
                        return
                    if parent.ingest_mode == "400":
                        self.send_response(400)
                        self.end_headers()
                        return
                    text = gzip.decompress(raw).decode("utf-8") if self.headers.get("Content-Encoding") == "gzip" else raw.decode("utf-8")
                    rows = [json.loads(line) for line in text.splitlines() if line.strip()]
                    parent.ingested_batches.append(rows)
                    self.send_response(200)
                    self.end_headers()
                    return

                if parent.error_mode == "http500":
                    self.send_response(500)
                    self.send_header("Content-Length", "4")
                    self.end_headers()
                    self.wfile.write(b"boom")
                    return
                if parent.error_mode == "bad_json":
                    self.send_response(200)
                    self.send_header("Content-Length", "8")
                    self.end_headers()
                    self.wfile.write(b"not-json")
                    return
                if parent.error_mode == "non_dict":
                    body = b"[]"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                params = urllib.parse.parse_qs(raw.decode("utf-8"))
                q = params.get("query", [""])[0]
                if q:
                    parent.queries.append(q)

                if parsed.path == "/select/logsql/field_values":
                    body = json.dumps(
                        {"values": [{"value": "edge-a", "hits": 12}, {"value": "edge-b", "hits": 5}]}
                    ).encode("utf-8")
                elif parsed.path == "/select/logsql/stats_query":
                    if "stats by (site, dir)" in q:
                        res = [
                            {"metric": {"site": "edge-a", "dir": "down"}, "value": [1700000000, "2048"]},
                            {"metric": {"site": "edge-a", "dir": "up"}, "value": [1700000000, "1024"]},
                        ]
                    elif "stats by (site)" in q:
                        res = [{"metric": {"site": "edge-a"}, "value": [1700000000, "3072"]}]
                    elif "stats by (src_host, dst_host)" in q:
                        res = [{"metric": {"src_host": "web-1", "dst_host": "cloudflare"}, "value": [1700000000, "1000"]}]
                    elif "stats by (src_host)" in q:
                        res = [{"metric": {"src_host": "web-1"}, "value": [1700000000, "1000"]}]
                    elif "stats by (dst_host)" in q:
                        res = [{"metric": {"dst_host": "cloudflare"}, "value": [1700000000, "1000"]}]
                    elif "stats by (dst_port)" in q:
                        res = [
                            {"metric": {"dst_port": "443"}, "value": [1700000000, "1000"]},
                            {"metric": {"dst_port": "51820"}, "value": [1700000000, "500"]},
                        ]
                    else:
                        res = [{"metric": {}, "value": [1700000000, "1024"]}]
                    body = json.dumps({"status": "success", "data": {"resultType": "vector", "result": res}}).encode(
                        "utf-8"
                    )
                elif parsed.path == "/select/logsql/stats_query_range":
                    body = json.dumps(
                        {
                            "status": "success",
                            "data": {
                                "resultType": "matrix",
                                "result": [{"metric": {}, "values": [[1700000000, "125"], [1700000015, "250"]]}],
                            },
                        }
                    ).encode("utf-8")
                elif parsed.path == "/select/logsql/query":
                    if parent.empty_logs:
                        body = b""
                    else:
                        rows = [
                            {
                                "_time": "2026-01-01T00:00:00.000000000Z",
                                "_msg": "web-1 -> cloudflare-dns :53 UDP 1024B",
                                "job": "nxtflow",
                                "site": "edge-a",
                                "dir": "up",
                                "bytes": "1024",
                                "packets": "4",
                                "src_addr": "192.168.1.10",
                                "dst_addr": "1.1.1.1",
                                "src_host": "web-1",
                                "dst_host": "cloudflare-dns",
                                "proto": "UDP",
                                "src_port": "51000",
                                "dst_port": "53",
                            }
                        ]
                        body = ("\n".join(json.dumps(r) for r in rows) + "\n").encode("utf-8")
                else:
                    self.send_response(404)
                    self.end_headers()
                    return

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._srv.server_address[1]}"

    def __enter__(self) -> Self:
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._srv.shutdown()
        self._srv.server_close()


def test_victorialogs_config_and_escaping(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NXTFLOW_CONFIG_FILE", raising=False)
    monkeypatch.delenv("NXTFLOW_BACKEND", raising=False)
    monkeypatch.delenv("NXTFLOW_LOKI_URL", raising=False)
    assert NxtflowConfig().backend == "victorialogs"
    assert load_config().backend == "victorialogs"
    assert load_enricher_config().shipper_backend == "victorialogs"
    assert isinstance(create_backend_client(NxtflowConfig()), VictoriaLogsClient)

    cfg_file = tmp_path / "vl.yaml"
    cfg_file.write_text(
        """
backend: victorialogs
victorialogs:
  url: https://vl.example.com/
  username: vluser
  password: vlpassword
  bearerToken: vltok
  accountId: "42"
  projectId: "7"
  tlsVerify: false
""",
        encoding="utf-8",
    )
    monkeypatch.delenv("NXTFLOW_CONFIG_FILE", raising=False)
    cfg = load_config(config_file=cfg_file)
    assert cfg.backend == "victorialogs"
    assert cfg.victorialogs_url == "https://vl.example.com"
    assert cfg.victorialogs_user == "vluser"
    assert cfg.victorialogs_password == "vlpassword"
    assert cfg.victorialogs_token == "vltok"
    assert cfg.victorialogs_account_id == "42"
    assert cfg.victorialogs_project_id == "7"
    assert cfg.victorialogs_tls_verify is False
    redacted = cfg.redacted_dict()
    assert redacted["victorialogs_token"] == "***"
    assert redacted["victorialogs_password"] == "***"
    assert isinstance(create_backend_client(cfg), VictoriaLogsClient)

    monkeypatch.setenv("NXTFLOW_BACKEND", "victorialogs")
    monkeypatch.setenv("NXTFLOW_VICTORIALOGS_URL", "http://env-vl:9428/")
    monkeypatch.setenv("NXTFLOW_VICTORIALOGS_USERNAME", "envusr")
    monkeypatch.setenv("NXTFLOW_VICTORIALOGS_PASSWORD", "envpwd")
    monkeypatch.setenv("NXTFLOW_VICTORIALOGS_TOKEN", "envtok")
    monkeypatch.setenv("NXTFLOW_VICTORIALOGS_ACCOUNT_ID", "99")
    monkeypatch.setenv("NXTFLOW_VICTORIALOGS_PROJECT_ID", "11")
    env_cfg = load_config(config_file=cfg_file)
    assert env_cfg.victorialogs_url == "http://env-vl:9428"
    assert env_cfg.victorialogs_user == "envusr"
    assert env_cfg.victorialogs_token == "envtok"
    assert env_cfg.victorialogs_account_id == "99"
    assert env_cfg.victorialogs_project_id == "11"

    assert escape_logsql_string('a"b\\c\n\x00') == 'a\\"b\\\\c'
    assert '"' not in sanitize_logsql_regex('host" OR *') or '\\"' in sanitize_logsql_regex('host" OR *')
    with pytest.raises(ValueError, match="cannot be empty"):
        sanitize_logsql_regex("  \n ")


def test_victorialogs_all_10_query_methods_and_errors(tmp_path: Path) -> None:
    with _MockVictoriaLogsServer() as srv:
        cfg = NxtflowConfig(
            backend="victorialogs",
            victorialogs_url=srv.url,
            victorialogs_token="secret-vl-tok",
            victorialogs_account_id="10",
            victorialogs_project_id="20",
            job="customflow",
        )
        client = create_backend_client(cfg)
        assert isinstance(client, VictoriaLogsClient)

        assert client.check_readiness() == ["edge-a", "edge-b"]
        assert srv.headers_seen[-1]["authorization"] == "Bearer secret-vl-tok"
        assert srv.headers_seen[-1]["accountid"] == "10"
        assert srv.headers_seen[-1]["projectid"] == "20"

        st = client.get_status_data("5m")
        assert st["backend"] == "victorialogs"
        assert st["sites_registered"] == ["edge-a", "edge-b"]
        assert st["active_streams"] == 2
        assert st["expected_streams"] == 6

        summary = client.get_summary_data("15m", site_val="edge-a")
        assert summary["download"]["bytes"] == 1024.0
        assert summary["download"]["p95_bps"] == 2000.0
        assert summary["download"]["max_bps"] == 2000.0
        assert summary["by_site"]["edge-a"]["bytes"] == 3072.0

        top_src = client.get_top_data("src_host", n=5)
        assert top_src[0]["name"] == "web-1"
        assert top_src[0]["bits"] == 8000.0
        assert top_src[0]["bytes"] == 1000.0
        assert any('NOT src_host:="multicast"' in q for q in srv.queries)

        top_dst = client.get_top_data("dst_host", n=5)
        assert top_dst[0]["name"] == "cloudflare"
        with pytest.raises(ValueError, match="Unsupported top field"):
            client.get_top_data("src_addr")

        conns = client.get_top_connections_data(n=5)
        assert conns[0]["src"] == "web-1" and conns[0]["dst"] == "cloudflare"

        ports = client.get_top_ports_data(n=10)
        assert [p["port"] for p in ports] == ["443", "51820"]

        host = client.get_host_data("web-1")
        assert host is not None and host["flows"] == 1 and host["bytes"] == 1024
        assert host["ips"] == [{"ip": "192.168.1.10", "bytes": 1024}]

        sessions = client.get_sessions_data("web-1")
        assert sessions[0]["dst"] == "cloudflare-dns" and sessions[0]["bytes"] == 1024
        assert sessions[0]["src_addr"] == "192.168.1.10"
        assert sessions[0]["dst_addr"] == "1.1.1.1"

        total, rows = client.get_search_data("cloudflare", n=5)
        assert total == 1 and rows[0]["dst_port"] == 53 and rows[0]["bytes"] == 1024

        total_lan, _ = client.get_search_data("", n=5, site_val="edge-a", dir_val="lan")
        assert total_lan == 1
        assert 'dir:="lan"' in srv.queries[-1] and 'site:="edge-a"' in srv.queries[-1]
        assert "OR" not in srv.queries[-1]

        total_pair, _ = client.get_search_data("web-1", n=5, dir_val="up", peer_term="cloudflare")
        assert total_pair == 1
        assert 'dir:="up"' in srv.queries[-1]
        assert srv.queries[-1].count("src_host:~") == 2

        directory = client.get_directory_data()
        assert directory == {"1.1.1.1": "cloudflare-dns", "192.168.1.10": "web-1"}

        srv.empty_logs = True
        assert client.get_host_data("missing") is None

        srv.error_mode = "http500"
        with pytest.raises(VictoriaLogsError, match="HTTP 500"):
            client.check_readiness()

        srv.error_mode = "bad_json"
        with pytest.raises(VictoriaLogsError, match="Invalid JSON"):
            client.check_readiness()

        srv.error_mode = "non_dict"
        with pytest.raises(VictoriaLogsError, match="non-object JSON"):
            client.check_readiness()

    with pytest.raises(VictoriaLogsError, match="Invalid TLS configuration"):
        VictoriaLogsClient(NxtflowConfig(backend="victorialogs", tls_verify=str(tmp_path / "missing-ca.pem")))
    assert issubclass(VictoriaLogsError, BackendError)


def test_enricher_victorialogs_shipper_ingest_retry_and_metrics(tmp_path: Path) -> None:
    cfg_path = tmp_path / "enricher.yaml"
    with _MockVictoriaLogsServer() as srv:
        cfg_path.write_text(
            f"""
collector:
  site: site-vl
  job: vljob
  includeSamplerLabel: true
ingest:
  http:
    enabled: false
metrics:
  listenAddr: 127.0.0.1:0
resolution:
  rdns:
    enabled: false
  staticHosts:
    192.168.1.10: web-1
shipper:
  backend: victorialogs
  victorialogs:
    url: {srv.url}
    username: vl-u
    password: vl-p
    accountId: "12"
    projectId: "34"
    batchMaxEntries: 5
    batchMaxWaitSeconds: 0.05
    maxRetries: 2
    initialBackoffSeconds: 0.01
    maxBackoffSeconds: 0.02
""",
            encoding="utf-8",
        )
        cfg = load_enricher_config(config_file=cfg_path)
        assert cfg.shipper_backend == "victorialogs"
        assert cfg.batch_max_entries == 5

        srv.ingest_mode = "503_once"
        pipeline = EnricherPipeline(cfg)
        try:
            pipeline.ingest_records(
                [
                    {
                        "src_addr": "192.168.1.10",
                        "dst_addr": "8.8.8.8",
                        "bytes": 1500,
                        "packets": 3,
                        "proto": 17,
                        "src_port": 51000,
                        "dst_port": 53,
                        "sampler_address": "10.0.0.1",
                        "time_received_ns": 1700000000_123456789,
                    }
                ]
            )
            pipeline.flush()
            assert len(srv.ingested_batches) == 1
            row = srv.ingested_batches[0][0]
            assert row["_time"] == "2023-11-14T22:13:20.123456789Z"
            assert row["_msg"] == "web-1 -> google-dns :53 UDP 1500B"
            assert row["job"] == "vljob"
            assert row["site"] == "site-vl"
            assert row["dir"] == "up"
            assert row["sampler_address"] == "10.0.0.1"
            assert srv.ingest_query_params[0]["_stream_fields"] == ["job,site,dir"]
            assert srv.ingest_query_params[0]["_time_field"] == ["_time"]
            assert srv.ingest_query_params[0]["_msg_field"] == ["_msg"]
            assert srv.headers_seen[-1]["accountid"] == "12"
            assert srv.headers_seen[-1]["projectid"] == "34"
            assert srv.headers_seen[-1]["authorization"].startswith("Basic ")

            srv.ingest_mode = "400"
            pipeline.ingest_records(
                [
                    {
                        "src_addr": "192.168.1.10",
                        "dst_addr": "8.8.8.8",
                        "bytes": 100,
                        "packets": 1,
                        "proto": "TCP",
                        "src_port": 1000,
                        "dst_port": 443,
                    }
                ]
            )
            pipeline.flush()

            metrics_text = pipeline.metrics.render().decode("utf-8")
            assert 'nxtflow_backend_push_requests_total{backend="victorialogs",status="5xx"} 1.0' in metrics_text
            assert 'nxtflow_backend_push_requests_total{backend="victorialogs",status="2xx"} 1.0' in metrics_text
            assert 'nxtflow_backend_push_requests_total{backend="victorialogs",status="4xx"} 1.0' in metrics_text
            assert 'nxtflow_backend_push_errors_total{backend="victorialogs"} 1.0' in metrics_text
        finally:
            pipeline.stop()


def test_victorialogs_hardening_regressions(monkeypatch: pytest.MonkeyPatch) -> None:
    # HIGH #5: NXTFLOW_VICTORIALOGS_TLS_VERIFY parsed from env & exposed in redacted_dict()
    monkeypatch.setenv("NXTFLOW_VICTORIALOGS_TLS_VERIFY", "false")
    cfg_env = load_config()
    assert cfg_env.victorialogs_tls_verify is False
    assert cfg_env.redacted_dict()["victorialogs_tls_verify"] is False
    monkeypatch.setenv("NXTFLOW_VICTORIALOGS_TLS_VERIFY", "")
    assert load_config().victorialogs_tls_verify is None

    # MEDIUM #5: reject CR/LF/NUL in header-bound config values & strip userinfo in URLs
    with pytest.raises(ValueError, match="CR, LF, and NUL"):
        NxtflowConfig(victorialogs_token="tok\r\nBad: 1")
    with pytest.raises(ValueError, match="CR, LF, and NUL"):
        load_config(victorialogs_account_id="10\n", victorialogs_project_id="20")

    bad_url_cfg = NxtflowConfig(
        backend="victorialogs",
        victorialogs_url="http://alice:redactme@127.0.0.1:1",
    )
    assert bad_url_cfg.redacted_dict()["victorialogs_url"] == "http://127.0.0.1:1"
    with pytest.raises(VictoriaLogsError) as err_exc:
        VictoriaLogsClient(bad_url_cfg).check_readiness()
    assert "redactme" not in str(err_exc.value)
    assert "http://127.0.0.1:1" in str(err_exc.value)

    with _MockVictoriaLogsServer() as srv:
        from unittest.mock import patch

        parsed = urllib.parse.urlparse(srv.url)
        authed_url = f"http://alice:redactme@{parsed.netloc}"
        st_client = VictoriaLogsClient(NxtflowConfig(backend="victorialogs", victorialogs_url=authed_url))
        with patch.object(st_client, "request_json", return_value={}):
            assert st_client.get_status_data()["url"] == srv.url

        # MEDIUM #2: top-ports uses <10000 port filter
        client = VictoriaLogsClient(NxtflowConfig(backend="victorialogs", victorialogs_url=srv.url))
        client.get_top_ports_data(n=5)
        assert any("dst_port:>0 dst_port:<10000" in q for q in srv.queries)


def test_victorialogs_dynamic_exclude_hosts_and_share_recalculation() -> None:
    import re

    flows = [
        {
            "_time": "2026-01-01T00:00:00.000000000Z",
            "job": "nxtflow",
            "site": "edge-a",
            "dir": "up",
            "bytes": "800",
            "packets": "8",
            "src_addr": "192.168.1.20",
            "dst_addr": "149.137.136.9",
            "src_host": "pxbu01",
            "dst_host": "backblaze",
            "proto": "TCP",
            "src_port": "51000",
            "dst_port": "443",
        },
        {
            "_time": "2026-01-01T00:00:01.000000000Z",
            "job": "nxtflow",
            "site": "edge-a",
            "dir": "up",
            "bytes": "150",
            "packets": "2",
            "src_addr": "192.168.1.10",
            "dst_addr": "1.1.1.1",
            "src_host": "web-1",
            "dst_host": "cloudflare",
            "proto": "TCP",
            "src_port": "51001",
            "dst_port": "443",
        },
        {
            "_time": "2026-01-01T00:00:02.000000000Z",
            "job": "nxtflow",
            "site": "edge-a",
            "dir": "up",
            "bytes": "50",
            "packets": "1",
            "src_addr": "192.168.1.30",
            "dst_addr": "140.82.112.3",
            "src_host": "laptop",
            "dst_host": "github",
            "proto": "TCP",
            "src_port": "51002",
            "dst_port": "22",
        },
    ]
    queries: list[str] = []

    def _active_flows(q: str) -> list[dict[str, str]]:
        excluded = set(re.findall(r'(?:NOT |-)src_host:="([^"]+)"', q))
        excluded |= set(re.findall(r'(?:NOT |-)dst_host:="([^"]+)"', q))
        return [f for f in flows if f["src_host"] not in excluded and f["dst_host"] not in excluded]

    class DynamicVLHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            q = urllib.parse.parse_qs(raw).get("query", [""])[0]
            queries.append(q)
            active = _active_flows(q)

            if parsed.path == "/select/logsql/stats_query":
                if "stats by (src_host, dst_host)" in q:
                    res = [
                        {"metric": {"src_host": f["src_host"], "dst_host": f["dst_host"]}, "value": [1, f["bytes"]]}
                        for f in active
                    ]
                elif "stats by (src_host)" in q:
                    res = [{"metric": {"src_host": f["src_host"]}, "value": [1, f["bytes"]]} for f in active]
                elif "stats by (dst_host)" in q:
                    res = [{"metric": {"dst_host": f["dst_host"]}, "value": [1, f["bytes"]]} for f in active]
                elif "stats by (dst_port)" in q:
                    by_port: dict[str, int] = {}
                    for f in active:
                        by_port[f["dst_port"]] = by_port.get(f["dst_port"], 0) + int(f["bytes"])
                    res = [{"metric": {"dst_port": k}, "value": [1, str(v)]} for k, v in by_port.items()]
                else:
                    total_bytes = sum(int(f["bytes"]) for f in active)
                    res = [{"metric": {}, "value": [1, str(total_bytes)]}]
                body = json.dumps({"status": "success", "data": {"resultType": "vector", "result": res}}).encode("utf-8")
            else:
                body = ("\n".join(json.dumps(f) for f in active) + "\n").encode("utf-8")

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), DynamicVLHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        client = VictoriaLogsClient(
            NxtflowConfig(backend="victorialogs", victorialogs_url=f"http://127.0.0.1:{srv.server_address[1]}")
        )

        baseline = client.get_top_data("src_host")
        assert [r["name"] for r in baseline] == ["pxbu01", "web-1", "laptop"]
        assert baseline[0]["share_pct"] == 80.0

        filtered_src = client.get_top_data("src_host", exclude_hosts=["backblaze"])
        assert [r["name"] for r in filtered_src] == ["web-1", "laptop"]
        assert [r["share_pct"] for r in filtered_src] == [75.0, 25.0]
        assert 'NOT src_host:="backblaze" NOT dst_host:="backblaze"' in queries[-2]
        assert 'NOT src_host:="backblaze" NOT dst_host:="backblaze"' in queries[-1]

        filtered_conns = client.get_top_connections_data(exclude_hosts=["backblaze"])
        assert [(r["src"], r["dst"]) for r in filtered_conns] == [("web-1", "cloudflare"), ("laptop", "github")]
        assert [r["share_pct"] for r in filtered_conns] == [75.0, 25.0]

        filtered_ports = client.get_top_ports_data(exclude_hosts=["backblaze"])
        assert [r["port"] for r in filtered_ports] == ["443", "22"]
        assert [r["share_pct"] for r in filtered_ports] == [75.0, 25.0]
        assert '-src_host:="backblaze" -dst_host:="backblaze"' in queries[-1]

        total, rows = client.get_search_data("", exclude_hosts=["backblaze", "fastly"])
        assert total == 2
        assert all(r["dst_host"] != "backblaze" for r in rows)
        assert '-src_host:="backblaze" -dst_host:="backblaze"' in queries[-1]
        assert '-src_host:="fastly" -dst_host:="fastly"' in queries[-1]
    finally:
        srv.shutdown()
        srv.server_close()
