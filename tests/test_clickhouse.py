"""Unit and integration tests for ClickHouse backend client and enricher shipper."""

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
from nxtflow.clickhouse import ClickHouseClient, ClickHouseError
from nxtflow.config import NxtflowConfig, load_config, parse_ttl_days, validate_sql_identifier
from nxtflow.enricher.app import EnricherConfig, EnricherPipeline, load_enricher_config


class _MockClickHouseServer:
    def __init__(self) -> None:
        self.ddl_queries: list[str] = []
        self.sql_queries: list[str] = []
        self.query_params: list[dict[str, list[str]]] = []
        self.headers_seen: list[dict[str, str]] = []
        self.inserted_rows: list[dict[str, Any]] = []
        self.error_mode: str = ""
        self.select_site_error: str = ""
        self.ingest_mode: str = "ok"
        self.ingest_attempts: int = 0
        self.empty_rows: bool = False
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                parent.query_params.append(qs)
                parent.headers_seen.append({k.lower(): v for k, v in self.headers.items()})
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                if self.headers.get("Content-Encoding") == "gzip":
                    body_text = gzip.decompress(raw).decode("utf-8")
                else:
                    body_text = raw.decode("utf-8")

                url_query = qs.get("query", [""])[0]
                if url_query.startswith("INSERT INTO"):
                    parent.ingest_attempts += 1
                    if parent.ingest_mode == "503_once" and parent.ingest_attempts == 1:
                        self.send_response(503)
                        self.end_headers()
                        return
                    if parent.ingest_mode == "400":
                        self.send_response(400)
                        self.end_headers()
                        return
                    for line in body_text.splitlines():
                        if line.strip():
                            parent.inserted_rows.append(json.loads(line))
                    self.send_response(200)
                    self.end_headers()
                    return

                if body_text.startswith(("CREATE DATABASE", "CREATE TABLE")):
                    parent.ddl_queries.append(body_text)
                    if parent.ingest_mode == "ddl_fail":
                        self.send_response(500)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.end_headers()
                    return

                if parent.error_mode == "http500":
                    self.send_response(500)
                    self.send_header("Content-Length", "4")
                    self.end_headers()
                    self.wfile.write(b"boom")
                    return
                if parent.error_mode == "exception":
                    resp_body = json.dumps({"exception": "Code: 60. DB::Exception: Table missing"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.end_headers()
                    self.wfile.write(resp_body)
                    return
                if parent.error_mode == "bad_json":
                    self.send_response(200)
                    self.send_header("Content-Length", "7")
                    self.end_headers()
                    self.wfile.write(b"{broken")
                    return

                parent.sql_queries.append(body_text)
                if "SELECT DISTINCT site" in body_text and parent.select_site_error:
                    resp_body = json.dumps({"exception": parent.select_site_error}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.end_headers()
                    self.wfile.write(resp_body)
                    return
                if parent.empty_rows:
                    data: list[dict[str, Any]] = []
                elif "SELECT 1 FORMAT JSON" == body_text:
                    data = [{"1": 1}]
                elif "SELECT DISTINCT site" in body_text:
                    data = [{"site": "edge-a"}, {"site": "edge-b"}]
                elif "SELECT site, dir, sum(bytes)" in body_text:
                    data = [
                        {"site": "edge-a", "dir": "down", "total_bytes": "2048"},
                        {"site": "edge-a", "dir": "up", "total_bytes": "1024"},
                    ]
                elif "SELECT site, sum(bytes)" in body_text:
                    data = [{"site": "edge-a", "total_bytes": "3072"}]
                elif "toStartOfInterval(ts" in body_text:
                    data = [
                        {"bucket": "2026-01-01 00:00:00", "bps": 1000.0},
                        {"bucket": "2026-01-01 00:00:15", "bps": 2000.0},
                    ]
                elif "SELECT src_host AS name" in body_text:
                    data = [{"name": "web-1", "total_bytes": "1000"}]
                elif "SELECT dst_host AS name" in body_text:
                    data = [{"name": "cloudflare", "total_bytes": "1000"}]
                elif "SELECT src_host, dst_host, sum(bytes)" in body_text:
                    data = [{"src_host": "web-1", "dst_host": "cloudflare", "total_bytes": "1000"}]
                elif "SELECT dst_port, sum(bytes)" in body_text:
                    data = [{"dst_port": 443, "total_bytes": "1000"}, {"dst_port": 51820, "total_bytes": "500"}]
                elif "SELECT sum(bytes) AS total_bytes" in body_text:
                    data = [{"total_bytes": "1024"}]
                elif "GROUP BY site, src_host, dst_host, dst_port, proto" in body_text:
                    data = [
                        {
                            "site": "edge-a",
                            "src_host": "web-1",
                            "dst_host": "cloudflare-dns",
                            "src_addr": "192.168.1.10",
                            "dst_addr": "1.1.1.1",
                            "dst_port": 53,
                            "proto": "UDP",
                            "flows": "2",
                            "total_bytes": "1024",
                        }
                    ]
                elif "SELECT src_addr, src_host, dst_addr, dst_host" in body_text:
                    data = [
                        {
                            "src_addr": "192.168.1.10",
                            "src_host": "web-1",
                            "dst_addr": "1.1.1.1",
                            "dst_host": "cloudflare-dns",
                        }
                    ]
                else:
                    data = [
                        {
                            "ts": "2026-01-01 00:00:00.000",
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
                            "src_port": 51000,
                            "dst_port": 53,
                        }
                    ]

                resp_body = json.dumps({"data": data, "rows": len(data)}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                self.wfile.write(resp_body)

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


def test_clickhouse_config_and_identifier_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = tmp_path / "ch.yaml"
    cfg_file.write_text(
        """
backend: clickhouse
clickhouse:
  url: https://ch.example.com:8443/
  database: telemetry_db
  table: netflow_events
  username: ch_reader
  password: ch_secret
  ttlDays: 14
  tlsVerify: false
""",
        encoding="utf-8",
    )
    monkeypatch.delenv("NXTFLOW_CONFIG_FILE", raising=False)
    monkeypatch.delenv("NXTFLOW_BACKEND", raising=False)
    monkeypatch.delenv("NXTFLOW_LOKI_URL", raising=False)
    assert NxtflowConfig().backend == "victorialogs"
    assert load_config(clickhouse_url="http://ch.example.com:8123").backend == "victorialogs"

    cfg = load_config(config_file=cfg_file)
    assert cfg.backend == "clickhouse"
    assert cfg.clickhouse_url == "https://ch.example.com:8443"
    assert cfg.clickhouse_database == "telemetry_db"
    assert cfg.clickhouse_table == "netflow_events"
    assert cfg.clickhouse_user == "ch_reader"
    assert cfg.clickhouse_password == "ch_secret"
    assert cfg.clickhouse_ttl_days == 14
    assert cfg.clickhouse_tls_verify is False
    assert cfg.redacted_dict()["clickhouse_password"] == "***"
    assert isinstance(create_backend_client(cfg), ClickHouseClient)

    monkeypatch.setenv("NXTFLOW_BACKEND", "clickhouse")
    monkeypatch.setenv("NXTFLOW_CLICKHOUSE_URL", "http://env-ch:8123/")
    monkeypatch.setenv("NXTFLOW_CLICKHOUSE_DATABASE", "env_db")
    monkeypatch.setenv("NXTFLOW_CLICKHOUSE_TABLE", "env_tbl")
    monkeypatch.setenv("NXTFLOW_CLICKHOUSE_USERNAME", "env_u")
    monkeypatch.setenv("NXTFLOW_CLICKHOUSE_PASSWORD", "env_p")
    monkeypatch.setenv("NXTFLOW_CLICKHOUSE_TTL_DAYS", "30")
    env_cfg = load_config(config_file=cfg_file)
    assert env_cfg.clickhouse_url == "http://env-ch:8123"
    assert env_cfg.clickhouse_database == "env_db"
    assert env_cfg.clickhouse_table == "env_tbl"
    assert env_cfg.clickhouse_user == "env_u"
    assert env_cfg.clickhouse_ttl_days == 30

    for bad_ident in ("", "123bad", "flows; DROP TABLE x", "a-b", "db.tbl"):
        with pytest.raises(ValueError, match="must match"):
            validate_sql_identifier(bad_ident)
    with pytest.raises(TypeError):
        validate_sql_identifier(123)  # type: ignore[arg-type]

    for bad_ttl in ("0", "-5", "abc"):
        with pytest.raises(ValueError):
            parse_ttl_days(bad_ttl)
    with pytest.raises(TypeError):
        parse_ttl_days(True)


def test_clickhouse_all_10_query_methods_parameterization_and_errors(tmp_path: Path) -> None:
    with _MockClickHouseServer() as srv:
        cfg = NxtflowConfig(
            backend="clickhouse",
            clickhouse_url=srv.url,
            clickhouse_database="nxtflow",
            clickhouse_table="flows",
            clickhouse_user="ch_user",
            clickhouse_password="ch_password",
            job="customflow",
        )
        client = create_backend_client(cfg)
        assert isinstance(client, ClickHouseClient)

        assert client.check_readiness() == ["edge-a", "edge-b"]
        assert srv.headers_seen[-1]["x-clickhouse-user"] == "ch_user"
        assert srv.headers_seen[-1]["x-clickhouse-key"] == "ch_password"

        st = client.get_status_data("5m")
        assert st["backend"] == "clickhouse"
        assert st["database"] == "nxtflow"
        assert st["table"] == "flows"
        assert st["sites_registered"] == ["edge-a", "edge-b"]
        assert st["active_streams"] == 2
        assert st["expected_streams"] == 6

        summary = client.get_summary_data("15m", site_val="edge-a")
        assert summary["download"]["bytes"] == 1024.0
        assert summary["download"]["p95_bps"] == 0.0
        assert summary["download"]["max_bps"] == 2000.0
        assert summary["by_site"]["edge-a"]["bytes"] == 3072.0

        top_src = client.get_top_data("src_host", n=5)
        assert top_src[0]["name"] == "web-1" and top_src[0]["bits"] == 8000.0
        top_dst = client.get_top_data("dst_host", n=5)
        assert top_dst[0]["name"] == "cloudflare"
        with pytest.raises(ValueError, match="Unsupported top field"):
            client.get_top_data("dst_addr")

        conns = client.get_top_connections_data(n=5)
        assert conns[0]["src"] == "web-1" and conns[0]["dst"] == "cloudflare"

        ports = client.get_top_ports_data(n=10)
        assert [p["port"] for p in ports] == ["443", "51820"]

        # Verify SQL injection attempt stays strictly in HTTP param_* query parameters
        injection = "web-1'; DROP TABLE flows; --"
        host_inj = client.get_host_data(injection)
        assert host_inj is not None and host_inj["flows"] == 1
        assert "DROP TABLE" not in srv.sql_queries[-1]
        assert srv.query_params[-1]["param_term"] == [injection]

        host = client.get_host_data("web-1")
        assert host is not None and host["ips"] == [{"ip": "192.168.1.10", "bytes": 1024}]

        sessions = client.get_sessions_data("web-1")
        assert sessions[0]["dst"] == "cloudflare-dns" and sessions[0]["flows"] == 2 and sessions[0]["bytes"] == 1024
        assert sessions[0]["src_addr"] == "192.168.1.10"
        assert sessions[0]["dst_addr"] == "1.1.1.1"

        total, rows = client.get_search_data("cloudflare", n=5)
        assert total == 1 and rows[0]["bytes"] == 1024 and rows[0]["dst_port"] == 53

        total_empty, _ = client.get_search_data("", n=5, site_val="edge-a", dir_val="lan")
        assert total_empty == 1
        assert srv.query_params[-1]["param_dir"] == ["lan"]
        assert srv.query_params[-1]["param_site"] == ["edge-a"]
        assert "param_term" not in srv.query_params[-1]

        total_pair, _ = client.get_search_data("web-1", n=5, dir_val="up", peer_term="cloudflare")
        assert total_pair == 1
        assert srv.query_params[-1]["param_dir"] == ["up"]
        assert srv.query_params[-1]["param_term"] == ["web-1"]
        assert srv.query_params[-1]["param_peer"] == ["cloudflare"]

        directory = client.get_directory_data()
        assert directory == {"1.1.1.1": "cloudflare-dns", "192.168.1.10": "web-1"}

        srv.empty_rows = True
        assert client.get_host_data("missing") is None

        srv.error_mode = "http500"
        with pytest.raises(ClickHouseError, match="HTTP 500"):
            client.check_readiness()

        srv.error_mode = "exception"
        with pytest.raises(ClickHouseError, match="Table missing"):
            client.check_readiness()

        srv.error_mode = "bad_json"
        with pytest.raises(ClickHouseError, match="Invalid JSON"):
            client.check_readiness()

    with pytest.raises(ClickHouseError, match="Invalid TLS configuration"):
        ClickHouseClient(NxtflowConfig(backend="clickhouse", tls_verify=str(tmp_path / "missing-ca.pem")))
    assert issubclass(ClickHouseError, BackendError)


def test_enricher_clickhouse_auto_ddl_ingest_retry_and_metrics(tmp_path: Path) -> None:
    cfg_path = tmp_path / "enricher-ch.yaml"
    with _MockClickHouseServer() as srv:
        cfg_path.write_text(
            f"""
collector:
  site: site-ch
  job: chjob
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
  backend: clickhouse
  clickhouse:
    url: {srv.url}
    database: nxtflow_test
    table: flows_test
    username: writer
    password: secret
    ttlDays: 10
    autoCreateTable: true
    batchMaxEntries: 5
    batchMaxWaitSeconds: 0.05
    maxRetries: 2
    initialBackoffSeconds: 0.01
    maxBackoffSeconds: 0.02
""",
            encoding="utf-8",
        )
        cfg = load_enricher_config(config_file=cfg_path)
        assert cfg.shipper_backend == "clickhouse"
        assert cfg.clickhouse_database == "nxtflow_test"
        assert cfg.clickhouse_table == "flows_test"
        assert cfg.clickhouse_ttl_days == 10
        assert cfg.clickhouse_auto_create_table is True

        srv.ingest_mode = "503_once"
        pipeline = EnricherPipeline(cfg)
        try:
            pipeline.ingest_records(
                [
                    {
                        "src_addr": "192.168.1.10",
                        "dst_addr": "8.8.8.8",
                        "bytes": 2048,
                        "packets": 5,
                        "proto": 6,
                        "src_port": 70000,
                        "dst_port": 443,
                        "sampler_address": "10.0.0.2",
                        "time_received_ns": 1700000000_123000000,
                    }
                ]
            )
            pipeline.flush()
            assert len(srv.ddl_queries) == 2
            assert srv.ddl_queries[0] == "CREATE DATABASE IF NOT EXISTS nxtflow_test"
            assert "CREATE TABLE IF NOT EXISTS nxtflow_test.flows_test" in srv.ddl_queries[1]
            assert "TTL toDateTime(ts) + INTERVAL 10 DAY" in srv.ddl_queries[1]

            # Second flush should not re-run DDL
            pipeline.ingest_records(
                [
                    {
                        "src_addr": "192.168.1.10",
                        "dst_addr": "8.8.8.8",
                        "bytes": 512,
                        "packets": 1,
                        "proto": "TCP",
                        "src_port": 1234,
                        "dst_port": 443,
                    }
                ]
            )
            pipeline.flush()
            assert len(srv.ddl_queries) == 2

            assert len(srv.inserted_rows) == 2
            row = srv.inserted_rows[0]
            assert row["ts"] == "2023-11-14 22:13:20.123"
            assert row["job"] == "chjob"
            assert row["site"] == "site-ch"
            assert row["dir"] == "up"
            assert row["src_port"] == 65535  # clamped to UInt16 max
            assert row["dst_port"] == 443
            assert row["sampler_address"] == "10.0.0.2"
            assert srv.headers_seen[-1]["x-clickhouse-user"] == "writer"
            assert srv.headers_seen[-1]["x-clickhouse-key"] == "secret"
            assert srv.headers_seen[-1]["content-encoding"] == "gzip"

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
            assert 'nxtflow_backend_push_requests_total{backend="clickhouse",status="5xx"} 1.0' in metrics_text
            assert 'nxtflow_backend_push_requests_total{backend="clickhouse",status="2xx"} 2.0' in metrics_text
            assert 'nxtflow_backend_push_requests_total{backend="clickhouse",status="4xx"} 1.0' in metrics_text
            assert 'nxtflow_backend_push_errors_total{backend="clickhouse"} 1.0' in metrics_text
        finally:
            pipeline.stop()

    # Verify autoCreateTable=False skips DDL and invalid SQL identifiers fail fast
    with _MockClickHouseServer() as srv2:
        cfg_no_ddl = EnricherConfig(
            http_enabled=False,
            rdns_enabled=False,
            shipper_backend="clickhouse",
            clickhouse_url=srv2.url,
            clickhouse_auto_create_table=False,
        )
        p2 = EnricherPipeline(cfg_no_ddl)
        try:
            p2.shipper.enqueue(1700000000_000000000, {"src_addr": "10.0.0.1", "dst_addr": "1.1.1.1", "bytes": 10})
            p2.flush()
            assert srv2.ddl_queries == []
            assert len(srv2.inserted_rows) == 1
        finally:
            p2.stop()


def test_clickhouse_hardening_regressions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # HIGH #5: NXTFLOW_CLICKHOUSE_TLS_VERIFY parsed from env & exposed in redacted_dict()
    monkeypatch.setenv("NXTFLOW_CLICKHOUSE_TLS_VERIFY", "false")
    cfg_env = load_config()
    assert cfg_env.clickhouse_tls_verify is False
    assert cfg_env.redacted_dict()["clickhouse_tls_verify"] is False
    monkeypatch.setenv("NXTFLOW_CLICKHOUSE_TLS_VERIFY", "")
    assert load_config().clickhouse_tls_verify is None

    # MEDIUM #5: strip embedded userinfo in URL display & reject CR/LF/NUL in headers
    with pytest.raises(ValueError, match="CR, LF, and NUL"):
        NxtflowConfig(clickhouse_user="admin\r\nEvil: 1")
    with pytest.raises(ValueError, match="CR, LF, and NUL"):
        load_config(clickhouse_password="val\x00bad")

    masked_cfg = NxtflowConfig(
        backend="clickhouse",
        clickhouse_url="http://alice:redactme@127.0.0.1:1",
    )
    assert masked_cfg.redacted_dict()["clickhouse_url"] == "http://127.0.0.1:1"
    with pytest.raises(ClickHouseError) as err_exc:
        ClickHouseClient(masked_cfg).check_readiness()
    assert "redactme" not in str(err_exc.value)
    assert "http://127.0.0.1:1" in str(err_exc.value)

    with _MockClickHouseServer() as srv:
        from unittest.mock import patch

        parsed = urllib.parse.urlparse(srv.url)
        authed_url = f"http://alice:redactme@{parsed.netloc}"
        st_client = ClickHouseClient(NxtflowConfig(backend="clickhouse", clickhouse_url=authed_url))
        with patch.object(st_client, "query_sql", return_value=[]):
            assert st_client.get_status_data()["url"] == srv.url

        # MEDIUM #2: top-ports filters 0 < dst_port < 10000
        client = ClickHouseClient(NxtflowConfig(backend="clickhouse", clickhouse_url=srv.url))
        client.get_top_ports_data(n=5)
        assert "dst_port > 0 AND dst_port < 10000" in srv.sql_queries[-1]

        # LOW #1: SELECT 1 connectivity check + 30 DAY window + graceful UNKNOWN_TABLE / UNKNOWN_DATABASE
        srv.sql_queries.clear()
        srv.select_site_error = "Code: 60. DB::Exception: Table nxtflow.flows does not exist. (UNKNOWN_TABLE)"
        assert client.check_readiness() == []
        assert srv.sql_queries[0] == "SELECT 1 FORMAT JSON"
        assert "INTERVAL 30 DAY" in srv.sql_queries[1]
        assert "database" not in srv.query_params[-2]

        srv.select_site_error = "Code: 81. DB::Exception: Database nxtflow does not exist. (UNKNOWN_DATABASE)"
        assert client.check_readiness() == []
        srv.select_site_error = ""

        # MEDIUM #3: sparse traffic bucket padding prevents inflated p95_bps
        summary_5m = client.get_summary_data("5m")
        assert summary_5m["download"]["p95_bps"] == 1000.0
        assert summary_5m["download"]["max_bps"] == 2000.0
        assert summary_5m["total"]["p95_bps"] == 3000.0

        # MEDIUM #1: UInt64 bytes and packets clamped to (1 << 64) - 1
        cfg_enr = EnricherConfig(
            http_enabled=False,
            rdns_enabled=False,
            shipper_backend="clickhouse",
            clickhouse_url=srv.url,
            clickhouse_auto_create_table=False,
        )
        pipeline = EnricherPipeline(cfg_enr)
        try:
            pipeline.shipper.enqueue(
                1700000000_000000000,
                {
                    "src_addr": "10.0.0.1",
                    "dst_addr": "1.1.1.1",
                    "bytes": 1 << 70,
                    "packets": (1 << 64) + 42,
                    "src_port": 100,
                    "dst_port": 443,
                },
            )
            pipeline.flush()
            u64_max = (1 << 64) - 1
            assert srv.inserted_rows[-1]["bytes"] == u64_max
            assert srv.inserted_rows[-1]["packets"] == u64_max
        finally:
            pipeline.stop()


def test_clickhouse_dynamic_exclude_hosts_and_share_recalculation() -> None:
    import ast

    flows = [
        {
            "ts": "2026-01-01 00:00:00.000",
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
            "src_port": 51000,
            "dst_port": 443,
        },
        {
            "ts": "2026-01-01 00:00:01.000",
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
            "src_port": 51001,
            "dst_port": 443,
        },
        {
            "ts": "2026-01-01 00:00:02.000",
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
            "src_port": 51002,
            "dst_port": 22,
        },
    ]
    sql_seen: list[str] = []
    params_seen: list[dict[str, list[str]]] = []

    class DynamicCHHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            length = int(self.headers.get("Content-Length", "0"))
            sql = self.rfile.read(length).decode("utf-8")
            sql_seen.append(sql)
            params_seen.append(qs)

            excluded: set[str] = set()
            if "param_exclude" in qs:
                excluded = set(ast.literal_eval(qs["param_exclude"][0]))
            active = [f for f in flows if f["src_host"] not in excluded and f["dst_host"] not in excluded]

            if "SELECT src_host AS name" in sql:
                data = [{"name": f["src_host"], "total_bytes": f["bytes"]} for f in active]
            elif "SELECT dst_host AS name" in sql:
                data = [{"name": f["dst_host"], "total_bytes": f["bytes"]} for f in active]
            elif "SELECT src_host, dst_host, sum(bytes)" in sql:
                data = [
                    {"src_host": f["src_host"], "dst_host": f["dst_host"], "total_bytes": f["bytes"]} for f in active
                ]
            elif "SELECT dst_port, sum(bytes)" in sql:
                by_port: dict[int, int] = {}
                for f in active:
                    p = int(f["dst_port"])
                    by_port[p] = by_port.get(p, 0) + int(f["bytes"])
                data = [{"dst_port": k, "total_bytes": str(v)} for k, v in by_port.items()]
            elif "SELECT sum(bytes) AS total_bytes" in sql:
                data = [{"total_bytes": str(sum(int(f["bytes"]) for f in active))}]
            else:
                data = active

            body = json.dumps({"data": data, "rows": len(data)}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), DynamicCHHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        client = ClickHouseClient(
            NxtflowConfig(backend="clickhouse", clickhouse_url=f"http://127.0.0.1:{srv.server_address[1]}")
        )

        baseline = client.get_top_data("src_host")
        assert [r["name"] for r in baseline] == ["pxbu01", "web-1", "laptop"]
        assert baseline[0]["share_pct"] == 80.0

        filtered_src = client.get_top_data("src_host", exclude_hosts=["backblaze", "fastly"])
        assert [r["name"] for r in filtered_src] == ["web-1", "laptop"]
        assert [r["share_pct"] for r in filtered_src] == [75.0, 25.0]
        assert "src_host NOT IN {exclude:Array(String)} AND dst_host NOT IN {exclude:Array(String)}" in sql_seen[-2]
        assert "src_host NOT IN {exclude:Array(String)} AND dst_host NOT IN {exclude:Array(String)}" in sql_seen[-1]
        assert params_seen[-1]["param_exclude"] == ["['multicast','link-local','backblaze','fastly']"]

        filtered_conns = client.get_top_connections_data(exclude_hosts=["backblaze"])
        assert [(r["src"], r["dst"]) for r in filtered_conns] == [("web-1", "cloudflare"), ("laptop", "github")]
        assert [r["share_pct"] for r in filtered_conns] == [75.0, 25.0]

        filtered_ports = client.get_top_ports_data(exclude_hosts=["backblaze"])
        assert [r["port"] for r in filtered_ports] == ["443", "22"]
        assert [r["share_pct"] for r in filtered_ports] == [75.0, 25.0]
        assert "src_host NOT IN {exclude:Array(String)} AND dst_host NOT IN {exclude:Array(String)}" in sql_seen[-1]

        inj_host = "backblaze'; DROP TABLE flows; --"
        total, rows = client.get_search_data("", exclude_hosts=["backblaze", inj_host])
        assert total == 2
        assert all(r["dst_host"] != "backblaze" for r in rows)
        assert "DROP TABLE" not in sql_seen[-1]
        assert "src_host NOT IN {exclude:Array(String)} AND dst_host NOT IN {exclude:Array(String)}" in sql_seen[-1]
        assert inj_host in ast.literal_eval(params_seen[-1]["param_exclude"][0])
    finally:
        srv.shutdown()
        srv.server_close()
