"""ClickHouse HTTP client and SQL telemetry query engine for nxtflow."""

from __future__ import annotations

import http.client
import json
import math
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from typing import Any

from nxtflow._backend_base import (
    BackendError,
    aggregate_host_flows,
    build_directory_map,
    build_ssl_context,
    filter_excluded_flows,
    merge_excluded_hosts,
    percentile_95,
    rate_window_and_step,
    safe_int,
)
from nxtflow.config import (
    NxtflowConfig,
    load_config,
    parse_range_seconds,
    sanitize_url_for_display,
    validate_dir,
    validate_header_value,
    validate_http_url,
    validate_range,
    validate_sql_identifier,
)


class ClickHouseError(BackendError):
    """Raised when ClickHouse returns an error or cannot be reached."""


def _safe_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, bool) or val is None:
        return default
    try:
        num = float(val)
    except (TypeError, ValueError, OverflowError):
        return default
    return num if math.isfinite(num) else default


def _format_ch_string_array(values: Sequence[str]) -> str:
    """Format a sequence of host strings as a ClickHouse Array(String) parameter literal."""
    escaped: list[str] = []
    for v in values:
        s = str(v).replace("\\", "\\\\").replace("'", "\\'")
        escaped.append(f"'{s}'")
    return f"[{','.join(escaped)}]"


def _normalize_ch_row(row: dict[str, Any]) -> dict[str, Any]:
    """Normalize ClickHouse JSON row types (stringified UInt64 -> int)."""
    out = dict(row)
    for key in ("bytes", "packets", "src_port", "dst_port"):
        if key in out and out[key] is not None:
            out[key] = safe_int(out[key], 0)
    return out


class ClickHouseClient:
    """Thread-safe ClickHouse HTTP API client and parameterized SQL query builder."""

    def __init__(self, config: NxtflowConfig | None = None) -> None:
        self.config = config or load_config()
        self._db = validate_sql_identifier(self.config.clickhouse_database, "clickhouse_database")
        self._table = validate_sql_identifier(self.config.clickhouse_table, "clickhouse_table")
        tls_verify = (
            self.config.clickhouse_tls_verify
            if self.config.clickhouse_tls_verify is not None
            else self.config.tls_verify
        )
        self._ssl_ctx = build_ssl_context(tls_verify, error_cls=ClickHouseError)

    @property
    def _table_ref(self) -> str:
        return f"{self._db}.{self._table}"

    def _build_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "text/plain; charset=utf-8",
        }
        if self.config.clickhouse_user:
            headers["X-ClickHouse-User"] = validate_header_value(
                self.config.clickhouse_user, "clickhouse_user"
            )
        if self.config.clickhouse_password:
            headers["X-ClickHouse-Key"] = validate_header_value(
                self.config.clickhouse_password, "clickhouse_password"
            )
        return headers

    def query_sql(
        self,
        sql: str,
        params: dict[str, Any] | None = None,
        *,
        use_database: bool = True,
    ) -> list[dict[str, Any]]:
        """Execute parameterized ClickHouse SQL returning FORMAT JSON rows."""
        query_args: dict[str, str] = {}
        if use_database:
            query_args["database"] = self._db
        for key, val in (params or {}).items():
            query_args[f"param_{key}"] = str(val)
        qs = urllib.parse.urlencode(query_args)
        base = self.config.clickhouse_url.rstrip("/")
        try:
            url = validate_http_url(f"{base}/?{qs}" if qs else f"{base}/", "clickhouse_url")
        except ValueError as exc:
            raise ClickHouseError(str(exc)) from exc
        headers = self._build_headers()

        try:
            req = urllib.request.Request(
                url,
                data=sql.encode("utf-8"),
                headers=headers,
                method="POST",
            )
            with urllib.request.urlopen(  # scheme validated via validate_http_url
                req,
                timeout=self.config.timeout_seconds,
                context=self._ssl_ctx,
            ) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace").strip()
            raise ClickHouseError(f"HTTP {exc.code}: {body[:200]}") from exc
        except (
            urllib.error.URLError,
            TimeoutError,
            http.client.HTTPException,
            OSError,
            UnicodeDecodeError,
            ValueError,
        ) as exc:
            safe_url = sanitize_url_for_display(self.config.clickhouse_url)
            raise ClickHouseError(
                f"ClickHouse request failed ({safe_url}): {exc}"
            ) from exc

        try:
            payload = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError as exc:
            raise ClickHouseError(f"Invalid JSON from ClickHouse: {raw[:200]}") from exc

        if not isinstance(payload, dict):
            raise ClickHouseError(
                f"Unexpected non-object JSON from ClickHouse: {type(payload).__name__}"
            )
        if "exception" in payload:
            raise ClickHouseError(str(payload["exception"]))
        data = payload.get("data")
        if data is None:
            return []
        if not isinstance(data, list):
            raise ClickHouseError(f"Unexpected non-list data from ClickHouse: {type(data).__name__}")
        return [row for row in data if isinstance(row, dict)]

    def _base_where(
        self,
        range_str: str,
        dir_val: str | None = None,
        site_val: str | None = None,
    ) -> tuple[str, dict[str, Any]]:
        range_sec = parse_range_seconds(range_str)
        d = validate_dir(dir_val)
        params: dict[str, Any] = {
            "job": self.config.job,
            "range_sec": range_sec,
        }
        clauses = [
            "job = {job:String}",
            "ts >= now64(3, 'UTC') - INTERVAL {range_sec:UInt32} SECOND",
        ]
        if d:
            clauses.append("dir = {dir:String}")
            params["dir"] = d
        else:
            clauses.append("dir IN ('up', 'down', 'lan')")
        if site_val:
            clauses.append("site = {site:String}")
            params["site"] = site_val
        return " AND ".join(clauses), params

    def _excluded_pair_sql(self, params: dict[str, Any], excluded: Sequence[str]) -> str:
        if not excluded:
            return ""
        params["exclude"] = _format_ch_string_array(excluded)
        return "src_host NOT IN {exclude:Array(String)} AND dst_host NOT IN {exclude:Array(String)}"

    def _total_bits(
        self,
        range_str: str,
        dir_val: str | None = None,
        site_val: str | None = None,
        excluded: Sequence[str] | None = None,
    ) -> float:
        where_sql, params = self._base_where(range_str, dir_val, site_val)
        pair_sql = self._excluded_pair_sql(params, excluded or ())
        if pair_sql:
            where_sql = f"{where_sql} AND {pair_sql}"
        sql = f"SELECT sum(bytes) AS total_bytes FROM {self._table_ref} WHERE {where_sql} FORMAT JSON"
        rows = self.query_sql(sql, params)
        if not rows:
            return 0.0
        return _safe_float(rows[0].get("total_bytes"), 0.0) * 8.0

    def check_readiness(self) -> list[str]:
        """Verify ClickHouse reachability and discover registered site values."""
        self.query_sql("SELECT 1 FORMAT JSON", use_database=False)
        sql = (
            f"SELECT DISTINCT site FROM {self._table_ref} "
            f"WHERE job = {{job:String}} AND ts >= now64(3, 'UTC') - INTERVAL 30 DAY "
            f"AND site != '' ORDER BY site ASC FORMAT JSON"
        )
        try:
            rows = self.query_sql(sql, {"job": self.config.job})
        except ClickHouseError as exc:
            msg = str(exc)
            if (
                "UNKNOWN_TABLE" in msg
                or "UNKNOWN_DATABASE" in msg
                or "Code: 60." in msg
                or "Code: 81." in msg
            ):
                return []
            raise
        return [str(r["site"]) for r in rows if r.get("site")]

    def get_status_data(self, range_str: str = "5m") -> dict[str, Any]:
        """Return ClickHouse site values and per-site byte counts for collector health verification."""
        range_str = validate_range(range_str)
        sites = self.check_readiness()
        where_sql, params = self._base_where(range_str, dir_val=None, site_val=None)
        sql = (
            f"SELECT site, dir, sum(bytes) AS total_bytes FROM {self._table_ref} "
            f"WHERE {where_sql} AND site != '' GROUP BY site, dir FORMAT JSON"
        )
        rows = self.query_sql(sql, params)
        site_totals: dict[str, float] = {}
        streams: dict[str, float] = {}
        for r in rows:
            s = str(r.get("site") or "unknown")
            d = str(r.get("dir") or "?")
            val = _safe_float(r.get("total_bytes"), 0.0)
            site_totals[s] = site_totals.get(s, 0.0) + val
            streams[f"{s}/{d}"] = val
        return {
            "backend": "clickhouse",
            "url": sanitize_url_for_display(self.config.clickhouse_url),
            "database": self._db,
            "table": self._table,
            "job": self.config.job,
            "sites_registered": sites,
            "active_streams": len(streams),
            "expected_streams": len(sites) * 3,
            "site_bytes": site_totals,
            "streams": streams,
            "range": range_str,
        }

    def get_summary_data(
        self,
        range_str: str = "5m",
        dir_val: str | None = None,
        site_val: str | None = None,
    ) -> dict[str, Any]:
        """Collect bandwidth summary across direction and site."""
        range_str = validate_range(range_str)
        dir_val = validate_dir(dir_val)
        win, step = rate_window_and_step(range_str)
        range_s = parse_range_seconds(range_str)
        step_sec = parse_range_seconds(step)
        expected_buckets = max(1, range_s // step_sec)
        dir_filter = [dir_val] if dir_val else ["down", "up", "lan"]
        dir_map = {"down": "download", "up": "upload", "lan": "lan"}

        results: dict[str, Any] = {}
        total_series: dict[Any, float] = {}

        for d in ("down", "up", "lan"):
            label = dir_map[d]
            if d not in dir_filter:
                results[label] = {"bytes": 0.0, "bps": 0.0, "p95_bps": 0.0, "max_bps": 0.0}
                continue
            where_sql, params = self._base_where(range_str, dir_val=d, site_val=site_val)
            sum_sql = f"SELECT sum(bytes) AS total_bytes FROM {self._table_ref} WHERE {where_sql} FORMAT JSON"
            sum_rows = self.query_sql(sum_sql, params)
            total_bytes = _safe_float(sum_rows[0].get("total_bytes"), 0.0) if sum_rows else 0.0

            rate_params = dict(params)
            rate_params["step_sec"] = step_sec
            rate_sql = (
                f"SELECT toStartOfInterval(ts, INTERVAL {{step_sec:UInt32}} SECOND) AS bucket, "
                f"sum(bytes) * 8.0 / {{step_sec:UInt32}} AS bps "
                f"FROM {self._table_ref} WHERE {where_sql} "
                f"GROUP BY bucket ORDER BY bucket ASC FORMAT JSON"
            )
            rate_rows = self.query_sql(rate_sql, rate_params)
            rate_vals: list[float] = []
            for row in rate_rows:
                bucket = row.get("bucket")
                v = _safe_float(row.get("bps"), float("nan"))
                if not math.isfinite(v):
                    continue
                rate_vals.append(v)
                total_series[bucket] = total_series.get(bucket, 0.0) + v

            max_bps = max(rate_vals) if rate_vals else 0.0
            if rate_vals and len(rate_vals) < expected_buckets:
                rate_vals.extend([0.0] * (expected_buckets - len(rate_vals)))

            results[label] = {
                "bytes": total_bytes,
                "bps": total_bytes / range_s * 8,
                "p95_bps": percentile_95(rate_vals),
                "max_bps": max_bps,
            }

        grand_bytes = sum(v["bytes"] for v in results.values())
        for label in ("download", "upload", "lan"):
            results[label]["share_pct"] = (
                round(results[label]["bytes"] / grand_bytes * 100, 1) if grand_bytes else 0.0
            )

        total_vals = list(total_series.values())
        total_max_bps = max(total_vals) if total_vals else 0.0
        if total_vals and len(total_vals) < expected_buckets:
            total_vals.extend([0.0] * (expected_buckets - len(total_vals)))

        results["total"] = {
            "bytes": grand_bytes,
            "bps": sum(v["bps"] for v in results.values()),
            "p95_bps": percentile_95(total_vals),
            "max_bps": total_max_bps,
            "share_pct": 100.0 if grand_bytes else 0.0,
        }

        where_site, site_params = self._base_where(range_str, dir_val=dir_val, site_val=site_val)
        site_sql = (
            f"SELECT site, sum(bytes) AS total_bytes FROM {self._table_ref} "
            f"WHERE {where_site} GROUP BY site ORDER BY total_bytes DESC FORMAT JSON"
        )
        by_site_raw = self.query_sql(site_sql, site_params)
        site_sum = sum(_safe_float(r.get("total_bytes"), 0.0) for r in by_site_raw) or grand_bytes
        by_site: dict[str, dict[str, float]] = {}
        for r in by_site_raw:
            sname = str(r.get("site") or "unlabeled")
            bval = _safe_float(r.get("total_bytes"), 0.0)
            by_site[sname] = {
                "bytes": bval,
                "bps": bval / range_s * 8,
                "share_pct": round(bval / site_sum * 100, 1) if site_sum else 0.0,
            }
        results["by_site"] = by_site
        results["window"] = {
            "range": range_str,
            "rate_window": win,
            "site": site_val or "all",
            "dir": dir_val or "all",
        }
        return results

    def get_top_data(
        self,
        field: str,
        n: int = 10,
        range_str: str = "5m",
        dir_val: str | None = None,
        site_val: str | None = None,
        exclude_hosts: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        if field not in ("src_host", "dst_host"):
            raise ValueError(f"Unsupported top field {field!r}")
        range_str = validate_range(range_str)
        n = max(1, int(n))
        where_sql, params = self._base_where(range_str, dir_val, site_val)
        excluded = merge_excluded_hosts(self.config.excluded_hosts, exclude_hosts)
        clauses = [where_sql, f"{field} != ''"]
        pair_sql = self._excluded_pair_sql(params, excluded)
        if pair_sql:
            clauses.append(pair_sql)
        params["limit"] = n
        sql = (
            f"SELECT {field} AS name, sum(bytes) AS total_bytes FROM {self._table_ref} "
            f"WHERE {' AND '.join(clauses)} "
            f"GROUP BY {field} ORDER BY total_bytes DESC LIMIT {{limit:UInt32}} FORMAT JSON"
        )
        rows = self.query_sql(sql, params)
        total_bits = self._total_bits(range_str, dir_val, site_val, excluded=excluded) or sum(
            _safe_float(r.get("total_bytes"), 0.0) * 8.0 for r in rows
        )
        out: list[dict[str, Any]] = []
        for r in rows:
            b = _safe_float(r.get("total_bytes"), 0.0)
            bits = b * 8.0
            out.append(
                {
                    "name": str(r.get("name") or "?"),
                    "bits": bits,
                    "bytes": b,
                    "share_pct": round(bits / total_bits * 100, 1) if total_bits else 0.0,
                }
            )
        return out

    def get_top_connections_data(
        self,
        n: int = 15,
        range_str: str = "5m",
        dir_val: str | None = None,
        site_val: str | None = None,
        exclude_hosts: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        range_str = validate_range(range_str)
        n = max(1, int(n))
        where_sql, params = self._base_where(range_str, dir_val, site_val)
        excluded = merge_excluded_hosts(self.config.excluded_hosts, exclude_hosts)
        clauses = [where_sql, "src_host != ''", "dst_host != ''"]
        pair_sql = self._excluded_pair_sql(params, excluded)
        if pair_sql:
            clauses.append(pair_sql)
        params["limit"] = n
        sql = (
            f"SELECT src_host, dst_host, sum(bytes) AS total_bytes FROM {self._table_ref} "
            f"WHERE {' AND '.join(clauses)} "
            f"GROUP BY src_host, dst_host ORDER BY total_bytes DESC LIMIT {{limit:UInt32}} FORMAT JSON"
        )
        rows = self.query_sql(sql, params)
        total_bits = self._total_bits(range_str, dir_val, site_val, excluded=excluded) or sum(
            _safe_float(r.get("total_bytes"), 0.0) * 8.0 for r in rows
        )
        out: list[dict[str, Any]] = []
        for r in rows:
            b = _safe_float(r.get("total_bytes"), 0.0)
            bits = b * 8.0
            out.append(
                {
                    "src": str(r.get("src_host") or "?"),
                    "dst": str(r.get("dst_host") or "?"),
                    "bits": bits,
                    "bytes": b,
                    "share_pct": round(bits / total_bits * 100, 1) if total_bits else 0.0,
                }
            )
        return out

    def get_top_ports_data(
        self,
        n: int = 10,
        range_str: str = "5m",
        dir_val: str | None = None,
        site_val: str | None = None,
        exclude_hosts: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        range_str = validate_range(range_str)
        n = max(1, int(n))
        where_sql, params = self._base_where(range_str, dir_val, site_val)
        excluded = merge_excluded_hosts(self.config.excluded_hosts, exclude_hosts)
        clauses = [where_sql, "dst_port > 0", "dst_port < 10000"]
        pair_sql = self._excluded_pair_sql(params, excluded)
        if pair_sql:
            clauses.append(pair_sql)
        params["limit"] = n
        sql = (
            f"SELECT dst_port, sum(bytes) AS total_bytes FROM {self._table_ref} "
            f"WHERE {' AND '.join(clauses)} "
            f"GROUP BY dst_port ORDER BY total_bytes DESC LIMIT {{limit:UInt32}} FORMAT JSON"
        )
        rows = self.query_sql(sql, params)
        total_bits = sum(_safe_float(r.get("total_bytes"), 0.0) * 8.0 for r in rows)
        out: list[dict[str, Any]] = []
        for r in rows:
            b = _safe_float(r.get("total_bytes"), 0.0)
            bits = b * 8.0
            raw_port = r.get("dst_port")
            out.append(
                {
                    "port": "?" if raw_port is None or raw_port == "" else str(raw_port),
                    "bits": bits,
                    "bytes": b,
                    "share_pct": round(bits / total_bits * 100, 1) if total_bits else 0.0,
                }
            )
        return out

    def get_host_data(
        self,
        name: str,
        range_str: str = "5m",
        site_val: str | None = None,
    ) -> dict[str, Any] | None:
        range_str = validate_range(range_str)
        cleaned = str(name).strip()
        if not cleaned:
            raise ValueError("Search or host filter term cannot be empty")
        where_sql, params = self._base_where(range_str, dir_val=None, site_val=site_val)
        params["term"] = cleaned
        params["limit"] = 500
        sql = (
            f"SELECT ts, job, site, dir, bytes, packets, src_addr, dst_addr, "
            f"src_host, dst_host, proto, src_port, dst_port "
            f"FROM {self._table_ref} WHERE {where_sql} AND ("
            f"positionCaseInsensitive(src_host, {{term:String}}) > 0 OR "
            f"positionCaseInsensitive(dst_host, {{term:String}}) > 0 OR "
            f"positionCaseInsensitive(src_addr, {{term:String}}) > 0 OR "
            f"positionCaseInsensitive(dst_addr, {{term:String}}) > 0"
            f") ORDER BY ts DESC LIMIT {{limit:UInt32}} FORMAT JSON"
        )
        lines = [_normalize_ch_row(r) for r in self.query_sql(sql, params)]
        return aggregate_host_flows(name, lines)

    def get_sessions_data(
        self,
        name: str,
        range_str: str = "5m",
        site_val: str | None = None,
        limit: int = 30,
    ) -> list[dict[str, Any]]:
        range_str = validate_range(range_str)
        limit = max(1, int(limit))
        cleaned = str(name).strip()
        if not cleaned:
            raise ValueError("Search or host filter term cannot be empty")
        where_sql, params = self._base_where(range_str, dir_val=None, site_val=site_val)
        params["term"] = cleaned
        params["limit"] = limit
        sql = (
            f"SELECT site, src_host, dst_host, src_addr, dst_addr, dst_port, proto, "
            f"count() AS flows, sum(bytes) AS total_bytes "
            f"FROM {self._table_ref} WHERE {where_sql} AND ("
            f"positionCaseInsensitive(src_host, {{term:String}}) > 0 OR "
            f"positionCaseInsensitive(dst_host, {{term:String}}) > 0 OR "
            f"positionCaseInsensitive(src_addr, {{term:String}}) > 0 OR "
            f"positionCaseInsensitive(dst_addr, {{term:String}}) > 0"
            f") GROUP BY site, src_host, dst_host, dst_port, proto, src_addr, dst_addr "
            f"ORDER BY total_bytes DESC LIMIT {{limit:UInt32}} FORMAT JSON"
        )
        rows = self.query_sql(sql, params)
        return [
            {
                "site": str(r.get("site") or "?"),
                "src": str(r.get("src_host") or ""),
                "dst": str(r.get("dst_host") or ""),
                "src_addr": str(r.get("src_addr") or ""),
                "dst_addr": str(r.get("dst_addr") or ""),
                "port": "" if r.get("dst_port") is None else str(r.get("dst_port")),
                "proto": str(r.get("proto") or ""),
                "flows": safe_int(r.get("flows"), 0),
                "bytes": safe_int(r.get("total_bytes"), 0),
            }
            for r in rows
        ]

    @staticmethod
    def _search_term_clause(param_name: str) -> str:
        p = f"{{{param_name}:String}}"
        return (
            f"("
            f"positionCaseInsensitive(src_host, {p}) > 0 OR "
            f"positionCaseInsensitive(dst_host, {p}) > 0 OR "
            f"positionCaseInsensitive(src_addr, {p}) > 0 OR "
            f"positionCaseInsensitive(dst_addr, {p}) > 0 OR "
            f"positionCaseInsensitive(proto, {p}) > 0 OR "
            f"positionCaseInsensitive(toString(src_port), {p}) > 0 OR "
            f"positionCaseInsensitive(toString(dst_port), {p}) > 0"
            f")"
        )

    def get_search_data(
        self,
        term: str = "",
        range_str: str = "5m",
        n: int = 20,
        site_val: str | None = None,
        dir_val: str | None = None,
        peer_term: str | None = None,
        exclude_hosts: Sequence[str] | None = None,
    ) -> tuple[int, list[dict[str, Any]]]:
        range_str = validate_range(range_str)
        n = max(1, int(n))
        where_sql, params = self._base_where(range_str, dir_val=dir_val, site_val=site_val)
        clauses = [where_sql]
        cleaned_term = str(term or "").strip()
        if cleaned_term:
            params["term"] = cleaned_term
            clauses.append(self._search_term_clause("term"))
        cleaned_peer = str(peer_term or "").strip()
        if cleaned_peer:
            params["peer"] = cleaned_peer
            clauses.append(self._search_term_clause("peer"))
        excluded = merge_excluded_hosts(self.config.excluded_hosts, exclude_hosts)
        pair_sql = self._excluded_pair_sql(params, excluded)
        if pair_sql:
            clauses.append(pair_sql)
        params["limit"] = max(500, n)
        full_where = " AND ".join(clauses)
        sql = (
            f"SELECT ts, job, site, dir, bytes, packets, src_addr, dst_addr, "
            f"src_host, dst_host, proto, src_port, dst_port "
            f"FROM {self._table_ref} WHERE {full_where} "
            f"ORDER BY ts DESC LIMIT {{limit:UInt32}} FORMAT JSON"
        )
        lines = [_normalize_ch_row(r) for r in self.query_sql(sql, params)]
        lines = filter_excluded_flows(lines, excluded)
        return len(lines), lines[:n]

    def get_directory_data(
        self,
        range_str: str = "5m",
        site_val: str | None = None,
        limit: int = 500,
    ) -> dict[str, str]:
        range_str = validate_range(range_str)
        limit = max(1, int(limit))
        where_sql, params = self._base_where(range_str, dir_val=None, site_val=site_val)
        params["limit"] = limit
        sql = (
            f"SELECT src_addr, src_host, dst_addr, dst_host "
            f"FROM {self._table_ref} WHERE {where_sql} "
            f"ORDER BY ts DESC LIMIT {{limit:UInt32}} FORMAT JSON"
        )
        rows = self.query_sql(sql, params)
        return build_directory_map(rows)
