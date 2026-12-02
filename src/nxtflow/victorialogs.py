"""VictoriaLogs HTTP client and LogsQL telemetry query engine for nxtflow."""

from __future__ import annotations

import base64
import http.client
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from typing import Any

from nxtflow._backend_base import (
    BackendError,
    aggregate_host_flows,
    aggregate_sessions,
    build_directory_map,
    build_ssl_context,
    extract_matrix_series,
    extract_metric_results,
    filter_excluded_flows,
    merge_excluded_hosts,
    percentile_95,
    rate_window_and_step,
)
from nxtflow.config import (
    NxtflowConfig,
    escape_logsql_string,
    load_config,
    parse_range_seconds,
    sanitize_logsql_regex,
    sanitize_url_for_display,
    validate_dir,
    validate_header_value,
    validate_http_url,
    validate_range,
)

_INT_FIELDS = ("bytes", "packets", "src_port", "dst_port")


class VictoriaLogsError(BackendError):
    """Raised when VictoriaLogs returns an error or cannot be reached."""


def _normalize_flow_row(row: dict[str, Any]) -> dict[str, Any]:
    """Convert stringified integer fields returned by VictoriaLogs into ints where valid."""
    out = dict(row)
    for key in _INT_FIELDS:
        val = out.get(key)
        if isinstance(val, str):
            s = val.strip()
            if s.isascii() and s.isdigit():
                out[key] = int(s, 10)
    return out


class VictoriaLogsClient:
    """Thread-safe VictoriaLogs HTTP API client and LogsQL query builder."""

    def __init__(self, config: NxtflowConfig | None = None) -> None:
        self.config = config or load_config()
        tls_verify = (
            self.config.victorialogs_tls_verify
            if self.config.victorialogs_tls_verify is not None
            else self.config.tls_verify
        )
        self._ssl_ctx = build_ssl_context(tls_verify, error_cls=VictoriaLogsError)

    def _build_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        if self.config.victorialogs_token:
            tok = validate_header_value(self.config.victorialogs_token, "victorialogs_token")
            headers["Authorization"] = f"Bearer {tok}"
        elif self.config.victorialogs_user or self.config.victorialogs_password:
            usr = validate_header_value(self.config.victorialogs_user, "victorialogs_user")
            pwd = validate_header_value(self.config.victorialogs_password, "victorialogs_password")
            creds = f"{usr}:{pwd}".encode()
            headers["Authorization"] = f"Basic {base64.b64encode(creds).decode('ascii')}"
        if self.config.victorialogs_account_id:
            headers["AccountID"] = validate_header_value(
                self.config.victorialogs_account_id, "victorialogs_account_id"
            )
        if self.config.victorialogs_project_id:
            headers["ProjectID"] = validate_header_value(
                self.config.victorialogs_project_id, "victorialogs_project_id"
            )
        return headers

    def _post_raw(self, endpoint: str, params: dict[str, Any] | None = None) -> str:
        body_bytes = urllib.parse.urlencode(params or {}).encode("utf-8")
        try:
            url = validate_http_url(f"{self.config.victorialogs_url.rstrip('/')}{endpoint}", "victorialogs_url")
        except ValueError as exc:
            raise VictoriaLogsError(str(exc)) from exc
        headers = self._build_headers()
        try:
            req = urllib.request.Request(url, data=body_bytes, headers=headers, method="POST")
            with urllib.request.urlopen(  # scheme validated via validate_http_url
                req,
                timeout=self.config.timeout_seconds,
                context=self._ssl_ctx,
            ) as resp:
                return resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace").strip()
            raise VictoriaLogsError(f"HTTP {exc.code}: {body[:200]}") from exc
        except (
            urllib.error.URLError,
            TimeoutError,
            http.client.HTTPException,
            OSError,
            UnicodeDecodeError,
            ValueError,
        ) as exc:
            safe_url = sanitize_url_for_display(self.config.victorialogs_url)
            raise VictoriaLogsError(
                f"VictoriaLogs request failed ({safe_url}): {exc}"
            ) from exc

    def request_json(self, endpoint: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute POST request expecting a JSON object response."""
        raw = self._post_raw(endpoint, params)
        try:
            payload = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError as exc:
            raise VictoriaLogsError(f"Invalid JSON from VictoriaLogs: {raw[:200]}") from exc
        if not isinstance(payload, dict):
            raise VictoriaLogsError(
                f"Unexpected non-object JSON from VictoriaLogs: {type(payload).__name__}"
            )
        if payload.get("status") == "error":
            raise VictoriaLogsError(payload.get("error", "Unknown VictoriaLogs error"))
        return payload

    def request_ndjson(self, endpoint: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """Execute POST request expecting NDJSON flow rows."""
        raw = self._post_raw(endpoint, params)
        rows: list[dict[str, Any]] = []
        for line in raw.splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError as exc:
                raise VictoriaLogsError(f"Invalid NDJSON from VictoriaLogs: {s[:200]}") from exc
            if not isinstance(obj, dict):
                raise VictoriaLogsError(
                    f"Unexpected non-object NDJSON row from VictoriaLogs: {type(obj).__name__}"
                )
            rows.append(_normalize_flow_row(obj))
        return rows

    def check_readiness(self) -> list[str]:
        """Verify VictoriaLogs reachability and discover registered site values."""
        resp = self.request_json(
            "/select/logsql/field_values",
            {
                "query": f'job:="{escape_logsql_string(self.config.job)}"',
                "field": "site",
            },
        )
        raw_vals = resp.get("values", [])
        if not isinstance(raw_vals, list):
            return []
        sites: list[str] = []
        for item in raw_vals:
            if isinstance(item, dict):
                val = str(item.get("value") or "").strip()
                if val:
                    sites.append(val)
            elif isinstance(item, str) and item.strip():
                sites.append(item.strip())
        return sites

    def stats_query(self, expr: str, time_ts: int | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {"query": expr}
        if time_ts is not None:
            params["time"] = str(int(time_ts))
        return self.request_json("/select/logsql/stats_query", params)

    def stats_query_range(
        self,
        expr: str,
        range_str: str = "5m",
        step: str = "15s",
        end_ts: int | None = None,
    ) -> dict[str, Any]:
        range_seconds = parse_range_seconds(range_str)
        now = int(end_ts if end_ts is not None else time.time())
        params = {
            "query": expr,
            "start": str(now - range_seconds),
            "end": str(now),
            "step": step,
        }
        return self.request_json("/select/logsql/stats_query_range", params)

    def log_query(
        self,
        expr: str,
        range_str: str = "5m",
        limit: int = 200,
        end_ts: int | None = None,
    ) -> list[dict[str, Any]]:
        range_seconds = parse_range_seconds(range_str)
        now = int(end_ts if end_ts is not None else time.time())
        params = {
            "query": expr,
            "start": str(now - range_seconds),
            "end": str(now),
            "limit": str(max(1, int(limit))),
        }
        return self.request_ndjson("/select/logsql/query", params)

    def _base_filter(self, dir_val: str | None = None, site_val: str | None = None) -> str:
        d = validate_dir(dir_val)
        parts = [f'job:="{escape_logsql_string(self.config.job)}"']
        parts.append(f'dir:="{d}"' if d else 'dir:~"^(up|down|lan)$"')
        if site_val:
            parts.append(f'site:="{escape_logsql_string(site_val)}"')
        return " ".join(parts)

    def _excluded_host_filters(self, field: str) -> str:
        clauses = [f'{field}:!=""']
        for host in self.config.excluded_hosts:
            safe = escape_logsql_string(host)
            if safe:
                clauses.append(f'NOT {field}:="{safe}"')
        return " ".join(clauses)

    def _excluded_pair_filters(self, excluded: Sequence[str], *, use_dash: bool = False) -> str:
        prefix = "-" if use_dash else "NOT "
        clauses: list[str] = []
        for host in excluded:
            safe = escape_logsql_string(host)
            if safe:
                clauses.append(f'{prefix}src_host:="{safe}" {prefix}dst_host:="{safe}"')
        return " ".join(clauses)

    def _host_match_filter(self, name: str) -> str:
        safe = sanitize_logsql_regex(name)
        return (
            f'(src_host:~"(?i){safe}" OR dst_host:~"(?i){safe}" '
            f'OR src_addr:~"(?i){safe}" OR dst_addr:~"(?i){safe}")'
        )

    def _search_match_filter(self, term: str) -> str:
        safe = sanitize_logsql_regex(term)
        return (
            f'(src_host:~"(?i){safe}" OR dst_host:~"(?i){safe}" '
            f'OR src_addr:~"(?i){safe}" OR dst_addr:~"(?i){safe}" '
            f'OR proto:~"(?i){safe}" OR src_port:~"{safe}" '
            f'OR dst_port:~"{safe}" OR _msg:~"(?i){safe}")'
        )

    def _total_bits(
        self,
        base_sel: str,
        range_str: str = "5m",
        time_ts: int | None = None,
        excluded: Sequence[str] | None = None,
    ) -> float:
        pair_filters = self._excluded_pair_filters(excluded or ())
        full_sel = f"{base_sel} {pair_filters}".strip()
        expr = f"_time:{range_str} {full_sel} | stats sum(bytes) as total_bytes"
        res = extract_metric_results(self.stats_query(expr, time_ts=time_ts))
        return res[0]["value"] * 8.0 if res else 0.0

    def get_status_data(self, range_str: str = "5m") -> dict[str, Any]:
        """Return VictoriaLogs site values and per-site byte counts for collector health verification."""
        range_str = validate_range(range_str)
        sites = self.check_readiness()
        end_ts = int(time.time())
        expr = (
            f'_time:{range_str} job:="{escape_logsql_string(self.config.job)}" '
            f'site:~".+" dir:~"^(up|down|lan)$" | stats by (site, dir) sum(bytes) as total_bytes'
        )
        raw = extract_metric_results(self.stats_query(expr, time_ts=end_ts))
        site_totals: dict[str, float] = {}
        streams: dict[str, float] = {}
        for item in raw:
            s = item["labels"].get("site", "unknown")
            d = item["labels"].get("dir", "?")
            val = item["value"]
            site_totals[s] = site_totals.get(s, 0.0) + val
            streams[f"{s}/{d}"] = val
        return {
            "backend": "victorialogs",
            "url": sanitize_url_for_display(self.config.victorialogs_url),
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
        end_ts = int(time.time())
        win, step = rate_window_and_step(range_str)
        range_s = parse_range_seconds(range_str)
        site_part = f'site:="{escape_logsql_string(site_val)}"' if site_val else ""
        job_part = f'job:="{escape_logsql_string(self.config.job)}"'
        common_sel = f"{job_part} {site_part}".strip()
        dir_filter = [dir_val] if dir_val else ["down", "up", "lan"]
        dir_map = {"down": "download", "up": "upload", "lan": "lan"}

        results: dict[str, Any] = {}
        total_series: dict[Any, float] = {}

        for d in ("down", "up", "lan"):
            label = dir_map[d]
            if d not in dir_filter:
                results[label] = {"bytes": 0.0, "bps": 0.0, "p95_bps": 0.0, "max_bps": 0.0}
                continue
            sum_expr = f'_time:{range_str} {common_sel} dir:="{d}" | stats sum(bytes) as total_bytes'
            r = extract_metric_results(self.stats_query(sum_expr, time_ts=end_ts))
            total_bytes = r[0]["value"] if r else 0.0

            rate_expr = f'{common_sel} dir:="{d}" | stats rate_sum(bytes) as rate_bytes'
            rate_data = self.stats_query_range(rate_expr, range_str, step, end_ts=end_ts)
            rate_vals = extract_matrix_series(rate_data, multiplier=8.0, total_series=total_series)
            results[label] = {
                "bytes": total_bytes,
                "bps": total_bytes / range_s * 8,
                "p95_bps": percentile_95(rate_vals),
                "max_bps": max(rate_vals) if rate_vals else 0.0,
            }

        grand_bytes = sum(v["bytes"] for v in results.values())
        for label in ("download", "upload", "lan"):
            results[label]["share_pct"] = (
                round(results[label]["bytes"] / grand_bytes * 100, 1) if grand_bytes else 0.0
            )

        results["total"] = {
            "bytes": grand_bytes,
            "bps": sum(v["bps"] for v in results.values()),
            "p95_bps": percentile_95(list(total_series.values())),
            "max_bps": max(total_series.values()) if total_series else 0.0,
            "share_pct": 100.0 if grand_bytes else 0.0,
        }

        dir_sel = f'dir:="{dir_val}"' if dir_val else 'dir:~"^(up|down|lan)$"'
        site_expr = f"_time:{range_str} {common_sel} {dir_sel} | stats by (site) sum(bytes) as total_bytes"
        by_site_raw = extract_metric_results(self.stats_query(site_expr, time_ts=end_ts))
        site_sum = sum(r["value"] for r in by_site_raw) or grand_bytes
        by_site: dict[str, dict[str, float]] = {}
        for r in by_site_raw:
            sname = r["labels"].get("site") or "unlabeled"
            by_site[sname] = {
                "bytes": r["value"],
                "bps": r["value"] / range_s * 8,
                "share_pct": round(r["value"] / site_sum * 100, 1) if site_sum else 0.0,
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
        base_sel = self._base_filter(dir_val, site_val)
        excluded = merge_excluded_hosts(self.config.excluded_hosts, exclude_hosts)
        pair_filters = self._excluded_pair_filters(excluded)
        excl = f'{field}:!="" {pair_filters}'.strip()
        end_ts = int(time.time())
        expr = (
            f"_time:{range_str} {base_sel} {excl} "
            f"| stats by ({field}) sum(bytes) as total_bytes "
            f"| sort by (total_bytes desc) | limit {n}"
        )
        results = extract_metric_results(self.stats_query(expr, time_ts=end_ts))[:n]
        total_bits = self._total_bits(base_sel, range_str, time_ts=end_ts, excluded=excluded) or sum(
            r["value"] * 8.0 for r in results
        )
        return [
            {
                "name": r["labels"].get(field, "?"),
                "bits": r["value"] * 8.0,
                "bytes": r["value"],
                "share_pct": round((r["value"] * 8.0) / total_bits * 100, 1) if total_bits else 0.0,
            }
            for r in results
        ]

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
        base_sel = self._base_filter(dir_val, site_val)
        excluded = merge_excluded_hosts(self.config.excluded_hosts, exclude_hosts)
        pair_filters = self._excluded_pair_filters(excluded)
        excl = f'src_host:!="" dst_host:!="" {pair_filters}'.strip()
        end_ts = int(time.time())
        expr = (
            f"_time:{range_str} {base_sel} {excl} "
            f"| stats by (src_host, dst_host) sum(bytes) as total_bytes "
            f"| sort by (total_bytes desc) | limit {n}"
        )
        results = extract_metric_results(self.stats_query(expr, time_ts=end_ts))[:n]
        total_bits = self._total_bits(base_sel, range_str, time_ts=end_ts, excluded=excluded) or sum(
            r["value"] * 8.0 for r in results
        )
        return [
            {
                "src": r["labels"].get("src_host", "?"),
                "dst": r["labels"].get("dst_host", "?"),
                "bits": r["value"] * 8.0,
                "bytes": r["value"],
                "share_pct": round((r["value"] * 8.0) / total_bits * 100, 1) if total_bits else 0.0,
            }
            for r in results
        ]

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
        base_sel = self._base_filter(dir_val, site_val)
        excluded = merge_excluded_hosts(self.config.excluded_hosts, exclude_hosts)
        pair_filters = self._excluded_pair_filters(excluded, use_dash=True)
        excl_part = f" {pair_filters}" if pair_filters else ""
        end_ts = int(time.time())
        expr = (
            f"_time:{range_str} {base_sel} dst_port:>0 dst_port:<10000{excl_part} "
            f"| stats by (dst_port) sum(bytes) as total_bytes "
            f"| sort by (total_bytes desc) | limit {n}"
        )
        results = extract_metric_results(self.stats_query(expr, time_ts=end_ts))[:n]
        total_bits = sum(r["value"] * 8.0 for r in results)
        return [
            {
                "port": str(r["labels"].get("dst_port", "?")),
                "bits": r["value"] * 8.0,
                "bytes": r["value"],
                "share_pct": round((r["value"] * 8.0) / total_bits * 100, 1) if total_bits else 0.0,
            }
            for r in results
        ]

    def get_host_data(
        self,
        name: str,
        range_str: str = "5m",
        site_val: str | None = None,
    ) -> dict[str, Any] | None:
        range_str = validate_range(range_str)
        base_sel = self._base_filter(None, site_val)
        match = self._host_match_filter(name)
        lines = self.log_query(f"{base_sel} {match}", range_str=range_str, limit=500)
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
        base_sel = self._base_filter(None, site_val)
        match = self._host_match_filter(name)
        lines = self.log_query(f"{base_sel} {match}", range_str=range_str, limit=1000)
        return aggregate_sessions(lines, limit=limit)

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
        base_sel = self._base_filter(dir_val, site_val)
        parts = [base_sel]
        cleaned_term = str(term or "").strip()
        if cleaned_term:
            parts.append(self._search_match_filter(cleaned_term))
        cleaned_peer = str(peer_term or "").strip()
        if cleaned_peer:
            parts.append(self._search_match_filter(cleaned_peer))
        excluded = merge_excluded_hosts(self.config.excluded_hosts, exclude_hosts)
        pair_filters = self._excluded_pair_filters(excluded, use_dash=True)
        if pair_filters:
            parts.append(pair_filters)
        lines = self.log_query(" ".join(parts), range_str=range_str, limit=max(500, n))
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
        base_sel = self._base_filter(None, site_val)
        lines = self.log_query(base_sel, range_str=range_str, limit=limit)
        return build_directory_map(lines)
