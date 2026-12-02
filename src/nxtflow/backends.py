"""Shared telemetry backend protocol, base exception, helpers, and factory for nxtflow."""

from __future__ import annotations

import math
import ssl
from collections import Counter
from collections.abc import Sequence
from typing import Any, Protocol

from nxtflow.config import NxtflowConfig, load_config, parse_range_seconds, validate_backend


class BackendError(RuntimeError):
    """Base exception raised when a telemetry backend returns an error or cannot be reached."""


class TelemetryBackend(Protocol):
    """Common query interface implemented by Loki, VictoriaLogs, and ClickHouse clients."""

    def check_readiness(self) -> list[str]: ...

    def get_status_data(self, range_str: str = "5m") -> dict[str, Any]: ...

    def get_summary_data(
        self,
        range_str: str = "5m",
        dir_val: str | None = None,
        site_val: str | None = None,
    ) -> dict[str, Any]: ...

    def get_top_data(
        self,
        field: str,
        n: int = 10,
        range_str: str = "5m",
        dir_val: str | None = None,
        site_val: str | None = None,
        exclude_hosts: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]: ...

    def get_top_connections_data(
        self,
        n: int = 15,
        range_str: str = "5m",
        dir_val: str | None = None,
        site_val: str | None = None,
        exclude_hosts: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]: ...

    def get_top_ports_data(
        self,
        n: int = 10,
        range_str: str = "5m",
        dir_val: str | None = None,
        site_val: str | None = None,
        exclude_hosts: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]: ...

    def get_host_data(
        self,
        name: str,
        range_str: str = "5m",
        site_val: str | None = None,
    ) -> dict[str, Any] | None: ...

    def get_sessions_data(
        self,
        name: str,
        range_str: str = "5m",
        site_val: str | None = None,
        limit: int = 30,
    ) -> list[dict[str, Any]]: ...

    def get_search_data(
        self,
        term: str = "",
        range_str: str = "5m",
        n: int = 20,
        site_val: str | None = None,
        dir_val: str | None = None,
        peer_term: str | None = None,
        exclude_hosts: Sequence[str] | None = None,
    ) -> tuple[int, list[dict[str, Any]]]: ...

    def get_directory_data(
        self,
        range_str: str = "5m",
        site_val: str | None = None,
        limit: int = 500,
    ) -> dict[str, str]: ...


def safe_int(val: Any, default: int = 0) -> int:
    """Safely convert numeric/string flow field values into an int."""
    if isinstance(val, bool) or val is None:
        return default
    try:
        num = float(val)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(num):
        return default
    return int(num)


def build_ssl_context(
    tls_verify: bool | str,
    error_cls: type[BackendError] = BackendError,
) -> ssl.SSLContext:
    """Create SSLContext from bool/CA-path setting, raising error_cls on invalid paths."""
    try:
        if tls_verify is False:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        if isinstance(tls_verify, str):
            return ssl.create_default_context(cafile=tls_verify)
        return ssl.create_default_context()
    except (OSError, ssl.SSLError) as exc:
        raise error_cls(f"Invalid TLS configuration ({tls_verify!r}): {exc}") from exc


def percentile_95(values: list[float]) -> float:
    """Return 95th percentile of a list of float values (0.0 when empty)."""
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, int(0.95 * (len(s) - 1) + 0.5))
    return s[idx]


def rate_window_and_step(range_str: str) -> tuple[str, str]:
    """Select smoothing rate window and step interval based on query range."""
    secs = parse_range_seconds(range_str)
    if secs <= 900:
        return "1m", "15s"
    if secs <= 3600:
        return "2m", "30s"
    if secs <= 21600:
        return "2m", "60s"
    if secs <= 86400:
        return "5m", "5m"
    if secs <= 604800:
        return "15m", "15m"
    return "1h", "1h"


def extract_metric_results(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse Prometheus-compatible instant vector response into sorted label/value dicts."""
    data_block = data.get("data") if isinstance(data, dict) else None
    results = data_block.get("result") if isinstance(data_block, dict) else None
    if not isinstance(results, list):
        return []
    out = []
    for item in results:
        if not isinstance(item, dict):
            continue
        raw_labels = item.get("metric")
        labels = raw_labels if isinstance(raw_labels, dict) else {}
        raw_val = item.get("value")
        if isinstance(raw_val, (list, tuple)) and len(raw_val) > 1:
            try:
                value = float(raw_val[1])
                if not math.isfinite(value):
                    value = 0.0
            except (TypeError, ValueError, OverflowError):
                value = 0.0
        else:
            value = 0.0
        out.append({"labels": labels, "value": value})
    out.sort(key=lambda x: x["value"], reverse=True)
    return out


def extract_matrix_series(
    data: dict[str, Any],
    multiplier: float = 1.0,
    total_series: dict[Any, float] | None = None,
) -> list[float]:
    """Parse Prometheus-compatible matrix response values into a flat rate list."""
    rate_vals: list[float] = []
    data_block = data.get("data") if isinstance(data, dict) else None
    results = data_block.get("result") if isinstance(data_block, dict) else None
    if not isinstance(results, list):
        return rate_vals
    for series in results:
        if not isinstance(series, dict):
            continue
        series_values = series.get("values")
        if not isinstance(series_values, list):
            continue
        for entry in series_values:
            if not isinstance(entry, (list, tuple)) or len(entry) < 2:
                continue
            ts, val = entry[0], entry[1]
            try:
                v = float(val) * multiplier
            except (TypeError, ValueError, OverflowError):
                continue
            if not math.isfinite(v):
                continue
            rate_vals.append(v)
            if total_series is not None:
                total_series[ts] = total_series.get(ts, 0.0) + v
    return rate_vals


def aggregate_host_flows(name: str, lines: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Aggregate flow dicts into the host profile breakdown."""
    if not lines:
        return None
    dirs: Counter[str] = Counter()
    sites: Counter[str] = Counter()
    total_bytes = 0
    peers: Counter[str] = Counter()
    ports: Counter[Any] = Counter()
    ips: Counter[str] = Counter()
    needle = name.strip().lower()
    for line in lines:
        dirs[str(line.get("dir") or "?")] += 1
        sites[str(line.get("site") or "?")] += 1
        b = safe_int(line.get("bytes"), 0)
        total_bytes += b
        src = str(line.get("src_host") or "")
        dst = str(line.get("dst_host") or "")
        src_addr = str(line.get("src_addr") or "")
        dst_addr = str(line.get("dst_addr") or "")
        src_match = needle in src.lower() or needle in src_addr.lower()
        dst_match = needle in dst.lower() or needle in dst_addr.lower()
        if src_match:
            peer = dst
            if src_addr:
                ips[src_addr] += b
        else:
            peer = src
        if dst_match and dst_addr and (not src_match or dst_addr != src_addr):
            ips[dst_addr] += b
        if peer:
            peers[peer] += b
        raw_port = line.get("dst_port")
        if raw_port is None or raw_port == "":
            port_key: int | str = "?"
        elif isinstance(raw_port, (int, str)) and not isinstance(raw_port, bool):
            port_key = raw_port
        elif isinstance(raw_port, float) and math.isfinite(raw_port):
            port_key = int(raw_port) if raw_port.is_integer() else str(raw_port)
        else:
            port_key = str(raw_port)
        ports[port_key] += b
    return {
        "host": name,
        "flows": len(lines),
        "bytes": total_bytes,
        "direction": dict(dirs),
        "sites": dict(sites),
        "top_peers": [{"name": k, "bytes": v} for k, v in peers.most_common(10)],
        "top_ports": [{"port": k, "bytes": v} for k, v in ports.most_common(10)],
        "ips": [{"ip": k, "bytes": v} for k, v in ips.most_common(20)],
    }


def aggregate_sessions(lines: list[dict[str, Any]], limit: int = 30) -> list[dict[str, Any]]:
    """Aggregate flow dicts into sorted 5-tuple session summaries."""
    if not lines:
        return []
    sessions: Counter[tuple[str, str, str, str, str, str, str, str]] = Counter()
    session_bytes: Counter[tuple[str, str, str, str, str, str, str, str]] = Counter()
    for line in lines:
        raw_port = line.get("dst_port")
        key = (
            str(line.get("site") or "?"),
            str(line.get("src_host") or ""),
            str(line.get("dst_host") or ""),
            "" if raw_port is None else str(raw_port),
            str(line.get("proto") or ""),
            str(line.get("src_addr") or ""),
            str(line.get("dst_addr") or ""),
            str(line.get("nat_dst") or ""),
        )
        sessions[key] += 1
        session_bytes[key] += safe_int(line.get("bytes"), 0)
    sorted_sessions = sorted(session_bytes.items(), key=lambda x: x[1], reverse=True)
    out: list[dict[str, Any]] = []
    for k, b in sorted_sessions[:limit]:
        row: dict[str, Any] = {
            "site": k[0],
            "src": k[1],
            "dst": k[2],
            "src_addr": k[5],
            "dst_addr": k[6],
            "port": k[3],
            "proto": k[4],
            "flows": sessions[k],
            "bytes": b,
        }
        if k[7]:
            row["nat_dst"] = k[7]
        out.append(row)
    return out


def merge_excluded_hosts(
    config_excluded: Sequence[str] | None,
    extra_excluded: Sequence[str] | None = None,
) -> list[str]:
    """Merge configured and caller-supplied excluded hosts, deduplicated in order."""
    merged: list[str] = []
    seen: set[str] = set()
    for source in (config_excluded or (), extra_excluded or ()):
        for item in source:
            if item is None:
                continue
            cleaned = str(item).replace("\r", "").replace("\n", "").replace("\x00", "").strip()
            if not cleaned or cleaned in seen:
                continue
            seen.add(cleaned)
            merged.append(cleaned)
    return merged


def filter_excluded_flows(
    lines: list[dict[str, Any]],
    excluded: Sequence[str] | None,
) -> list[dict[str, Any]]:
    """Filter out flow dicts whose src_host or dst_host matches any excluded host."""
    if not excluded:
        return lines
    excluded_set = {str(h).strip().lower() for h in excluded if h is not None and str(h).strip()}
    if not excluded_set:
        return lines
    out: list[dict[str, Any]] = []
    for line in lines:
        src = str(line.get("src_host") or "").strip().lower()
        dst = str(line.get("dst_host") or "").strip().lower()
        if src in excluded_set or dst in excluded_set:
            continue
        out.append(line)
    return out


def build_directory_map(lines: list[dict[str, Any]]) -> dict[str, str]:
    """Build sorted IP -> hostname mapping from flow dicts."""
    mapping: dict[str, str] = {}
    for line in lines:
        for addr_key, host_key in (("src_addr", "src_host"), ("dst_addr", "dst_host")):
            addr = str(line.get(addr_key) or "").strip()
            host = str(line.get(host_key) or "").strip()
            if addr and host and addr != host:
                mapping[addr] = host
    return dict(sorted(mapping.items(), key=lambda item: (item[1], item[0])))


def create_backend_client(cfg: NxtflowConfig | None = None) -> TelemetryBackend:
    """Instantiate the configured telemetry backend client (loki, victorialogs, or clickhouse)."""
    resolved = cfg or load_config()
    backend = validate_backend(resolved.backend)
    if backend == "loki":
        from nxtflow.loki import LokiClient

        return LokiClient(resolved)
    if backend == "victorialogs":
        from nxtflow.victorialogs import VictoriaLogsClient

        return VictoriaLogsClient(resolved)
    from nxtflow.clickhouse import ClickHouseClient

    return ClickHouseClient(resolved)
