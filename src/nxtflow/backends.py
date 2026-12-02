"""Shared telemetry backend protocol, base exception, helpers, and factory for nxtflow."""

from __future__ import annotations

from nxtflow._backend_base import (
    BackendError,
    TelemetryBackend,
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
    safe_int,
)
from nxtflow.config import NxtflowConfig, load_config, validate_backend

__all__ = [
    "BackendError",
    "TelemetryBackend",
    "aggregate_host_flows",
    "aggregate_sessions",
    "build_directory_map",
    "build_ssl_context",
    "create_backend_client",
    "extract_matrix_series",
    "extract_metric_results",
    "filter_excluded_flows",
    "merge_excluded_hosts",
    "percentile_95",
    "rate_window_and_step",
    "safe_int",
]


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
