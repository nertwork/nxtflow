"""nxtflow-enricher: GoFlow2 HTTP/file/stdin ingest, host/CIDR/rDNS/NetBox enrichment, and Loki shipper."""

from __future__ import annotations

import argparse
import base64
import contextlib
import gzip
import http.client
import ipaddress
import json
import logging
import math
import os
import signal
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, NoReturn, TextIO

import yaml
from prometheus_client import CollectorRegistry, Counter, Gauge, generate_latest

from nxtflow.config import (
    DEFAULT_BACKEND,
    parse_tls_verify,
    parse_ttl_days,
    sanitize_url_for_display,
    validate_backend,
    validate_header_value,
    validate_http_url,
    validate_sql_identifier,
)
from nxtflow.enricher.default_cidrs import (
    PROTO_MAP,
    PUBLIC_WELL_KNOWN_IPS,
    lookup_public_cidr,
    simplify_rdns,
)

LOGGER = logging.getLogger("nxtflow.enricher")


_DEFAULT_MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024
_MAX_CHUNK_TRAILER_LINES = 64
_MAX_CHUNK_TRAILER_BYTES = 65536


class PayloadTooLargeError(ValueError):
    """Raised when compressed or decompressed ingest payload exceeds configured limits."""


def _reject_non_finite(token: str) -> NoReturn:
    raise ValueError(f"Non-finite JSON constant not allowed: {token}")


def _to_nonneg_int(value: Any, field_name: str) -> int:
    if value is None or value == "":
        return 0
    if isinstance(value, bool):
        raise TypeError(f"{field_name} must not be boolean")
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{field_name} must be finite")
        iv = int(value)
    elif isinstance(value, int):
        iv = value
    elif isinstance(value, str):
        s = value.strip()
        if not s:
            return 0
        try:
            iv = int(s)
        except ValueError:
            fv = float(s)
            if not math.isfinite(fv):
                raise ValueError(f"{field_name} must be finite") from None
            iv = int(fv)
    else:
        iv = int(value)
    if iv < 0:
        raise ValueError(f"{field_name} must be non-negative")
    return iv


def _parse_host_port(listen_addr: str, default_host: str = "0.0.0.0", default_port: int = 8081) -> tuple[str, int]:
    raw = str(listen_addr or "").strip()
    if not raw:
        return default_host, default_port
    if raw.startswith("["):
        if "]:" in raw:
            host_part, _, port_part = raw[1:].partition("]:")
            return host_part or default_host, int(port_part or default_port)
        if raw.endswith("]"):
            return raw[1:-1] or default_host, default_port
        raise ValueError(f"Invalid bracketed listen address: {raw!r}")
    if raw.count(":") > 1:
        return raw, default_port
    if ":" not in raw:
        return raw, default_port
    host_part, port_part = raw.rsplit(":", 1)
    return (host_part or default_host), int(port_part or default_port)


def _parse_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    s = str(value).strip().lower()
    if s in ("true", "1", "yes", "on"):
        return True
    if s in ("false", "0", "no", "off"):
        return False
    return default


def _build_ssl_context(tls_verify: bool | str, ca_file: str = "") -> ssl.SSLContext:
    if ca_file:
        return ssl.create_default_context(cafile=ca_file)
    if tls_verify is False:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if isinstance(tls_verify, str):
        return ssl.create_default_context(cafile=tls_verify)
    return ssl.create_default_context()


def _parse_cidr_list(items: Iterable[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in items:
        if raw is None:
            continue
        s = str(raw).strip()
        if s:
            nets.append(ipaddress.ip_network(s, strict=False))
    return nets


def _parse_named_cidrs(
    items: Iterable[dict[str, Any]],
) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]]:
    out: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
    for entry in items:
        if not isinstance(entry, dict):
            continue
        raw_cidr = entry.get("cidr")
        raw_name = entry.get("name")
        cidr = str(raw_cidr).strip() if raw_cidr is not None else ""
        name = str(raw_name).strip() if raw_name is not None else ""
        if cidr and name:
            out.append((ipaddress.ip_network(cidr, strict=False), name))
    out.sort(key=lambda item: (-item[0].prefixlen, str(item[0])))
    return out


def _decompress_gzip_bounded(raw_bytes: bytes, max_bytes: int) -> bytes:
    if not raw_bytes:
        return b""
    if max_bytes <= 0:
        raise PayloadTooLargeError(f"Decompressed payload exceeds limit ({max_bytes} bytes)")

    out = bytearray()
    mv = memoryview(raw_bytes)
    pos = 0
    total_len = len(mv)

    while pos < total_len:
        if pos > 0 and mv[pos : pos + 2].tobytes() != b"\x1f\x8b":
            if all(b == 0 for b in mv[pos:]):
                break
            raise ValueError("Invalid gzip payload: trailing non-gzip data")

        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        remaining = mv[pos:]
        idx = 0
        try:
            while idx < len(remaining) and not decomp.eof:
                piece = remaining[idx : idx + 65536]
                idx += len(piece)
                pending = bytes(piece)
                while pending:
                    rem_out = max_bytes - len(out)
                    part = decomp.decompress(pending, max_length=rem_out + 1)
                    out.extend(part)
                    if len(out) > max_bytes:
                        raise PayloadTooLargeError(
                            f"Decompressed gzip payload exceeds limit ({max_bytes} bytes)"
                        )
                    pending = decomp.unconsumed_tail
            if not decomp.eof:
                raise ValueError("Invalid gzip payload: truncated gzip stream")
            rem_out = max_bytes - len(out)
            tail = decomp.flush(rem_out + 1)
            out.extend(tail)
            if len(out) > max_bytes:
                raise PayloadTooLargeError(
                    f"Decompressed gzip payload exceeds limit ({max_bytes} bytes)"
                )
        except PayloadTooLargeError:
            raise
        except (OSError, EOFError, zlib.error) as exc:
            raise ValueError(f"Invalid gzip payload: {exc}") from exc

        consumed = idx - len(decomp.unused_data)
        if consumed <= 0:
            raise ValueError("Invalid gzip payload: unable to advance stream")
        pos += consumed

    return bytes(out)


def parse_goflow2_batch(
    raw_bytes: bytes,
    content_encoding: str = "",
    max_decompressed_bytes: int = _DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> tuple[list[dict[str, Any]], int]:
    """Parse GoFlow2 JSON object, JSON array, or NDJSON (optionally gzip-compressed).

    Returns (valid_records, parse_error_count). Raises ValueError when body is non-empty
    yet completely unparseable as JSON/NDJSON, or PayloadTooLargeError on gzip expansion overflow.
    """
    payload = raw_bytes
    if content_encoding.lower().strip() == "gzip" or payload.startswith(b"\x1f\x8b"):
        payload = _decompress_gzip_bounded(payload, max_bytes=max_decompressed_bytes)

    text = payload.decode("utf-8", errors="replace").strip()
    if not text:
        return [], 0

    if text.startswith(("{", "[")):
        try:
            parsed = json.loads(text, parse_constant=_reject_non_finite)
        except (json.JSONDecodeError, ValueError) as exc:
            if "\n" not in text and not isinstance(exc, json.JSONDecodeError):
                raise
            parsed = None
        else:
            if isinstance(parsed, dict):
                return [parsed], 0
            if isinstance(parsed, list):
                records = [item for item in parsed if isinstance(item, dict)]
                return records, len(parsed) - len(records)
            raise ValueError("JSON payload must be an object or array")

    decoder = json.JSONDecoder(parse_constant=_reject_non_finite)
    records: list[dict[str, Any]] = []
    errors = 0
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        idx = 0
        n = len(s)
        while idx < n:
            while idx < n and s[idx].isspace():
                idx += 1
            if idx >= n:
                break
            try:
                obj, next_idx = decoder.raw_decode(s, idx)
            except (json.JSONDecodeError, ValueError):
                errors += 1
                break
            idx = next_idx
            if isinstance(obj, dict):
                records.append(obj)
            elif isinstance(obj, list):
                for item in obj:
                    if isinstance(item, dict):
                        records.append(item)
                    else:
                        errors += 1
            else:
                errors += 1

    if not records and errors > 0:
        raise ValueError("All NDJSON lines failed JSON parsing")
    return records, errors


def parse_goflow2_payload(
    raw_bytes: bytes,
    content_encoding: str = "",
    max_decompressed_bytes: int = _DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> list[dict[str, Any]]:
    """Convenience wrapper returning only parsed flow dicts."""
    records, _ = parse_goflow2_batch(
        raw_bytes,
        content_encoding=content_encoding,
        max_decompressed_bytes=max_decompressed_bytes,
    )
    return records


_PROTO_CANONICAL: dict[str, str] = {v.upper(): v for v in PROTO_MAP.values()}
_PROTO_CANONICAL.update(
    {
        "IPV6-ICMP": "ICMPv6",
        "IGMP": "IGMP",
        "VRRP": "VRRP",
        "L2TP": "L2TP",
        "ARP": "ARP",
        "UNKNOWN": "UNKNOWN",
        "OTHER": "OTHER",
    }
)


def normalize_proto(raw_proto: Any) -> str:
    """Normalize GoFlow2 protocol name or IANA protocol number with bounded cardinality."""
    if raw_proto is None:
        return ""
    if isinstance(raw_proto, bool):
        return "OTHER"
    if isinstance(raw_proto, int):
        if 0 <= raw_proto < 256:
            return PROTO_MAP.get(raw_proto, str(raw_proto))
        return "OTHER"
    s = str(raw_proto).strip()
    if not s:
        return ""
    if s.isdigit():
        num = int(s)
        if 0 <= num < 256:
            return PROTO_MAP.get(num, str(num))
        return "OTHER"
    return _PROTO_CANONICAL.get(s.upper(), "OTHER")


@dataclass
class EnricherConfig:
    """Full configuration model for nxtflow-enricher."""

    site: str = "default"
    job: str = "nxtflow"
    include_sampler_label: bool = False

    http_enabled: bool = True
    http_listen_addr: str = "0.0.0.0:8081"
    max_body_bytes: int = 10 * 1024 * 1024

    file_enabled: bool = False
    file_path: str = "/var/log/goflow2/raw.jsonl"
    file_poll_interval: float = 0.2
    file_position_file: str = "/tmp/nxtflow-enricher.pos"
    file_truncate_bytes: int = 50 * 1024 * 1024

    stdin_enabled: bool = False
    metrics_listen_addr: str = "0.0.0.0:9090"

    respect_sampling_rate: bool = True
    default_sampling_rate: int = 1

    local_cidrs: list[str] = field(
        default_factory=lambda: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
    )
    wan_ips: list[str] = field(default_factory=list)
    internal_cidrs: list[dict[str, str]] = field(default_factory=list)
    excluded_hosts: list[str] = field(default_factory=list)
    nat_correlation_enabled: bool = True
    nat_ttl_seconds: float = 600.0
    nat_max_entries: int = 100000

    static_hosts: dict[str, str] = field(default_factory=dict)
    services: dict[str, str] = field(default_factory=dict)
    extra_cidrs: list[dict[str, str]] = field(default_factory=list)
    use_default_cidrs: bool = True

    rdns_enabled: bool = True
    rdns_private: bool = False
    rdns_timeout_seconds: float = 1.5
    rdns_max_entries: int = 10000
    rdns_ttl_seconds: float = 3600.0
    rdns_negative_ttl_seconds: float = 300.0

    netbox_enabled: bool = False
    netbox_url: str = ""
    netbox_token: str = ""
    netbox_tls_verify: bool | str = True
    netbox_sync_interval: float = 300.0
    netbox_timeout_seconds: float = 10.0
    netbox_strip_domain: bool = False

    shipper_mode: str = "direct"  # "direct" | "file" | "alloy"
    shipper_backend: str = DEFAULT_BACKEND  # "victorialogs" | "loki" | "clickhouse"
    loki_url: str = ""
    loki_tenant_id: str = ""
    loki_username: str = ""
    loki_password: str = ""
    loki_bearer_token: str = ""
    loki_tls_verify: bool | str = True
    loki_ca_file: str = ""
    loki_timeout_seconds: float = 10.0
    victorialogs_url: str = ""
    victorialogs_username: str = ""
    victorialogs_password: str = ""
    victorialogs_bearer_token: str = ""
    victorialogs_account_id: str = ""
    victorialogs_project_id: str = ""
    victorialogs_tls_verify: bool | str = True
    victorialogs_ca_file: str = ""
    victorialogs_timeout_seconds: float = 10.0
    clickhouse_url: str = ""
    clickhouse_database: str = "nxtflow"
    clickhouse_table: str = "flows"
    clickhouse_username: str = "default"
    clickhouse_password: str = ""
    clickhouse_ttl_days: int = 7
    clickhouse_auto_create_table: bool = True
    clickhouse_tls_verify: bool | str = True
    clickhouse_ca_file: str = ""
    clickhouse_timeout_seconds: float = 10.0
    batch_max_entries: int = 500
    batch_max_wait_seconds: float = 1.0
    ring_buffer_max_flows: int = 50000
    max_retries: int = 5
    initial_backoff_seconds: float = 0.5
    max_backoff_seconds: float = 30.0
    shipper_file_path: str = "/var/log/nxtflow/flows.jsonl"
    shipper_file_truncate_bytes: int = 50 * 1024 * 1024
    max_decompressed_bytes: int | None = None

    def clamp_bounds(self) -> None:
        self.shipper_backend = validate_backend(self.shipper_backend)
        self.clickhouse_database = validate_sql_identifier(self.clickhouse_database, "clickhouse_database")
        self.clickhouse_table = validate_sql_identifier(self.clickhouse_table, "clickhouse_table")
        self.clickhouse_ttl_days = parse_ttl_days(self.clickhouse_ttl_days)
        self.ring_buffer_max_flows = max(1, int(self.ring_buffer_max_flows))
        self.batch_max_entries = max(1, int(self.batch_max_entries))
        self.batch_max_wait_seconds = max(0.01, float(self.batch_max_wait_seconds))
        self.max_body_bytes = max(0, int(self.max_body_bytes))
        self.file_poll_interval = max(0.01, float(self.file_poll_interval))
        self.netbox_sync_interval = max(1.0, float(self.netbox_sync_interval))
        self.default_sampling_rate = max(1, int(self.default_sampling_rate))
        self.max_retries = max(0, int(self.max_retries))
        self.initial_backoff_seconds = max(0.0, float(self.initial_backoff_seconds))
        self.max_backoff_seconds = max(self.initial_backoff_seconds, float(self.max_backoff_seconds))
        self.loki_timeout_seconds = max(0.1, float(self.loki_timeout_seconds))
        self.victorialogs_timeout_seconds = max(0.1, float(self.victorialogs_timeout_seconds))
        self.clickhouse_timeout_seconds = max(0.1, float(self.clickhouse_timeout_seconds))
        self.netbox_timeout_seconds = max(0.1, float(self.netbox_timeout_seconds))
        self.rdns_timeout_seconds = max(0.05, float(self.rdns_timeout_seconds))
        self.rdns_max_entries = max(1, int(self.rdns_max_entries))
        self.nat_ttl_seconds = max(0.01, float(self.nat_ttl_seconds))
        self.nat_max_entries = max(1, int(self.nat_max_entries))
        if self.max_decompressed_bytes is not None:
            self.max_decompressed_bytes = max(0, int(self.max_decompressed_bytes))
        self.netbox_token = validate_header_value(self.netbox_token, "netbox_token")
        self.loki_tenant_id = validate_header_value(self.loki_tenant_id, "loki_tenant_id")
        self.loki_username = validate_header_value(self.loki_username, "loki_username")
        self.loki_password = validate_header_value(self.loki_password, "loki_password")
        self.loki_bearer_token = validate_header_value(self.loki_bearer_token, "loki_bearer_token")
        self.victorialogs_username = validate_header_value(self.victorialogs_username, "victorialogs_username")
        self.victorialogs_password = validate_header_value(self.victorialogs_password, "victorialogs_password")
        self.victorialogs_bearer_token = validate_header_value(
            self.victorialogs_bearer_token, "victorialogs_bearer_token"
        )
        self.victorialogs_account_id = validate_header_value(
            self.victorialogs_account_id, "victorialogs_account_id"
        )
        self.victorialogs_project_id = validate_header_value(
            self.victorialogs_project_id, "victorialogs_project_id"
        )
        self.clickhouse_username = validate_header_value(self.clickhouse_username, "clickhouse_username")
        self.clickhouse_password = validate_header_value(self.clickhouse_password, "clickhouse_password")

    def __post_init__(self) -> None:
        self.clamp_bounds()


def _apply_batch_settings(cfg: EnricherConfig, section: dict[str, Any]) -> None:
    if section.get("batchMaxEntries") is not None:
        cfg.batch_max_entries = int(section["batchMaxEntries"])
    if section.get("batchMaxWaitSeconds") is not None:
        cfg.batch_max_wait_seconds = float(section["batchMaxWaitSeconds"])
    if section.get("ringBufferMaxFlows") is not None:
        cfg.ring_buffer_max_flows = int(section["ringBufferMaxFlows"])
    if section.get("maxRetries") is not None:
        cfg.max_retries = int(section["maxRetries"])
    if section.get("initialBackoffSeconds") is not None:
        cfg.initial_backoff_seconds = float(section["initialBackoffSeconds"])
    if section.get("maxBackoffSeconds") is not None:
        cfg.max_backoff_seconds = float(section["maxBackoffSeconds"])


def load_enricher_config(
    config_file: str | Path | None = None,
    **overrides: Any,
) -> EnricherConfig:
    """Load enricher YAML configuration with environment variable overrides."""
    cfg = EnricherConfig()
    backend_explicit = False
    loki_url_explicit = False
    vl_url_explicit = False
    loki_sec_yaml: dict[str, Any] = {}
    vl_sec_yaml: dict[str, Any] = {}
    ch_sec_yaml: dict[str, Any] = {}

    env_path = os.environ.get("NXTFLOW_CONFIG_FILE", "").strip()
    default_path = Path("/etc/nxtflow/enricher.yaml")
    chosen: Path | None = None
    explicit = False
    if config_file:
        chosen = Path(config_file).expanduser()
        explicit = True
    elif env_path:
        chosen = Path(env_path).expanduser()
        explicit = True
    elif default_path.is_file():
        chosen = default_path

    if chosen is not None and explicit and not chosen.is_file():
        raise FileNotFoundError(f"Enricher config file not found: {chosen}")

    if chosen is not None and chosen.is_file():
        data = yaml.safe_load(chosen.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise ValueError(f"Enricher config {chosen} must be a YAML mapping")

        collector = data.get("collector") or {}
        if isinstance(collector, dict):
            if collector.get("site") is not None:
                cfg.site = str(collector["site"])
            if collector.get("job") is not None:
                cfg.job = str(collector["job"])
            cfg.include_sampler_label = _parse_bool(collector.get("includeSamplerLabel"), cfg.include_sampler_label)

        ingest = data.get("ingest") or {}
        if isinstance(ingest, dict):
            http_sec = ingest.get("http") or {}
            if isinstance(http_sec, dict):
                cfg.http_enabled = _parse_bool(http_sec.get("enabled"), cfg.http_enabled)
                if http_sec.get("listenAddr") is not None:
                    cfg.http_listen_addr = str(http_sec["listenAddr"])
                if http_sec.get("maxBodyBytes") is not None:
                    cfg.max_body_bytes = int(http_sec["maxBodyBytes"])
                if http_sec.get("maxDecompressedBytes") is not None:
                    cfg.max_decompressed_bytes = int(http_sec["maxDecompressedBytes"])
            file_sec = ingest.get("file") or {}
            if isinstance(file_sec, dict):
                cfg.file_enabled = _parse_bool(file_sec.get("enabled"), cfg.file_enabled)
                if file_sec.get("path") is not None:
                    cfg.file_path = str(file_sec["path"])
                if file_sec.get("pollIntervalSeconds") is not None:
                    cfg.file_poll_interval = float(file_sec["pollIntervalSeconds"])
                if file_sec.get("positionFile") is not None:
                    cfg.file_position_file = str(file_sec["positionFile"])
                if file_sec.get("truncateAtBytes") is not None:
                    cfg.file_truncate_bytes = int(file_sec["truncateAtBytes"])
            stdin_sec = ingest.get("stdin") or {}
            if isinstance(stdin_sec, dict):
                cfg.stdin_enabled = _parse_bool(stdin_sec.get("enabled"), cfg.stdin_enabled)
            if cfg.file_enabled and cfg.file_path == "-":
                cfg.file_enabled = False
                cfg.stdin_enabled = True

        metrics_sec = data.get("metrics") or {}
        if isinstance(metrics_sec, dict) and metrics_sec.get("listenAddr") is not None:
            cfg.metrics_listen_addr = str(metrics_sec["listenAddr"])

        sampling = data.get("sampling") or {}
        if isinstance(sampling, dict):
            cfg.respect_sampling_rate = _parse_bool(sampling.get("respectSamplingRate"), cfg.respect_sampling_rate)
            if sampling.get("defaultSamplingRate") is not None:
                cfg.default_sampling_rate = max(1, int(sampling["defaultSamplingRate"]))

        classification = data.get("classification") or {}
        if isinstance(classification, dict):
            if isinstance(classification.get("localCidrs"), list):
                cfg.local_cidrs = [str(c) for c in classification["localCidrs"] if c is not None]
            if isinstance(classification.get("wanIps"), list):
                cfg.wan_ips = [str(ip).strip() for ip in classification["wanIps"] if ip is not None and str(ip).strip()]
            if isinstance(classification.get("internalCidrs"), list):
                cfg.internal_cidrs = list(classification["internalCidrs"])
            if isinstance(classification.get("excludedHosts"), list):
                cfg.excluded_hosts = [
                    str(h).strip() for h in classification["excludedHosts"] if h is not None and str(h).strip()
                ]
            nat_corr = classification.get("natCorrelation") or {}
            if isinstance(nat_corr, dict):
                cfg.nat_correlation_enabled = _parse_bool(nat_corr.get("enabled"), cfg.nat_correlation_enabled)
                if nat_corr.get("ttlSeconds") is not None:
                    cfg.nat_ttl_seconds = float(nat_corr["ttlSeconds"])
                if nat_corr.get("maxEntries") is not None:
                    cfg.nat_max_entries = int(nat_corr["maxEntries"])

        resolution = data.get("resolution") or {}
        if isinstance(resolution, dict):
            if isinstance(resolution.get("staticHosts"), dict):
                cfg.static_hosts = {
                    str(k).strip(): str(v).strip()
                    for k, v in resolution["staticHosts"].items()
                    if k is not None and v is not None
                }
            if isinstance(resolution.get("services"), dict):
                cfg.services = {
                    str(k).strip(): str(v).strip()
                    for k, v in resolution["services"].items()
                    if k is not None and v is not None
                }
            if isinstance(resolution.get("extraCidrs"), list):
                cfg.extra_cidrs = list(resolution["extraCidrs"])
            cfg.use_default_cidrs = _parse_bool(resolution.get("useDefaultCidrs"), cfg.use_default_cidrs)
            rdns = resolution.get("rdns") or {}
            if isinstance(rdns, dict):
                cfg.rdns_enabled = _parse_bool(rdns.get("enabled"), cfg.rdns_enabled)
                cfg.rdns_private = _parse_bool(rdns.get("private"), cfg.rdns_private)
                if rdns.get("timeoutSeconds") is not None:
                    cfg.rdns_timeout_seconds = float(rdns["timeoutSeconds"])
                if rdns.get("maxEntries") is not None:
                    cfg.rdns_max_entries = int(rdns["maxEntries"])
                if rdns.get("ttlSeconds") is not None:
                    cfg.rdns_ttl_seconds = float(rdns["ttlSeconds"])
                if rdns.get("negativeTtlSeconds") is not None:
                    cfg.rdns_negative_ttl_seconds = float(rdns["negativeTtlSeconds"])

        netbox = data.get("netbox") or {}
        if isinstance(netbox, dict):
            cfg.netbox_enabled = _parse_bool(netbox.get("enabled"), cfg.netbox_enabled)
            if netbox.get("url") is not None:
                cfg.netbox_url = str(netbox["url"]).rstrip("/")
            if netbox.get("token") is not None:
                cfg.netbox_token = str(netbox["token"])
            if "tlsVerify" in netbox and netbox["tlsVerify"] is not None:
                cfg.netbox_tls_verify = parse_tls_verify(netbox["tlsVerify"])
            if netbox.get("syncIntervalSeconds") is not None:
                cfg.netbox_sync_interval = float(netbox["syncIntervalSeconds"])
            if netbox.get("timeoutSeconds") is not None:
                cfg.netbox_timeout_seconds = float(netbox["timeoutSeconds"])
            cfg.netbox_strip_domain = _parse_bool(netbox.get("stripDomain"), cfg.netbox_strip_domain)

        shipper = data.get("shipper") or {}
        if isinstance(shipper, dict):
            if shipper.get("mode") is not None:
                cfg.shipper_mode = str(shipper["mode"]).strip().lower()
            if shipper.get("backend") is not None:
                cfg.shipper_backend = validate_backend(shipper["backend"])
                if str(shipper["backend"]).strip():
                    backend_explicit = True
            loki_sec = shipper.get("loki") or {}
            if isinstance(loki_sec, dict):
                loki_sec_yaml = loki_sec
                if loki_sec.get("url") is not None:
                    cfg.loki_url = str(loki_sec["url"]).rstrip("/")
                    if str(loki_sec["url"]).strip():
                        loki_url_explicit = True
                if loki_sec.get("tenantId") is not None:
                    cfg.loki_tenant_id = str(loki_sec["tenantId"])
                if loki_sec.get("username") is not None:
                    cfg.loki_username = str(loki_sec["username"])
                if loki_sec.get("password") is not None:
                    cfg.loki_password = str(loki_sec["password"])
                if loki_sec.get("bearerToken") is not None:
                    cfg.loki_bearer_token = str(loki_sec["bearerToken"])
                if "tlsVerify" in loki_sec and loki_sec["tlsVerify"] is not None:
                    cfg.loki_tls_verify = parse_tls_verify(loki_sec["tlsVerify"])
                if loki_sec.get("caFile") is not None:
                    cfg.loki_ca_file = str(loki_sec["caFile"])
                if loki_sec.get("timeoutSeconds") is not None:
                    cfg.loki_timeout_seconds = float(loki_sec["timeoutSeconds"])
            vl_sec = shipper.get("victorialogs") or {}
            if isinstance(vl_sec, dict):
                vl_sec_yaml = vl_sec
                if vl_sec.get("url") is not None:
                    cfg.victorialogs_url = str(vl_sec["url"]).rstrip("/")
                    if str(vl_sec["url"]).strip():
                        vl_url_explicit = True
                if vl_sec.get("username") is not None:
                    cfg.victorialogs_username = str(vl_sec["username"])
                if vl_sec.get("password") is not None:
                    cfg.victorialogs_password = str(vl_sec["password"])
                if vl_sec.get("bearerToken") is not None:
                    cfg.victorialogs_bearer_token = str(vl_sec["bearerToken"])
                if vl_sec.get("accountId") is not None:
                    cfg.victorialogs_account_id = str(vl_sec["accountId"])
                if vl_sec.get("projectId") is not None:
                    cfg.victorialogs_project_id = str(vl_sec["projectId"])
                if "tlsVerify" in vl_sec and vl_sec["tlsVerify"] is not None:
                    cfg.victorialogs_tls_verify = parse_tls_verify(vl_sec["tlsVerify"])
                if vl_sec.get("caFile") is not None:
                    cfg.victorialogs_ca_file = str(vl_sec["caFile"])
                if vl_sec.get("timeoutSeconds") is not None:
                    cfg.victorialogs_timeout_seconds = float(vl_sec["timeoutSeconds"])
            ch_sec = shipper.get("clickhouse") or {}
            if isinstance(ch_sec, dict):
                ch_sec_yaml = ch_sec
                if ch_sec.get("url") is not None:
                    cfg.clickhouse_url = str(ch_sec["url"]).rstrip("/")
                if ch_sec.get("database") is not None:
                    cfg.clickhouse_database = validate_sql_identifier(
                        str(ch_sec["database"]), "clickhouse.database"
                    )
                if ch_sec.get("table") is not None:
                    cfg.clickhouse_table = validate_sql_identifier(
                        str(ch_sec["table"]), "clickhouse.table"
                    )
                if ch_sec.get("username") is not None:
                    cfg.clickhouse_username = str(ch_sec["username"])
                if ch_sec.get("password") is not None:
                    cfg.clickhouse_password = str(ch_sec["password"])
                if ch_sec.get("ttlDays") is not None:
                    cfg.clickhouse_ttl_days = parse_ttl_days(ch_sec["ttlDays"])
                if "autoCreateTable" in ch_sec and ch_sec["autoCreateTable"] is not None:
                    cfg.clickhouse_auto_create_table = _parse_bool(
                        ch_sec["autoCreateTable"], cfg.clickhouse_auto_create_table
                    )
                if "tlsVerify" in ch_sec and ch_sec["tlsVerify"] is not None:
                    cfg.clickhouse_tls_verify = parse_tls_verify(ch_sec["tlsVerify"])
                if ch_sec.get("caFile") is not None:
                    cfg.clickhouse_ca_file = str(ch_sec["caFile"])
                if ch_sec.get("timeoutSeconds") is not None:
                    cfg.clickhouse_timeout_seconds = float(ch_sec["timeoutSeconds"])
            sfile = shipper.get("file") or {}
            if isinstance(sfile, dict):
                if sfile.get("path") is not None:
                    cfg.shipper_file_path = str(sfile["path"])
                if sfile.get("truncateAtBytes") is not None:
                    cfg.shipper_file_truncate_bytes = int(sfile["truncateAtBytes"])

    # Environment overrides
    if os.environ.get("NXTFLOW_BACKEND", "").strip():
        cfg.shipper_backend = validate_backend(os.environ["NXTFLOW_BACKEND"])
        backend_explicit = True

    if os.environ.get("NXTFLOW_SITE", "").strip():
        cfg.site = os.environ["NXTFLOW_SITE"].strip()
    if os.environ.get("NXTFLOW_JOB", "").strip():
        cfg.job = os.environ["NXTFLOW_JOB"].strip()
    if os.environ.get("NXTFLOW_HTTP_LISTEN", "").strip():
        cfg.http_listen_addr = os.environ["NXTFLOW_HTTP_LISTEN"].strip()
    if os.environ.get("NXTFLOW_METRICS_LISTEN", "").strip():
        cfg.metrics_listen_addr = os.environ["NXTFLOW_METRICS_LISTEN"].strip()
    if "NXTFLOW_INPUT_FILE" in os.environ and os.environ["NXTFLOW_INPUT_FILE"].strip():
        inp = os.environ["NXTFLOW_INPUT_FILE"].strip()
        if inp == "-":
            cfg.stdin_enabled = True
            cfg.file_enabled = False
        else:
            cfg.file_enabled = True
            cfg.file_path = inp
    if os.environ.get("NXTFLOW_LOKI_URL", "").strip():
        cfg.loki_url = os.environ["NXTFLOW_LOKI_URL"].strip().rstrip("/")
        loki_url_explicit = True
    if "NXTFLOW_LOKI_TENANT_ID" in os.environ:
        cfg.loki_tenant_id = os.environ["NXTFLOW_LOKI_TENANT_ID"].strip()
    if "NXTFLOW_LOKI_USERNAME" in os.environ:
        cfg.loki_username = os.environ["NXTFLOW_LOKI_USERNAME"].strip()
    elif "NXTFLOW_LOKI_USER" in os.environ:
        cfg.loki_username = os.environ["NXTFLOW_LOKI_USER"].strip()
    if "NXTFLOW_LOKI_PASSWORD" in os.environ:
        cfg.loki_password = os.environ["NXTFLOW_LOKI_PASSWORD"]
    if "NXTFLOW_LOKI_TOKEN" in os.environ:
        cfg.loki_bearer_token = os.environ["NXTFLOW_LOKI_TOKEN"].strip()
    if "NXTFLOW_TLS_VERIFY" in os.environ:
        parsed_tls = parse_tls_verify(os.environ["NXTFLOW_TLS_VERIFY"])
        cfg.loki_tls_verify = parsed_tls
        cfg.victorialogs_tls_verify = parsed_tls
        cfg.clickhouse_tls_verify = parsed_tls
    if os.environ.get("NXTFLOW_VICTORIALOGS_URL", "").strip():
        cfg.victorialogs_url = os.environ["NXTFLOW_VICTORIALOGS_URL"].strip().rstrip("/")
        vl_url_explicit = True
    if "NXTFLOW_VICTORIALOGS_USERNAME" in os.environ:
        cfg.victorialogs_username = os.environ["NXTFLOW_VICTORIALOGS_USERNAME"].strip()
    elif "NXTFLOW_VICTORIALOGS_USER" in os.environ:
        cfg.victorialogs_username = os.environ["NXTFLOW_VICTORIALOGS_USER"].strip()
    if "NXTFLOW_VICTORIALOGS_PASSWORD" in os.environ:
        cfg.victorialogs_password = os.environ["NXTFLOW_VICTORIALOGS_PASSWORD"]
    if "NXTFLOW_VICTORIALOGS_TOKEN" in os.environ:
        cfg.victorialogs_bearer_token = os.environ["NXTFLOW_VICTORIALOGS_TOKEN"].strip()
    if "NXTFLOW_VICTORIALOGS_ACCOUNT_ID" in os.environ:
        cfg.victorialogs_account_id = os.environ["NXTFLOW_VICTORIALOGS_ACCOUNT_ID"].strip()
    if "NXTFLOW_VICTORIALOGS_PROJECT_ID" in os.environ:
        cfg.victorialogs_project_id = os.environ["NXTFLOW_VICTORIALOGS_PROJECT_ID"].strip()
    if "NXTFLOW_VICTORIALOGS_TLS_VERIFY" in os.environ:
        cfg.victorialogs_tls_verify = parse_tls_verify(os.environ["NXTFLOW_VICTORIALOGS_TLS_VERIFY"])
    if os.environ.get("NXTFLOW_CLICKHOUSE_URL", "").strip():
        cfg.clickhouse_url = os.environ["NXTFLOW_CLICKHOUSE_URL"].strip().rstrip("/")
    if os.environ.get("NXTFLOW_CLICKHOUSE_DATABASE", "").strip():
        cfg.clickhouse_database = validate_sql_identifier(
            os.environ["NXTFLOW_CLICKHOUSE_DATABASE"], "NXTFLOW_CLICKHOUSE_DATABASE"
        )
    if os.environ.get("NXTFLOW_CLICKHOUSE_TABLE", "").strip():
        cfg.clickhouse_table = validate_sql_identifier(
            os.environ["NXTFLOW_CLICKHOUSE_TABLE"], "NXTFLOW_CLICKHOUSE_TABLE"
        )
    if os.environ.get("NXTFLOW_CLICKHOUSE_USERNAME", "").strip():
        cfg.clickhouse_username = os.environ["NXTFLOW_CLICKHOUSE_USERNAME"].strip()
    elif os.environ.get("NXTFLOW_CLICKHOUSE_USER", "").strip():
        cfg.clickhouse_username = os.environ["NXTFLOW_CLICKHOUSE_USER"].strip()
    if "NXTFLOW_CLICKHOUSE_PASSWORD" in os.environ:
        cfg.clickhouse_password = os.environ["NXTFLOW_CLICKHOUSE_PASSWORD"]
    if "NXTFLOW_CLICKHOUSE_TTL_DAYS" in os.environ:
        cfg.clickhouse_ttl_days = parse_ttl_days(os.environ["NXTFLOW_CLICKHOUSE_TTL_DAYS"])
    if "NXTFLOW_CLICKHOUSE_TLS_VERIFY" in os.environ:
        cfg.clickhouse_tls_verify = parse_tls_verify(os.environ["NXTFLOW_CLICKHOUSE_TLS_VERIFY"])
    if "NXTFLOW_NETBOX_ENABLED" in os.environ:
        cfg.netbox_enabled = _parse_bool(os.environ["NXTFLOW_NETBOX_ENABLED"], cfg.netbox_enabled)
    if os.environ.get("NXTFLOW_NETBOX_URL", "").strip():
        cfg.netbox_url = os.environ["NXTFLOW_NETBOX_URL"].strip().rstrip("/")
    if "NXTFLOW_NETBOX_TOKEN" in os.environ:
        cfg.netbox_token = os.environ["NXTFLOW_NETBOX_TOKEN"].strip()
    if "NXTFLOW_NETBOX_TLS_VERIFY" in os.environ:
        cfg.netbox_tls_verify = parse_tls_verify(os.environ["NXTFLOW_NETBOX_TLS_VERIFY"])
    if "NXTFLOW_NAT_CORRELATION_ENABLED" in os.environ:
        cfg.nat_correlation_enabled = _parse_bool(
            os.environ["NXTFLOW_NAT_CORRELATION_ENABLED"], cfg.nat_correlation_enabled
        )

    if not backend_explicit and loki_url_explicit and not vl_url_explicit:
        cfg.shipper_backend = "loki"
    if cfg.shipper_backend == "loki" and loki_sec_yaml:
        _apply_batch_settings(cfg, loki_sec_yaml)
    elif cfg.shipper_backend == "victorialogs" and vl_sec_yaml:
        _apply_batch_settings(cfg, vl_sec_yaml)
    elif cfg.shipper_backend == "clickhouse" and ch_sec_yaml:
        _apply_batch_settings(cfg, ch_sec_yaml)

    for key, val in overrides.items():
        if val is not None and hasattr(cfg, key):
            if key == "shipper_backend" and str(val).strip():
                backend_explicit = True
            elif key == "loki_url" and str(val).strip():
                loki_url_explicit = True
            elif key == "victorialogs_url" and str(val).strip():
                vl_url_explicit = True
            setattr(cfg, key, val)

    if not backend_explicit and loki_url_explicit and not vl_url_explicit:
        cfg.shipper_backend = "loki"

    cfg.clamp_bounds()
    return cfg


class EnricherMetrics:
    """Dedicated Prometheus CollectorRegistry exporting exact nxtflow_* metric names."""

    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.flows_received = Counter(
            "nxtflow_flows_received",
            "Total enriched flows received",
            ["site", "dir", "proto"],
            registry=self.registry,
        )
        self.bytes_total = Counter(
            "nxtflow_bytes",
            "Total scaled bytes received",
            ["site", "dir", "proto"],
            registry=self.registry,
        )
        self.loki_push_requests = Counter(
            "nxtflow_loki_push_requests",
            "Total Loki HTTP push attempts by status category",
            ["status"],
            registry=self.registry,
        )
        self.loki_push_errors = Counter(
            "nxtflow_loki_push_errors",
            "Total failed Loki HTTP push batches",
            registry=self.registry,
        )
        self.backend_push_requests = Counter(
            "nxtflow_backend_push_requests",
            "Total backend HTTP push attempts by backend and status category",
            ["backend", "status"],
            registry=self.registry,
        )
        self.backend_push_errors = Counter(
            "nxtflow_backend_push_errors",
            "Total failed backend HTTP push batches",
            ["backend"],
            registry=self.registry,
        )
        self.dropped_flows = Counter(
            "nxtflow_dropped_flows",
            "Total flows dropped due to parse errors, ring buffer overflow, or push failures",
            registry=self.registry,
        )
        self.rdns_cache_hits = Counter(
            "nxtflow_rdns_cache_hits",
            "Total reverse DNS cache hits",
            registry=self.registry,
        )
        self.rdns_cache_misses = Counter(
            "nxtflow_rdns_cache_misses",
            "Total reverse DNS cache misses",
            registry=self.registry,
        )
        self.ring_buffer_size = Gauge(
            "nxtflow_ring_buffer_size",
            "Current number of flows queued in the shipper ring buffer",
            registry=self.registry,
        )
        self.netbox_hosts_cached = Gauge(
            "nxtflow_netbox_hosts_cached",
            "Current number of IP-to-host mappings cached from NetBox IPAM",
            registry=self.registry,
        )
        self.netbox_sync_errors = Counter(
            "nxtflow_netbox_sync_errors",
            "Total NetBox IPAM sync errors",
            registry=self.registry,
        )
        self.nat_correlated_flows = Counter(
            "nxtflow_nat_correlated_flows",
            "Total inbound WAN flows correlated back to private LAN hosts",
            registry=self.registry,
        )

    def render(self) -> bytes:
        return generate_latest(self.registry)


class RDNSCache:
    """Thread-safe bounded LRU+TTL reverse DNS cache with isolated executor timeouts."""

    def __init__(
        self,
        max_entries: int = 10000,
        ttl_seconds: float = 3600.0,
        negative_ttl_seconds: float = 300.0,
        timeout_seconds: float = 1.5,
        extra_services: dict[str, str] | None = None,
        metrics: EnricherMetrics | None = None,
    ) -> None:
        self.max_entries = max(1, int(max_entries))
        self.ttl_seconds = float(ttl_seconds)
        self.negative_ttl_seconds = float(negative_ttl_seconds)
        self.timeout_seconds = float(timeout_seconds)
        self.extra_services = dict(extra_services or {})
        self.metrics = metrics
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[str | None, float]] = OrderedDict()
        self._executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="nxtflow-rdns")

    def get(self, ip: str) -> tuple[bool, str | None]:
        """Look up IP in cache. Returns (hit, resolved_name_or_None)."""
        now = time.monotonic()
        with self._lock:
            item = self._entries.get(ip)
            if item is None:
                return False, None
            value, expires_at = item
            if now >= expires_at:
                del self._entries[ip]
                return False, None
            self._entries.move_to_end(ip)
            if self.metrics is not None:
                self.metrics.rdns_cache_hits.inc()
            return True, value

    def put(self, ip: str, value: str | None, ttl: float) -> None:
        now = time.monotonic()
        with self._lock:
            if ip in self._entries:
                self._entries.move_to_end(ip)
            self._entries[ip] = (value, now + ttl)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)

    def resolve(self, ip: str) -> str | None:
        hit, cached = self.get(ip)
        if hit:
            return cached

        if self.metrics is not None:
            self.metrics.rdns_cache_misses.inc()

        ptr_host: str | None = None
        future = self._executor.submit(socket.gethostbyaddr, ip)
        try:
            res = future.result(timeout=self.timeout_seconds)
            if res and res[0]:
                simplified = simplify_rdns(res[0], self.extra_services)
                if simplified and simplified != ip:
                    ptr_host = simplified
        except (FuturesTimeoutError, socket.herror, socket.gaierror, OSError):
            ptr_host = None

        ttl = self.ttl_seconds if ptr_host is not None else self.negative_ttl_seconds
        self.put(ip, ptr_host, ttl)
        return ptr_host

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)


class NetBoxSync:
    """Periodic NetBox IPAM synchronizer fetching /api/ipam/ip-addresses/."""

    def __init__(self, cfg: EnricherConfig, metrics: EnricherMetrics) -> None:
        self.cfg = cfg
        self.metrics = metrics
        self._lock = threading.Lock()
        self._hosts: dict[str, str] = {}
        self._ssl_ctx = _build_ssl_context(cfg.netbox_tls_verify)

    def get_hosts(self) -> dict[str, str]:
        with self._lock:
            return dict(self._hosts)

    def lookup(self, ip: str) -> str | None:
        with self._lock:
            return self._hosts.get(ip)

    def sync_once(self) -> bool:
        """Fetch paginated IP addresses from NetBox and atomically swap cache on success."""
        if not self.cfg.netbox_enabled or not self.cfg.netbox_url:
            return True
        next_url: str | None = f"{self.cfg.netbox_url.rstrip('/')}/api/ipam/ip-addresses/?limit=1000"
        headers = {"Accept": "application/json"}
        if self.cfg.netbox_token:
            headers["Authorization"] = f"Token {self.cfg.netbox_token}"

        new_map: dict[str, str] = {}
        pages = 0
        try:
            while next_url and pages < 50:
                pages += 1
                validated_url = validate_http_url(next_url, "netbox_url")
                req = urllib.request.Request(validated_url, headers=headers)
                with urllib.request.urlopen(  # scheme validated via validate_http_url
                    req,
                    timeout=self.cfg.netbox_timeout_seconds,
                    context=self._ssl_ctx,
                ) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                if not isinstance(payload, dict):
                    raise TypeError("NetBox response must be a JSON object")
                for item in payload.get("results", []):
                    if not isinstance(item, dict):
                        continue
                    addr_raw = str(item.get("address", "")).strip()
                    if not addr_raw:
                        continue
                    ip_only = addr_raw.split("/", 1)[0].strip()
                    assigned = item.get("assigned_object")
                    if isinstance(assigned, dict):
                        vm_obj = assigned.get("virtual_machine")
                        dev_obj = assigned.get("device")
                        vm_name = vm_obj.get("name") or "" if isinstance(vm_obj, dict) else ""
                        dev_name = dev_obj.get("name") or "" if isinstance(dev_obj, dict) else ""
                    else:
                        vm_name = ""
                        dev_name = ""
                    candidate = (
                        str(item.get("dns_name") or "").strip()
                        or str(vm_name).strip()
                        or str(dev_name).strip()
                    )
                    if not candidate:
                        continue
                    if self.cfg.netbox_strip_domain:
                        try:
                            ipaddress.ip_address(candidate)
                        except ValueError:
                            candidate = candidate.split(".", 1)[0]
                    new_map[ip_only] = candidate
                raw_next = payload.get("next")
                if raw_next:
                    candidate_next = urllib.parse.urljoin(next_url, str(raw_next).strip())
                    base_parsed = urllib.parse.urlparse(self.cfg.netbox_url)
                    next_parsed = urllib.parse.urlparse(candidate_next)
                    if (
                        next_parsed.scheme.lower() not in ("http", "https")
                        or next_parsed.netloc != base_parsed.netloc
                    ):
                        raise ValueError(
                            f"Unexpected NetBox pagination URL: {sanitize_url_for_display(candidate_next)}"
                        )
                    next_url = candidate_next
                else:
                    next_url = None
        except (
            urllib.error.URLError,
            urllib.error.HTTPError,
            http.client.HTTPException,
            TimeoutError,
            json.JSONDecodeError,
            TypeError,
            ValueError,
            OSError,
        ) as exc:
            LOGGER.warning("NetBox sync failed (keeping %d cached hosts): %s", len(self._hosts), exc)
            self.metrics.netbox_sync_errors.inc()
            return False

        with self._lock:
            self._hosts = new_map
        self.metrics.netbox_hosts_cached.set(len(new_map))
        return True


_MAX_TS_NS = (int(datetime(2299, 12, 31, 23, 59, 59, tzinfo=UTC).timestamp()) * 1000 + 999) * 1_000_000
_UINT64_MAX = (1 << 64) - 1


def _clamp_ts_ns(ts_ns: int) -> int:
    return max(0, min(_MAX_TS_NS, int(ts_ns)))


def _format_rfc3339_ns(ts_ns: int) -> str:
    sec, nsec = divmod(_clamp_ts_ns(ts_ns), 1_000_000_000)
    dt = datetime.fromtimestamp(sec, tz=UTC)
    return f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{nsec:09d}Z"


def _format_ch_dt64_ms(ts_ns: int) -> str:
    ms = _clamp_ts_ns(ts_ns) // 1_000_000
    sec, rem_ms = divmod(ms, 1000)
    dt = datetime.fromtimestamp(sec, tz=UTC)
    return f"{dt.strftime('%Y-%m-%d %H:%M:%S')}.{rem_ms:03d}"


class LokiShipper:
    """Thread-safe bounded ring buffer + background shipper (Loki, VictoriaLogs, ClickHouse, or JSONL file)."""

    def __init__(
        self,
        cfg: EnricherConfig,
        metrics: EnricherMetrics,
        recorrelate_fn: Callable[[dict[str, Any]], bool] | None = None,
    ) -> None:
        cfg.clamp_bounds()
        self.cfg = cfg
        self.metrics = metrics
        self._recorrelate_fn = recorrelate_fn
        self._buffer: deque[tuple[int, dict[str, Any], str]] = deque()
        self._cond = threading.Condition()
        self._ship_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._ch_ddl_done = False
        self._ssl_ctx: ssl.SSLContext | None = self._init_ssl_ctx()
        self._thread: threading.Thread | None = None

    def _init_ssl_ctx(self) -> ssl.SSLContext | None:
        if self.cfg.shipper_mode in ("file", "alloy"):
            return None
        backend = self.cfg.shipper_backend
        if backend == "loki" and self.cfg.loki_url:
            return _build_ssl_context(self.cfg.loki_tls_verify, self.cfg.loki_ca_file)
        if backend == "victorialogs" and self.cfg.victorialogs_url:
            return _build_ssl_context(self.cfg.victorialogs_tls_verify, self.cfg.victorialogs_ca_file)
        if backend == "clickhouse" and self.cfg.clickhouse_url:
            return _build_ssl_context(self.cfg.clickhouse_tls_verify, self.cfg.clickhouse_ca_file)
        return None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, name="nxtflow-shipper", daemon=True)
        self._thread.start()

    def stop(self, flush: bool = True) -> None:
        if flush:
            self.flush()
        self._stop_event.set()
        with self._cond:
            self._cond.notify_all()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def enqueue(self, ts_ns: int, record: dict[str, Any]) -> None:
        line = json.dumps(record, separators=(",", ":"))
        with self._cond:
            if len(self._buffer) >= self.cfg.ring_buffer_max_flows:
                self._buffer.popleft()
                self.metrics.dropped_flows.inc()
            self._buffer.append((int(ts_ns), record, line))
            self.metrics.ring_buffer_size.set(len(self._buffer))
            if len(self._buffer) >= self.cfg.batch_max_entries:
                self._cond.notify_all()

    def flush(self) -> None:
        """Synchronously drain and ship all currently buffered flows."""
        while True:
            batch = self._drain_batch(max_items=self.cfg.batch_max_entries)
            if not batch:
                return
            self._ship_batch(batch)

    def _drain_batch(self, max_items: int) -> list[tuple[int, dict[str, Any], str]]:
        with self._cond:
            batch: list[tuple[int, dict[str, Any], str]] = []
            while self._buffer and len(batch) < max_items:
                batch.append(self._buffer.popleft())
            self.metrics.ring_buffer_size.set(len(self._buffer))
            return batch

    def _run(self) -> None:
        while not self._stop_event.is_set():
            with self._cond:
                if len(self._buffer) < self.cfg.batch_max_entries:
                    self._cond.wait(timeout=self.cfg.batch_max_wait_seconds)
            while True:
                batch = self._drain_batch(max_items=self.cfg.batch_max_entries)
                if not batch:
                    break
                try:
                    self._ship_batch(batch)
                except Exception:
                    backend = (
                        self.cfg.shipper_backend
                        if self.cfg.shipper_mode not in ("file", "alloy")
                        else self.cfg.shipper_mode
                    )
                    LOGGER.exception(
                        "Unhandled error shipping %d flows to %s",
                        len(batch),
                        backend,
                    )
                    self._record_push_error(backend)
                    self.metrics.dropped_flows.inc(len(batch))

    def _recorrelate_batch(self, batch: list[tuple[int, dict[str, Any], str]]) -> None:
        if self._recorrelate_fn is None:
            return
        for idx, (ts_ns, rec, _line) in enumerate(batch):
            if self._recorrelate_fn(rec):
                batch[idx] = (ts_ns, rec, json.dumps(rec, separators=(",", ":")))

    def _ship_batch(self, batch: list[tuple[int, dict[str, Any], str]]) -> None:
        self._recorrelate_batch(batch)
        with self._ship_lock:
            if self.cfg.shipper_mode in ("file", "alloy"):
                self._write_file_batch(batch)
                return
            backend = self.cfg.shipper_backend
            if backend == "victorialogs":
                if not self.cfg.victorialogs_url:
                    return
                self._push_victorialogs_batch(batch)
                return
            if backend == "clickhouse":
                if not self.cfg.clickhouse_url:
                    return
                self._push_clickhouse_batch(batch)
                return
            if not self.cfg.loki_url:
                # No Loki URL configured (e.g., dry-run or metrics-only mode)
                return
            self._push_loki_batch(batch)

    def _write_file_batch(self, batch: list[tuple[int, dict[str, Any], str]]) -> None:
        target = Path(self.cfg.shipper_file_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        mode = "a"
        if (
            self.cfg.shipper_file_truncate_bytes > 0
            and target.exists()
            and target.stat().st_size >= self.cfg.shipper_file_truncate_bytes
        ):
            mode = "w"
        with target.open(mode, encoding="utf-8") as fh:
            for _ts_ns, _rec, line in batch:
                fh.write(line + "\n")
            fh.flush()

    def _build_loki_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
        }
        if self.cfg.loki_bearer_token:
            headers["Authorization"] = f"Bearer {self.cfg.loki_bearer_token}"
        elif self.cfg.loki_username or self.cfg.loki_password:
            creds = f"{self.cfg.loki_username}:{self.cfg.loki_password}".encode()
            headers["Authorization"] = f"Basic {base64.b64encode(creds).decode('ascii')}"
        if self.cfg.loki_tenant_id:
            headers["X-Scope-OrgID"] = self.cfg.loki_tenant_id
        return headers

    def _build_victorialogs_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/stream+json",
            "Content-Encoding": "gzip",
        }
        if self.cfg.victorialogs_bearer_token:
            headers["Authorization"] = f"Bearer {self.cfg.victorialogs_bearer_token}"
        elif self.cfg.victorialogs_username or self.cfg.victorialogs_password:
            creds = f"{self.cfg.victorialogs_username}:{self.cfg.victorialogs_password}".encode()
            headers["Authorization"] = f"Basic {base64.b64encode(creds).decode('ascii')}"
        if self.cfg.victorialogs_account_id:
            headers["AccountID"] = self.cfg.victorialogs_account_id
        if self.cfg.victorialogs_project_id:
            headers["ProjectID"] = self.cfg.victorialogs_project_id
        return headers

    def _build_clickhouse_headers(self, *, gzipped: bool = True) -> dict[str, str]:
        headers = {
            "Content-Type": "application/x-ndjson" if gzipped else "text/plain; charset=utf-8",
        }
        if gzipped:
            headers["Content-Encoding"] = "gzip"
        if self.cfg.clickhouse_username:
            headers["X-ClickHouse-User"] = self.cfg.clickhouse_username
        if self.cfg.clickhouse_password:
            headers["X-ClickHouse-Key"] = self.cfg.clickhouse_password
        return headers

    def _record_push_status(self, backend: str, status_label: str) -> None:
        self.metrics.backend_push_requests.labels(backend=backend, status=status_label).inc()
        if backend == "loki":
            self.metrics.loki_push_requests.labels(status=status_label).inc()

    def _record_push_error(self, backend: str) -> None:
        self.metrics.backend_push_errors.labels(backend=backend).inc()
        if backend == "loki":
            self.metrics.loki_push_errors.inc()

    def _post_with_retries(
        self,
        *,
        backend: str,
        push_url: str,
        body: bytes,
        headers: dict[str, str],
        timeout: float,
        batch_len: int,
        ssl_ctx: ssl.SSLContext,
        count_metrics: bool = True,
    ) -> bool:
        try:
            push_url = validate_http_url(push_url, f"{backend}_url")
        except ValueError as exc:
            LOGGER.error("Invalid %s push URL: %s", backend, exc)
            if count_metrics:
                self._record_push_status(backend, "error")
                self._record_push_error(backend)
            if batch_len > 0:
                self.metrics.dropped_flows.inc(batch_len)
            return False

        attempts = max(0, int(self.cfg.max_retries)) + 1
        for attempt in range(attempts):
            try:
                req = urllib.request.Request(push_url, data=body, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
                    status = resp.status
                    resp.read()
                    if 200 <= status < 300:
                        if count_metrics:
                            self._record_push_status(backend, "2xx")
                        return True
            except urllib.error.HTTPError as exc:
                code = exc.code
                if code == 429:
                    if count_metrics:
                        self._record_push_status(backend, "429")
                elif 500 <= code < 600:
                    if count_metrics:
                        self._record_push_status(backend, "5xx")
                else:
                    if count_metrics:
                        self._record_push_status(backend, "4xx")
                        self._record_push_error(backend)
                    if batch_len > 0:
                        self.metrics.dropped_flows.inc(batch_len)
                    LOGGER.error("%s rejected request with HTTP %d; dropping %d flows", backend, code, batch_len)
                    return False
            except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
                LOGGER.warning("%s push attempt %d/%d failed: %s", backend, attempt + 1, attempts, exc)
                if count_metrics:
                    self._record_push_status(backend, "error")

            if attempt + 1 < attempts:
                backoff = min(
                    self.cfg.max_backoff_seconds,
                    self.cfg.initial_backoff_seconds * (2**attempt),
                )
                time.sleep(backoff)

        if count_metrics:
            self._record_push_error(backend)
        if batch_len > 0:
            self.metrics.dropped_flows.inc(batch_len)
        LOGGER.error("Exhausted %d %s push attempts; dropped %d flows", attempts, backend, batch_len)
        return False

    def _push_loki_batch(self, batch: list[tuple[int, dict[str, Any], str]]) -> None:
        grouped: dict[tuple[str, str, str], list[tuple[int, str]]] = {}
        for ts_ns, rec, line in batch:
            key = (self.cfg.job, str(rec.get("site", self.cfg.site)), str(rec.get("dir", "lan")))
            grouped.setdefault(key, []).append((ts_ns, line))

        streams = []
        for (job, site, direction), entries in grouped.items():
            entries.sort(key=lambda item: item[0])
            streams.append(
                {
                    "stream": {"job": job, "site": site, "dir": direction},
                    "values": [[str(ts), ln] for ts, ln in entries],
                }
            )

        body = gzip.compress(json.dumps({"streams": streams}, separators=(",", ":")).encode("utf-8"))
        push_url = f"{self.cfg.loki_url.rstrip('/')}/loki/api/v1/push"
        headers = self._build_loki_headers()

        if self._ssl_ctx is None:
            self._ssl_ctx = _build_ssl_context(self.cfg.loki_tls_verify, self.cfg.loki_ca_file)

        self._post_with_retries(
            backend="loki",
            push_url=push_url,
            body=body,
            headers=headers,
            timeout=self.cfg.loki_timeout_seconds,
            batch_len=len(batch),
            ssl_ctx=self._ssl_ctx,
        )

    def _push_victorialogs_batch(self, batch: list[tuple[int, dict[str, Any], str]]) -> None:
        lines: list[str] = []
        for ts_ns, rec, _raw_line in batch:
            src_host = str(rec.get("src_host", "") or rec.get("src_addr", ""))
            dst_host = str(rec.get("dst_host", "") or rec.get("dst_addr", ""))
            dst_port = int(rec.get("dst_port", 0) or 0)
            proto = str(rec.get("proto", "") or "")
            flow_bytes = int(rec.get("bytes", 0) or 0)
            entry: dict[str, Any] = {
                "_time": _format_rfc3339_ns(ts_ns),
                "_msg": f"{src_host} -> {dst_host} :{dst_port} {proto} {flow_bytes}B",
                "job": self.cfg.job,
                "site": str(rec.get("site", self.cfg.site)),
                "dir": str(rec.get("dir", "lan")),
                "bytes": flow_bytes,
                "packets": int(rec.get("packets", 0) or 0),
                "src_addr": str(rec.get("src_addr", "")),
                "dst_addr": str(rec.get("dst_addr", "")),
                "src_host": src_host,
                "dst_host": dst_host,
                "proto": proto,
                "src_port": int(rec.get("src_port", 0) or 0),
                "dst_port": dst_port,
            }
            if rec.get("sampler_address"):
                entry["sampler_address"] = str(rec["sampler_address"])
            if rec.get("nat_dst"):
                entry["nat_dst"] = str(rec["nat_dst"])
            lines.append(json.dumps(entry, separators=(",", ":")))

        ndjson_bytes = ("\n".join(lines) + "\n").encode("utf-8")
        body = gzip.compress(ndjson_bytes)
        push_url = (
            f"{self.cfg.victorialogs_url.rstrip('/')}/insert/jsonline"
            f"?_stream_fields=job,site,dir&_time_field=_time&_msg_field=_msg"
        )
        headers = self._build_victorialogs_headers()

        if self._ssl_ctx is None:
            self._ssl_ctx = _build_ssl_context(
                self.cfg.victorialogs_tls_verify, self.cfg.victorialogs_ca_file
            )

        self._post_with_retries(
            backend="victorialogs",
            push_url=push_url,
            body=body,
            headers=headers,
            timeout=self.cfg.victorialogs_timeout_seconds,
            batch_len=len(batch),
            ssl_ctx=self._ssl_ctx,
        )

    def _ensure_clickhouse_table(self, ssl_ctx: ssl.SSLContext) -> bool:
        if self._ch_ddl_done or not self.cfg.clickhouse_auto_create_table:
            return True
        db = validate_sql_identifier(self.cfg.clickhouse_database, "clickhouse_database")
        table = validate_sql_identifier(self.cfg.clickhouse_table, "clickhouse_table")
        ttl_days = parse_ttl_days(self.cfg.clickhouse_ttl_days)
        base_url = f"{self.cfg.clickhouse_url.rstrip('/')}/"
        headers = self._build_clickhouse_headers(gzipped=False)

        create_db_sql = f"CREATE DATABASE IF NOT EXISTS {db}".encode()
        if not self._post_with_retries(
            backend="clickhouse",
            push_url=base_url,
            body=create_db_sql,
            headers=headers,
            timeout=self.cfg.clickhouse_timeout_seconds,
            batch_len=0,
            ssl_ctx=ssl_ctx,
            count_metrics=False,
        ):
            return False

        create_table_sql = (
            f"CREATE TABLE IF NOT EXISTS {db}.{table} ("
            f"ts DateTime64(3, 'UTC'), "
            f"job LowCardinality(String), "
            f"site LowCardinality(String), "
            f"dir LowCardinality(String), "
            f"bytes UInt64, "
            f"packets UInt64, "
            f"src_addr String, "
            f"dst_addr String, "
            f"src_host String, "
            f"dst_host String, "
            f"proto LowCardinality(String), "
            f"src_port UInt16, "
            f"dst_port UInt16, "
            f"sampler_address String DEFAULT ''"
            f") ENGINE = MergeTree() "
            f"PARTITION BY toYYYYMMDD(ts) "
            f"ORDER BY (job, site, dir, ts, src_addr, dst_addr) "
            f"TTL toDateTime(ts) + INTERVAL {ttl_days} DAY"
        ).encode()
        if not self._post_with_retries(
            backend="clickhouse",
            push_url=base_url,
            body=create_table_sql,
            headers=headers,
            timeout=self.cfg.clickhouse_timeout_seconds,
            batch_len=0,
            ssl_ctx=ssl_ctx,
            count_metrics=False,
        ):
            return False

        self._ch_ddl_done = True
        return True

    def _push_clickhouse_batch(self, batch: list[tuple[int, dict[str, Any], str]]) -> None:
        if self._ssl_ctx is None:
            self._ssl_ctx = _build_ssl_context(
                self.cfg.clickhouse_tls_verify, self.cfg.clickhouse_ca_file
            )

        if not self._ensure_clickhouse_table(self._ssl_ctx):
            self._record_push_status("clickhouse", "error")
            self._record_push_error("clickhouse")
            self.metrics.dropped_flows.inc(len(batch))
            return

        db = validate_sql_identifier(self.cfg.clickhouse_database, "clickhouse_database")
        table = validate_sql_identifier(self.cfg.clickhouse_table, "clickhouse_table")

        lines: list[str] = []
        for ts_ns, rec, _raw_line in batch:
            src_port = min(65535, max(0, int(rec.get("src_port", 0) or 0)))
            dst_port = min(65535, max(0, int(rec.get("dst_port", 0) or 0)))
            row = {
                "ts": _format_ch_dt64_ms(ts_ns),
                "job": self.cfg.job,
                "site": str(rec.get("site", self.cfg.site)),
                "dir": str(rec.get("dir", "lan")),
                "bytes": min(_UINT64_MAX, max(0, int(rec.get("bytes", 0) or 0))),
                "packets": min(_UINT64_MAX, max(0, int(rec.get("packets", 0) or 0))),
                "src_addr": str(rec.get("src_addr", "")),
                "dst_addr": str(rec.get("dst_addr", "")),
                "src_host": str(rec.get("src_host", "")),
                "dst_host": str(rec.get("dst_host", "")),
                "proto": str(rec.get("proto", "")),
                "src_port": src_port,
                "dst_port": dst_port,
                "sampler_address": str(rec.get("sampler_address", "")),
            }
            lines.append(json.dumps(row, separators=(",", ":")))

        ndjson_bytes = ("\n".join(lines) + "\n").encode("utf-8")
        body = gzip.compress(ndjson_bytes)
        query_str = urllib.parse.urlencode({"query": f"INSERT INTO {db}.{table} FORMAT JSONEachRow"})
        push_url = f"{self.cfg.clickhouse_url.rstrip('/')}/?{query_str}"
        headers = self._build_clickhouse_headers(gzipped=True)

        self._post_with_retries(
            backend="clickhouse",
            push_url=push_url,
            body=body,
            headers=headers,
            timeout=self.cfg.clickhouse_timeout_seconds,
            batch_len=len(batch),
            ssl_ctx=self._ssl_ctx,
        )


FlowShipper = LokiShipper


class EnricherPipeline:
    """Core flow enrichment, classification, HTTP/file/stdin ingestion, and shipping coordinator."""

    def __init__(
        self,
        cfg: EnricherConfig | None = None,
        stdin_stream: TextIO | None = None,
    ) -> None:
        self.cfg = cfg or load_enricher_config()
        self.metrics = EnricherMetrics()
        self.rdns_cache = RDNSCache(
            max_entries=self.cfg.rdns_max_entries,
            ttl_seconds=self.cfg.rdns_ttl_seconds,
            negative_ttl_seconds=self.cfg.rdns_negative_ttl_seconds,
            timeout_seconds=self.cfg.rdns_timeout_seconds,
            extra_services=self.cfg.services,
            metrics=self.metrics,
        )
        self.netbox = NetBoxSync(self.cfg, self.metrics)
        self.shipper = LokiShipper(self.cfg, self.metrics, recorrelate_fn=self.recorrelate_record)

        self._local_nets = _parse_cidr_list(self.cfg.local_cidrs)
        normalized_wan: set[str] = set()
        for raw_ip in self.cfg.wan_ips:
            s = str(raw_ip).strip()
            if not s:
                continue
            try:
                normalized_wan.add(str(ipaddress.ip_address(s)))
            except ValueError:
                normalized_wan.add(s)
        self._wan_ips = normalized_wan
        self._internal_cidrs = _parse_named_cidrs(self.cfg.internal_cidrs)
        self._extra_cidrs = _parse_named_cidrs(self.cfg.extra_cidrs)
        self._excluded_hosts = set(self.cfg.excluded_hosts)
        self._nat_lock = threading.Lock()
        self._nat_table: OrderedDict[tuple[str, int, int, str], tuple[str, float]] = OrderedDict()

        self._ready = threading.Event()
        self._stop_event = threading.Event()
        self._http_server: ThreadingHTTPServer | None = None
        self._metrics_server: ThreadingHTTPServer | None = None
        self._threads: list[threading.Thread] = []
        self._stdin_stream = stdin_stream

    @property
    def http_port(self) -> int:
        if self._http_server is None:
            return 0
        return int(self._http_server.server_address[1])

    @property
    def metrics_port(self) -> int:
        if self._metrics_server is None:
            return 0
        return int(self._metrics_server.server_address[1])

    def _is_wan_ip(self, ip: str) -> bool:
        if not ip:
            return False
        if ip in self._wan_ips:
            return True
        try:
            return str(ipaddress.ip_address(ip)) in self._wan_ips
        except ValueError:
            return False

    def is_local_ip(self, ip: str) -> bool:
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ip in self._wan_ips
        if str(addr) in self._wan_ips or ip in self._wan_ips:
            return True
        if addr.is_loopback:
            return True
        return any(addr in net for net in self._local_nets)

    def is_private_local_ip(self, ip: str) -> bool:
        """Return True when ip is a local/loopback address and NOT a configured WAN IP."""
        return self.is_local_ip(ip) and not self._is_wan_ip(ip)

    def _nat_put(self, remote_ip: str, remote_port: int, local_port: int, proto: str, local_ip: str) -> None:
        key = (remote_ip, remote_port, local_port, proto)
        expires_at = time.monotonic() + self.cfg.nat_ttl_seconds
        with self._nat_lock:
            if key in self._nat_table:
                self._nat_table.move_to_end(key)
            self._nat_table[key] = (local_ip, expires_at)
            while len(self._nat_table) > self.cfg.nat_max_entries:
                self._nat_table.popitem(last=False)

    def _nat_lookup(self, remote_ip: str, remote_port: int, local_port: int, proto: str) -> str | None:
        key = (remote_ip, remote_port, local_port, proto)
        now = time.monotonic()
        with self._nat_lock:
            item = self._nat_table.get(key)
            if item is None:
                return None
            local_ip, expires_at = item
            if now >= expires_at:
                del self._nat_table[key]
                return None
            self._nat_table.move_to_end(key)
            return local_ip

    def _register_outbound_nat(self, flow: dict[str, Any]) -> None:
        src_addr = str(flow.get("src_addr", "") or "").strip()
        dst_addr = str(flow.get("dst_addr", "") or "").strip()
        if not src_addr or not dst_addr:
            return
        if not self.is_private_local_ip(src_addr) or self.is_local_ip(dst_addr):
            return
        try:
            src_port = _to_nonneg_int(flow.get("src_port"), "src_port")
            dst_port = _to_nonneg_int(flow.get("dst_port"), "dst_port")
        except (ValueError, TypeError, OverflowError):
            return
        if src_port <= 0 or dst_port <= 0:
            return
        proto = normalize_proto(flow.get("proto", ""))
        self._nat_put(dst_addr, dst_port, src_port, proto, src_addr)

    def classify_direction(self, src_ip: str, dst_ip: str) -> str:
        src_local = self.is_local_ip(src_ip)
        dst_local = self.is_local_ip(dst_ip)
        if src_local and not dst_local:
            return "up"
        if not src_local and dst_local:
            return "down"
        return "lan"

    def resolve_host(self, ip: str) -> str:
        if not ip:
            return ""
        if ip in self.cfg.static_hosts:
            return self.cfg.static_hosts[ip]
        nb_hit = self.netbox.lookup(ip)
        if nb_hit:
            return nb_hit

        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ip

        if addr.is_multicast:
            return "multicast"
        if addr.is_link_local:
            return "link-local"
        if ip == "255.255.255.255":
            return "broadcast"

        for net, name in self._internal_cidrs:
            if addr in net:
                return name

        if addr.is_loopback or any(addr in net for net in self._local_nets):
            if isinstance(addr, ipaddress.IPv4Address) and addr.is_private and ip.endswith(".255"):
                return "broadcast"
            if self.cfg.rdns_enabled and self.cfg.rdns_private:
                resolved = self.rdns_cache.resolve(ip)
                if resolved:
                    return resolved
            return ip

        for net, name in self._extra_cidrs:
            if addr in net:
                return name

        if self.cfg.use_default_cidrs and ip in PUBLIC_WELL_KNOWN_IPS:
            return PUBLIC_WELL_KNOWN_IPS[ip]

        if self.cfg.rdns_enabled:
            resolved = self.rdns_cache.resolve(ip)
            if resolved:
                return resolved

        if self.cfg.use_default_cidrs:
            cidr_label = lookup_public_cidr(ip)
            if cidr_label:
                return cidr_label

        return ip

    def enrich_flow(self, flow: dict[str, Any]) -> dict[str, Any] | None:
        """Transform a raw GoFlow2 flow dict into the enriched nxtflow JSON schema."""
        src_addr = str(flow.get("src_addr", "") or "").strip()
        dst_addr = str(flow.get("dst_addr", "") or "").strip()
        if not src_addr or not dst_addr:
            return None

        raw_bytes = _to_nonneg_int(flow.get("bytes"), "bytes")
        raw_packets = _to_nonneg_int(flow.get("packets"), "packets")
        raw_rate = _to_nonneg_int(flow.get("sampling_rate"), "sampling_rate")
        if self.cfg.respect_sampling_rate and raw_rate > 0:
            scale = raw_rate
        else:
            scale = max(1, int(self.cfg.default_sampling_rate))
        scaled_bytes = raw_bytes * scale
        scaled_packets = raw_packets * scale

        proto = normalize_proto(flow.get("proto", ""))
        src_port = _to_nonneg_int(flow.get("src_port"), "src_port")
        dst_port = _to_nonneg_int(flow.get("dst_port"), "dst_port")

        nat_dst: str | None = None
        if self.cfg.nat_correlation_enabled:
            if (
                self.is_private_local_ip(src_addr)
                and not self.is_local_ip(dst_addr)
                and src_port > 0
                and dst_port > 0
            ):
                self._nat_put(dst_addr, dst_port, src_port, proto, src_addr)
            elif self._is_wan_ip(dst_addr) and not self.is_local_ip(src_addr):
                matched_local_ip: str | None = None
                post_nat_dst = str(flow.get("post_nat_dst_addr", "") or "").strip()
                if post_nat_dst and self.is_private_local_ip(post_nat_dst):
                    matched_local_ip = post_nat_dst
                elif src_port > 0 and dst_port > 0:
                    matched_local_ip = self._nat_lookup(src_addr, src_port, dst_port, proto)
                if matched_local_ip:
                    nat_dst = self.resolve_host(dst_addr)
                    dst_addr = matched_local_ip

        src_host = self.resolve_host(src_addr)
        dst_host = self.resolve_host(dst_addr)
        if src_host in self._excluded_hosts or dst_host in self._excluded_hosts:
            return None

        direction = self.classify_direction(src_addr, dst_addr)

        enriched: dict[str, Any] = {
            "bytes": scaled_bytes,
            "packets": scaled_packets,
            "src_addr": src_addr,
            "dst_addr": dst_addr,
            "src_host": src_host,
            "dst_host": dst_host,
            "proto": proto,
            "src_port": src_port,
            "dst_port": dst_port,
            "dir": direction,
            "site": self.cfg.site,
        }
        if nat_dst:
            enriched["nat_dst"] = nat_dst
            self.metrics.nat_correlated_flows.inc()
        if self.cfg.include_sampler_label and flow.get("sampler_address"):
            enriched["sampler_address"] = str(flow["sampler_address"])

        self.metrics.flows_received.labels(site=self.cfg.site, dir=direction, proto=proto).inc()
        self.metrics.bytes_total.labels(site=self.cfg.site, dir=direction, proto=proto).inc(scaled_bytes)
        return enriched

    def recorrelate_record(self, rec: dict[str, Any]) -> bool:
        """Re-attempt reverse NAT correlation for an unmatched inbound WAN flow before shipping."""
        if not self.cfg.nat_correlation_enabled:
            return False
        if rec.get("dir") != "down" or rec.get("nat_dst"):
            return False
        dst_addr = str(rec.get("dst_addr", "") or "").strip()
        if not dst_addr or not self._is_wan_ip(dst_addr):
            return False
        src_addr = str(rec.get("src_addr", "") or "").strip()
        if not src_addr or self.is_local_ip(src_addr):
            return False
        try:
            src_port = _to_nonneg_int(rec.get("src_port"), "src_port")
            dst_port = _to_nonneg_int(rec.get("dst_port"), "dst_port")
        except (ValueError, TypeError, OverflowError):
            return False
        if src_port <= 0 or dst_port <= 0:
            return False
        proto = normalize_proto(rec.get("proto", ""))
        matched_local_ip = self._nat_lookup(src_addr, src_port, dst_port, proto)
        if not matched_local_ip:
            return False

        nat_dst = str(rec.get("dst_host", "") or "").strip() or self.resolve_host(dst_addr)
        rec["nat_dst"] = nat_dst
        rec["dst_addr"] = matched_local_ip
        rec["dst_host"] = self.resolve_host(matched_local_ip)
        self.metrics.nat_correlated_flows.inc()
        return True

    def ingest_records(self, records: list[dict[str, Any]]) -> tuple[int, int]:
        """Enrich and enqueue a list of parsed GoFlow2 flow dicts."""
        accepted = 0
        errors = 0
        now_ns = time.time_ns()
        if self.cfg.nat_correlation_enabled:
            for raw in records:
                if isinstance(raw, dict):
                    self._register_outbound_nat(raw)
        for raw in records:
            try:
                enriched = self.enrich_flow(raw)
                if enriched is None:
                    continue
                raw_ts = raw.get("time_received_ns")
                ts_ns = now_ns
                if (
                    isinstance(raw_ts, (int, float))
                    and not isinstance(raw_ts, bool)
                    and math.isfinite(float(raw_ts))
                ):
                    parsed_ts = int(raw_ts)
                    if parsed_ts > 0:
                        ts_ns = parsed_ts
            except (ValueError, TypeError, OverflowError) as exc:
                errors += 1
                self.metrics.dropped_flows.inc()
                LOGGER.warning("Dropped flow during enrichment: %s", exc)
                continue
            self.shipper.enqueue(ts_ns, enriched)
            accepted += 1
        return accepted, errors

    def ingest_bytes(self, raw_bytes: bytes, content_encoding: str = "") -> tuple[int, int]:
        """Parse raw payload bytes (JSON/array/NDJSON/gzip), enrich, and enqueue."""
        decompressed_cap = (
            self.cfg.max_decompressed_bytes
            if self.cfg.max_decompressed_bytes is not None
            else max(65536, min(_DEFAULT_MAX_DECOMPRESSED_BYTES, max(self.cfg.max_body_bytes, 1) * 10))
        )
        records, parse_errors = parse_goflow2_batch(
            raw_bytes,
            content_encoding=content_encoding,
            max_decompressed_bytes=decompressed_cap,
        )
        if parse_errors:
            self.metrics.dropped_flows.inc(parse_errors)
            LOGGER.warning("Dropped %d malformed flow line(s) during batch parse", parse_errors)
        accepted, enrich_errors = self.ingest_records(records)
        return accepted, parse_errors + enrich_errors

    def flush(self) -> None:
        self.shipper.flush()

    def _start_http_server(self) -> None:
        pipeline = self
        host, port = _parse_host_port(self.cfg.http_listen_addr, "0.0.0.0", 8081)

        class _PayloadTooLarge(Exception):
            pass

        class IngestHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                LOGGER.debug("ingest http: " + format, *args)

            def _send_json(self, code: int, payload: dict[str, Any], close_conn: bool = False) -> None:
                body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                if close_conn:
                    self.close_connection = True
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                if close_conn:
                    self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def _read_chunked_body(self, max_bytes: int) -> bytes:
                buf = bytearray()
                hex_digits = frozenset(b"0123456789abcdefABCDEF")
                while True:
                    size_line = self.rfile.readline(65536)
                    if not size_line or not size_line.endswith(b"\n"):
                        raise ValueError("malformed chunk size line")
                    size_part = size_line.rstrip(b"\r\n").split(b";", 1)[0].strip()
                    if not size_part or any(c not in hex_digits for c in size_part):
                        raise ValueError("invalid chunk size")
                    chunk_size = int(size_part, 16)
                    if chunk_size == 0:
                        trailer_lines = 0
                        trailer_bytes = 0
                        while True:
                            trailer = self.rfile.readline(65536)
                            if not trailer or trailer in (b"\r\n", b"\n"):
                                break
                            if not trailer.endswith(b"\n"):
                                raise ValueError("malformed chunk trailer")
                            trailer_lines += 1
                            trailer_bytes += len(trailer)
                            if (
                                trailer_lines > _MAX_CHUNK_TRAILER_LINES
                                or trailer_bytes > _MAX_CHUNK_TRAILER_BYTES
                            ):
                                raise _PayloadTooLarge("chunk trailers exceed maximum allowed size")
                        return bytes(buf)
                    if len(buf) + chunk_size > max_bytes:
                        raise _PayloadTooLarge("payload exceeds maxBodyBytes")
                    chunk = self.rfile.read(chunk_size)
                    if len(chunk) != chunk_size:
                        raise ValueError("truncated chunk body")
                    buf.extend(chunk)
                    crlf = self.rfile.readline(4)
                    if crlf not in (b"\r\n", b"\n"):
                        raise ValueError("missing CRLF after chunk")

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if path == "/healthz":
                    self._send_json(200, {"status": "ok"})
                elif path == "/readyz":
                    if pipeline._ready.is_set():
                        self._send_json(200, {"status": "ready"})
                    else:
                        self._send_json(503, {"status": "starting"})
                else:
                    self._send_json(404, {"error": "not found"})

            def do_POST(self) -> None:
                path = self.path.split("?", 1)[0]
                if path not in ("/ingest", "/ingest/goflow2"):
                    self._send_json(404, {"error": "not found"})
                    return
                te_tokens = [
                    tok.strip().lower()
                    for tok in (self.headers.get("Transfer-Encoding") or "").split(",")
                    if tok.strip()
                ]
                if "chunked" in te_tokens:
                    try:
                        raw = self._read_chunked_body(pipeline.cfg.max_body_bytes)
                    except _PayloadTooLarge as exc:
                        self._send_json(413, {"error": str(exc)}, close_conn=True)
                        return
                    except (ValueError, OSError) as exc:
                        self._send_json(400, {"error": f"invalid chunked body: {exc}"}, close_conn=True)
                        return
                else:
                    raw_cl = self.headers.get("Content-Length")
                    if raw_cl is not None:
                        try:
                            length = int(raw_cl.strip())
                        except ValueError:
                            self._send_json(400, {"error": "invalid Content-Length"}, close_conn=True)
                            return
                        if length < 0:
                            self._send_json(400, {"error": "negative Content-Length"}, close_conn=True)
                            return
                        if length > pipeline.cfg.max_body_bytes:
                            self._send_json(413, {"error": "payload exceeds maxBodyBytes"}, close_conn=True)
                            return
                        raw = self.rfile.read(length) if length > 0 else b""
                        if len(raw) != length:
                            self._send_json(400, {"error": "incomplete request body"}, close_conn=True)
                            return
                    else:
                        raw = b""
                encoding = self.headers.get("Content-Encoding", "")
                try:
                    accepted, errors = pipeline.ingest_bytes(raw, content_encoding=encoding)
                except PayloadTooLargeError as exc:
                    pipeline.metrics.dropped_flows.inc()
                    self._send_json(413, {"error": str(exc)}, close_conn=True)
                    return
                except ValueError as exc:
                    pipeline.metrics.dropped_flows.inc()
                    self._send_json(400, {"error": str(exc)})
                    return
                self._send_json(202, {"accepted": accepted, "errors": errors})

        self._http_server = ThreadingHTTPServer((host, port), IngestHandler)
        self._http_server.daemon_threads = True
        t = threading.Thread(target=self._http_server.serve_forever, name="nxtflow-http-ingest", daemon=True)
        t.start()
        self._threads.append(t)

    def _start_metrics_server(self) -> None:
        pipeline = self
        host, port = _parse_host_port(self.cfg.metrics_listen_addr, "0.0.0.0", 9090)

        class MetricsHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                LOGGER.debug("metrics http: " + format, *args)

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if path == "/metrics":
                    body = pipeline.metrics.render()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif path == "/healthz":
                    body = b'{"status":"ok"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

        self._metrics_server = ThreadingHTTPServer((host, port), MetricsHandler)
        self._metrics_server.daemon_threads = True
        t = threading.Thread(target=self._metrics_server.serve_forever, name="nxtflow-metrics", daemon=True)
        t.start()
        self._threads.append(t)

    def _run_netbox_loop(self) -> None:
        try:
            self.netbox.sync_once()
        except Exception as exc:  # noqa: BLE001 — keep /readyz unblocked on unexpected NetBox sync error
            LOGGER.warning("Initial NetBox sync failed: %s", exc)
        finally:
            self._ready.set()
        while not self._stop_event.wait(self.cfg.netbox_sync_interval):
            try:
                self.netbox.sync_once()
            except Exception as exc:  # noqa: BLE001 — keep NetBox background thread alive
                LOGGER.warning("Periodic NetBox sync failed: %s", exc)

    def _run_file_tailer(self) -> None:
        src_path = Path(self.cfg.file_path)
        pos_path = Path(self.cfg.file_position_file)
        offset = 0
        last_inode: int | None = None

        if pos_path.is_file():
            try:
                saved = json.loads(pos_path.read_text(encoding="utf-8"))
                offset = int(saved.get("offset", 0))
                last_inode = saved.get("inode")
            except (OSError, ValueError, json.JSONDecodeError):
                offset = 0
                last_inode = None

        while not self._stop_event.is_set():
            try:
                if src_path.is_file():
                    st = src_path.stat()
                    inode = st.st_ino
                    size = st.st_size
                    if (last_inode is not None and inode != last_inode) or size < offset:
                        offset = 0
                    last_inode = inode

                    if size > offset:
                        with src_path.open("rb") as fh:
                            fh.seek(offset)
                            chunk = fh.read()
                        last_nl = chunk.rfind(b"\n")
                        if last_nl != -1:
                            complete = chunk[: last_nl + 1]
                            offset += len(complete)
                            try:
                                self.ingest_bytes(complete)
                            except (ValueError, TypeError, OverflowError) as exc:
                                self.metrics.dropped_flows.inc()
                                LOGGER.warning("Dropped batch during file tailer ingest: %s", exc)
                            try:
                                pos_path.parent.mkdir(parents=True, exist_ok=True)
                                pos_path.write_text(
                                    json.dumps({"inode": inode, "offset": offset}),
                                    encoding="utf-8",
                                )
                            except OSError:
                                pass

                    if (
                        self.cfg.file_truncate_bytes > 0
                        and size >= self.cfg.file_truncate_bytes
                        and offset >= size
                    ):
                        with src_path.open("r+b") as fh:
                            cur_st = os.fstat(fh.fileno())
                            if cur_st.st_ino == inode and cur_st.st_size == offset:
                                fh.truncate(0)
                                offset = 0
                                with contextlib.suppress(OSError):
                                    pos_path.write_text(json.dumps({"inode": inode, "offset": 0}), encoding="utf-8")
            except OSError as exc:
                LOGGER.debug("File tailer cycle error: %s", exc)

            self._stop_event.wait(self.cfg.file_poll_interval)

    def _run_stdin_reader(self) -> None:
        stream = self._stdin_stream if self._stdin_stream is not None else sys.stdin
        raw_buffer = getattr(stream, "buffer", None) if self._stdin_stream is None else None
        if raw_buffer is not None:
            while not self._stop_event.is_set():
                raw_line = raw_buffer.readline()
                if not raw_line:
                    break
                stripped_bytes = raw_line.strip()
                if not stripped_bytes:
                    continue
                try:
                    self.ingest_bytes(stripped_bytes)
                except (ValueError, TypeError, OverflowError):
                    self.metrics.dropped_flows.inc()
            return

        if hasattr(stream, "readline"):
            while not self._stop_event.is_set():
                try:
                    line = stream.readline()
                except UnicodeDecodeError:
                    self.metrics.dropped_flows.inc()
                    continue
                if not line:
                    break
                stripped = line.strip() if isinstance(line, str) else line.decode("utf-8", errors="replace").strip()
                if not stripped:
                    continue
                try:
                    payload_bytes = stripped.encode("utf-8") if isinstance(stripped, str) else stripped
                    self.ingest_bytes(payload_bytes)
                except (ValueError, TypeError, OverflowError):
                    self.metrics.dropped_flows.inc()
            return

        for line in stream:
            if self._stop_event.is_set():
                break
            stripped = line.strip()
            if not stripped:
                continue
            try:
                self.ingest_bytes(stripped.encode("utf-8"))
            except (ValueError, TypeError, OverflowError):
                self.metrics.dropped_flows.inc()

    def start(self) -> None:
        self._stop_event.clear()
        self.shipper.start()
        self._start_metrics_server()
        if self.cfg.http_enabled:
            self._start_http_server()

        if self.cfg.netbox_enabled and self.cfg.netbox_url:
            nb_thread = threading.Thread(target=self._run_netbox_loop, name="nxtflow-netbox", daemon=True)
            nb_thread.start()
            self._threads.append(nb_thread)
        else:
            self._ready.set()

        if self.cfg.file_enabled and self.cfg.file_path != "-":
            ft_thread = threading.Thread(target=self._run_file_tailer, name="nxtflow-file-tail", daemon=True)
            ft_thread.start()
            self._threads.append(ft_thread)

        if self.cfg.stdin_enabled or (self.cfg.file_enabled and self.cfg.file_path == "-"):
            st_thread = threading.Thread(target=self._run_stdin_reader, name="nxtflow-stdin", daemon=True)
            st_thread.start()
            self._threads.append(st_thread)

    def stop(self) -> None:
        self._stop_event.set()
        if self._http_server is not None:
            self._http_server.shutdown()
            self._http_server.server_close()
            self._http_server = None
        if self._metrics_server is not None:
            self._metrics_server.shutdown()
            self._metrics_server.server_close()
            self._metrics_server = None
        self.shipper.stop(flush=True)
        self.rdns_cache.close()


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="nxtflow-enricher", description="nxtflow GoFlow2 enricher & Loki shipper")
    parser.add_argument("--config", default=None, help="Path to enricher YAML config (NXTFLOW_CONFIG_FILE)")
    parser.add_argument("--stdin", action="store_true", help="Read newline-delimited GoFlow2 JSON from stdin")
    parser.add_argument("--input-file", default=None, help="Tail GoFlow2 JSONL file (use '-' for stdin)")
    parser.add_argument("--log-level", default=os.environ.get("NXTFLOW_LOG_LEVEL", "INFO"), help="Logging level")
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, str(args.log_level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    overrides: dict[str, Any] = {}
    if args.stdin:
        overrides["stdin_enabled"] = True
    if args.input_file:
        if args.input_file == "-":
            overrides["stdin_enabled"] = True
            overrides["file_enabled"] = False
        else:
            overrides["file_enabled"] = True
            overrides["file_path"] = args.input_file

    try:
        cfg = load_enricher_config(config_file=args.config, **overrides)
        pipeline = EnricherPipeline(cfg)
    except (FileNotFoundError, ValueError, OSError, yaml.YAMLError) as exc:
        print(f"Error loading enricher configuration: {exc}", file=sys.stderr)
        return 2

    stop_flag = threading.Event()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        stop_flag.set()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    try:
        pipeline.start()
    except OSError as exc:
        print(f"Error starting enricher pipeline: {exc}", file=sys.stderr)
        pipeline.stop()
        return 2
    LOGGER.info(
        "nxtflow-enricher started (site=%s, job=%s, http=%s, metrics=%s, mode=%s)",
        cfg.site,
        cfg.job,
        cfg.http_listen_addr,
        cfg.metrics_listen_addr,
        cfg.shipper_mode,
    )
    try:
        while not stop_flag.is_set():
            stop_flag.wait(1.0)
    finally:
        pipeline.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
