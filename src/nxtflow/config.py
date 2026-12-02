"""Configuration loading, validation, and LogQL escaping helpers for nxtflow."""

from __future__ import annotations

import os
import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_BACKEND = "victorialogs"
DEFAULT_LOKI_URL = "http://localhost:3100"
DEFAULT_VICTORIALOGS_URL = "http://localhost:9428"
DEFAULT_CLICKHOUSE_URL = "http://localhost:8123"
DEFAULT_CLICKHOUSE_DATABASE = "nxtflow"
DEFAULT_CLICKHOUSE_TABLE = "flows"
DEFAULT_CLICKHOUSE_USER = "default"
DEFAULT_CLICKHOUSE_TTL_DAYS = 7
DEFAULT_JOB = "nxtflow"
DEFAULT_EXCLUDED_HOSTS = ["multicast", "link-local"]
DEFAULT_KUBE_NAMESPACE = "nxtflow"
DEFAULT_KUBE_TARGET = "deploy/nxtflow-enricher"
DEFAULT_CLUSTER_LOKI_URL = "http://localhost:3100"
MAX_RANGE_SECONDS = 30 * 86400  # 30d

VALID_BACKENDS = frozenset({"loki", "victorialogs", "clickhouse"})
_RANGE_RE = re.compile(r"^([1-9]\d*)([smhd])$", re.ASCII)
_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$", re.ASCII)
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_VALID_DIRS = frozenset({"up", "down", "lan"})


def validate_backend(backend: str | None) -> str:
    """Validate and normalize telemetry backend name (loki|victorialogs|clickhouse)."""
    if backend is None:
        return DEFAULT_BACKEND
    cleaned = str(backend).strip().lower()
    if not cleaned:
        return DEFAULT_BACKEND
    if cleaned not in VALID_BACKENDS:
        raise ValueError(
            f"Invalid backend {backend!r}: must be one of {', '.join(sorted(VALID_BACKENDS))}"
        )
    return cleaned


def validate_sql_identifier(value: str, label: str = "identifier") -> str:
    """Strictly validate SQL database/table identifiers against ^[A-Za-z_][A-Za-z0-9_]*$."""
    if not isinstance(value, str):
        raise TypeError(f"Invalid {label} {value!r}: expected non-empty identifier string")
    cleaned = value.strip()
    if not _SQL_IDENT_RE.match(cleaned):
        raise ValueError(
            f"Invalid {label} {value!r}: must match ^[A-Za-z_][A-Za-z0-9_]*$"
        )
    return cleaned


def parse_ttl_days(value: Any, default: int = DEFAULT_CLICKHOUSE_TTL_DAYS) -> int:
    """Parse ClickHouse TTL days as a positive integer."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    if isinstance(value, bool):
        raise TypeError(f"Invalid ttl_days {value!r}: must be a positive integer")
    try:
        days = int(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"Invalid ttl_days {value!r}: must be a positive integer") from exc
    if days < 1:
        raise ValueError(f"Invalid ttl_days {value!r}: must be >= 1")
    return days


def parse_tls_verify(value: Any) -> bool | str:
    """Parse TLS verification setting into bool or CA bundle path."""
    if isinstance(value, bool):
        return value
    if value is None:
        return True
    s = str(value).strip()
    low = s.lower()
    if low in ("", "true", "1", "yes", "on"):
        return True
    if low in ("false", "0", "no", "off"):
        return False
    return s


def parse_excluded_hosts(value: Any) -> list[str]:
    """Parse excluded hosts from comma-separated string or list."""
    if value is None:
        return list(DEFAULT_EXCLUDED_HOSTS)
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return []
        return [item.strip() for item in stripped.split(",") if item.strip()]
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if item is not None and str(item).strip()]
    return list(DEFAULT_EXCLUDED_HOSTS)


def validate_range(range_str: str) -> str:
    r"""Validate Loki range duration string (^[1-9]\d*[smhd]$, max 30d)."""
    if not isinstance(range_str, str):
        raise TypeError(f"Invalid range {range_str!r}: expected string like '5m', '1h', '7d'")
    candidate = range_str.strip()
    m = _RANGE_RE.match(candidate)
    if not m:
        raise ValueError(rf"Invalid range {range_str!r}: must match ^[1-9]\d*[smhd]$ (e.g. 5m, 1h, 7d)")
    qty = int(m.group(1))
    unit = m.group(2)
    total_seconds = qty * _UNIT_SECONDS[unit]
    if total_seconds > MAX_RANGE_SECONDS:
        raise ValueError(f"Range {range_str!r} exceeds maximum allowed duration of 30d")
    return candidate


def parse_range_seconds(range_str: str) -> int:
    """Validate and convert range duration string into seconds."""
    valid = validate_range(range_str)
    qty = int(valid[:-1])
    unit = valid[-1]
    return qty * _UNIT_SECONDS[unit]


def validate_dir(dir_val: str | None) -> str | None:
    """Validate flow direction filter (up|down|lan)."""
    if dir_val is None:
        return None
    cleaned = str(dir_val).strip().lower()
    if not cleaned:
        return None
    if cleaned not in _VALID_DIRS:
        raise ValueError(f"Invalid direction {dir_val!r}: must be one of up, down, lan")
    return cleaned


def clamp_limit(limit: int, min_val: int = 1, max_val: int = 100) -> int:
    """Clamp integer limit to [min_val, max_val]."""
    try:
        val = int(limit)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"Invalid limit {limit!r}: must be an integer") from exc
    return max(min_val, min(max_val, val))


def escape_logql_label(value: str) -> str:
    """Escape a string for safe inclusion inside LogQL double-quoted label matchers."""
    cleaned = str(value).replace("\r", "").replace("\n", "").replace("\x00", "")
    return cleaned.replace("\\", "\\\\").replace('"', '\\"')


def escape_logql_backtick(value: str) -> str:
    """Escape a string for safe inclusion inside LogQL backtick raw literals."""
    return str(value).replace("`", "").replace("\r", "").replace("\n", "").replace("\x00", "")


def sanitize_logql_regex(value: str) -> str:
    """Escape and regex-quote a search/host term for safe LogQL |~ `...` matching."""
    cleaned = escape_logql_backtick(value).strip()
    if not cleaned:
        raise ValueError("Search or host filter term cannot be empty")
    return re.escape(cleaned)


def escape_logsql_string(value: str) -> str:
    """Escape a string for safe inclusion inside LogsQL double-quoted literals."""
    cleaned = str(value).replace("\r", "").replace("\n", "").replace("\x00", "")
    return cleaned.replace("\\", "\\\\").replace('"', '\\"')


def sanitize_logsql_regex(value: str) -> str:
    """Escape and regex-quote a search/host term for safe LogsQL ~\"...\" matching."""
    cleaned = str(value).replace("\r", "").replace("\n", "").replace("\x00", "").strip()
    if not cleaned:
        raise ValueError("Search or host filter term cannot be empty")
    return escape_logsql_string(re.escape(cleaned))


def sanitize_url_for_display(url: str | None) -> str:
    """Strip embedded userinfo (user:pass@) from a URL before display or logging."""
    if url is None:
        return ""
    raw = str(url).strip()
    if not raw:
        return ""
    if "://" in raw:
        parts = urllib.parse.urlsplit(raw)
        if "@" in parts.netloc:
            clean_netloc = parts.netloc.rsplit("@", 1)[1]
            return urllib.parse.urlunsplit(
                (parts.scheme, clean_netloc, parts.path, parts.query, parts.fragment)
            )
        return raw
    authority, sep, rest = raw.partition("/")
    if "@" in authority:
        return f"{authority.rsplit('@', 1)[1]}{sep}{rest}"
    return raw


def validate_http_url(url: str, label: str = "URL") -> str:
    """Ensure *url* uses an explicit http:// or https:// scheme and non-empty host."""
    cleaned = str(url or "").strip()
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError(
            f"Invalid {label} {sanitize_url_for_display(cleaned)!r}: only http:// and https:// URLs are permitted"
        )
    return cleaned


def validate_header_value(value: Any, label: str = "header value") -> str:
    """Reject CR, LF, and NUL characters in HTTP header-bound config values."""
    if value is None:
        return ""
    s = str(value)
    if "\r" in s or "\n" in s or "\x00" in s:
        raise ValueError(f"Invalid {label}: CR, LF, and NUL characters are not allowed")
    return s


@dataclass
class NxtflowConfig:
    """Resolved runtime configuration for nxtflow CLI and MCP server."""

    backend: str = DEFAULT_BACKEND
    loki_url: str = DEFAULT_LOKI_URL
    job: str = DEFAULT_JOB
    tls_verify: bool | str = True
    loki_token: str = ""
    loki_user: str = ""
    loki_password: str = ""
    loki_tenant_id: str = ""
    victorialogs_url: str = DEFAULT_VICTORIALOGS_URL
    victorialogs_user: str = ""
    victorialogs_password: str = ""
    victorialogs_token: str = ""
    victorialogs_account_id: str = ""
    victorialogs_project_id: str = ""
    victorialogs_tls_verify: bool | str | None = None
    clickhouse_url: str = DEFAULT_CLICKHOUSE_URL
    clickhouse_database: str = DEFAULT_CLICKHOUSE_DATABASE
    clickhouse_table: str = DEFAULT_CLICKHOUSE_TABLE
    clickhouse_user: str = DEFAULT_CLICKHOUSE_USER
    clickhouse_password: str = ""
    clickhouse_ttl_days: int = DEFAULT_CLICKHOUSE_TTL_DAYS
    clickhouse_tls_verify: bool | str | None = None
    excluded_hosts: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDED_HOSTS))
    kube_context: str = ""
    kube_namespace: str = DEFAULT_KUBE_NAMESPACE
    kube_target: str = DEFAULT_KUBE_TARGET
    cluster_loki_url: str = DEFAULT_CLUSTER_LOKI_URL
    use_kubectl: bool = False
    timeout_seconds: float = 15.0
    config_file: str = ""

    def validate_headers(self) -> None:
        """Validate all HTTP header-bound config fields against CR/LF/NUL injection."""
        self.loki_token = validate_header_value(self.loki_token, "loki_token")
        self.loki_user = validate_header_value(self.loki_user, "loki_user")
        self.loki_password = validate_header_value(self.loki_password, "loki_password")
        self.loki_tenant_id = validate_header_value(self.loki_tenant_id, "loki_tenant_id")
        self.victorialogs_user = validate_header_value(self.victorialogs_user, "victorialogs_user")
        self.victorialogs_password = validate_header_value(self.victorialogs_password, "victorialogs_password")
        self.victorialogs_token = validate_header_value(self.victorialogs_token, "victorialogs_token")
        self.victorialogs_account_id = validate_header_value(self.victorialogs_account_id, "victorialogs_account_id")
        self.victorialogs_project_id = validate_header_value(self.victorialogs_project_id, "victorialogs_project_id")
        self.clickhouse_user = validate_header_value(self.clickhouse_user, "clickhouse_user")
        self.clickhouse_password = validate_header_value(self.clickhouse_password, "clickhouse_password")

    def __post_init__(self) -> None:
        self.validate_headers()

    def redacted_dict(self) -> dict[str, Any]:
        """Return config dictionary with secrets redacted for safe display."""
        return {
            "backend": self.backend,
            "loki_url": sanitize_url_for_display(self.loki_url),
            "job": self.job,
            "tls_verify": self.tls_verify,
            "loki_token": "***" if self.loki_token else "",
            "loki_user": self.loki_user,
            "loki_password": "***" if self.loki_password else "",
            "loki_tenant_id": self.loki_tenant_id,
            "victorialogs_url": sanitize_url_for_display(self.victorialogs_url),
            "victorialogs_user": self.victorialogs_user,
            "victorialogs_password": "***" if self.victorialogs_password else "",
            "victorialogs_token": "***" if self.victorialogs_token else "",
            "victorialogs_account_id": self.victorialogs_account_id,
            "victorialogs_project_id": self.victorialogs_project_id,
            "victorialogs_tls_verify": self.victorialogs_tls_verify,
            "clickhouse_url": sanitize_url_for_display(self.clickhouse_url),
            "clickhouse_database": self.clickhouse_database,
            "clickhouse_table": self.clickhouse_table,
            "clickhouse_user": self.clickhouse_user,
            "clickhouse_password": "***" if self.clickhouse_password else "",
            "clickhouse_ttl_days": self.clickhouse_ttl_days,
            "clickhouse_tls_verify": self.clickhouse_tls_verify,
            "excluded_hosts": list(self.excluded_hosts),
            "kube_context": self.kube_context,
            "kube_namespace": self.kube_namespace,
            "kube_target": self.kube_target,
            "cluster_loki_url": sanitize_url_for_display(self.cluster_loki_url),
            "use_kubectl": self.use_kubectl,
            "timeout_seconds": self.timeout_seconds,
            "config_file": self.config_file,
        }


def _read_yaml_config(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise TypeError(f"Config file {path} must contain a YAML mapping")
    return raw


def load_config(
    config_file: str | Path | None = None,
    **overrides: Any,
) -> NxtflowConfig:
    """Load configuration with precedence: defaults < YAML < env < explicit overrides."""
    cfg = NxtflowConfig()
    backend_explicit = False
    loki_url_explicit = False
    vl_url_explicit = False

    env_cfg_path = os.environ.get("NXTFLOW_CONFIG_FILE", "").strip()
    default_cfg_path = Path.home() / ".config" / "nxtflow" / "config.yaml"
    resolved_path: Path | None = None
    if config_file:
        resolved_path = Path(config_file).expanduser()
        if not resolved_path.is_file():
            raise FileNotFoundError(f"Config file not found: {resolved_path}")
    elif env_cfg_path:
        resolved_path = Path(env_cfg_path).expanduser()
        if not resolved_path.is_file():
            raise FileNotFoundError(f"Config file not found: {resolved_path}")
    elif default_cfg_path.is_file():
        resolved_path = default_cfg_path

    if resolved_path is not None and resolved_path.is_file():
        cfg.config_file = str(resolved_path)
        data = _read_yaml_config(resolved_path)
        loki_sec = data.get("loki") if isinstance(data.get("loki"), dict) else {}
        vl_sec = data.get("victorialogs") if isinstance(data.get("victorialogs"), dict) else {}
        ch_sec = data.get("clickhouse") if isinstance(data.get("clickhouse"), dict) else {}
        storage_sec = data.get("storage") if isinstance(data.get("storage"), dict) else {}
        kube_sec = data.get("kube") if isinstance(data.get("kube"), dict) else {}

        raw_backend = data.get("backend") if data.get("backend") is not None else storage_sec.get("backend")
        if raw_backend is not None:
            cfg.backend = validate_backend(raw_backend)
            if str(raw_backend).strip():
                backend_explicit = True

        raw_url = data.get("loki_url") if data.get("loki_url") is not None else loki_sec.get("url")
        if raw_url is not None:
            cfg.loki_url = str(raw_url).rstrip("/")
            if str(raw_url).strip():
                loki_url_explicit = True
        if data.get("job") is not None:
            cfg.job = str(data["job"])
        raw_tls = data.get("tls_verify") if "tls_verify" in data else loki_sec.get("tlsVerify")
        if raw_tls is not None:
            cfg.tls_verify = parse_tls_verify(raw_tls)
        raw_tok = data.get("loki_token") if data.get("loki_token") is not None else loki_sec.get("bearerToken")
        if raw_tok is not None:
            cfg.loki_token = str(raw_tok)
        raw_usr = data.get("loki_user") if data.get("loki_user") is not None else loki_sec.get("username")
        if raw_usr is not None:
            cfg.loki_user = str(raw_usr)
        raw_pwd = data.get("loki_password") if data.get("loki_password") is not None else loki_sec.get("password")
        if raw_pwd is not None:
            cfg.loki_password = str(raw_pwd)
        raw_tid = data.get("loki_tenant_id") if data.get("loki_tenant_id") is not None else loki_sec.get("tenantId")
        if raw_tid is not None:
            cfg.loki_tenant_id = str(raw_tid)

        # VictoriaLogs YAML section & flat keys
        raw_vl_url = data.get("victorialogs_url") if data.get("victorialogs_url") is not None else vl_sec.get("url")
        if raw_vl_url is not None:
            cfg.victorialogs_url = str(raw_vl_url).rstrip("/")
            if str(raw_vl_url).strip():
                vl_url_explicit = True
        raw_vl_usr = (
            data.get("victorialogs_user") if data.get("victorialogs_user") is not None else vl_sec.get("username")
        )
        if raw_vl_usr is not None:
            cfg.victorialogs_user = str(raw_vl_usr)
        raw_vl_pwd = (
            data.get("victorialogs_password")
            if data.get("victorialogs_password") is not None
            else vl_sec.get("password")
        )
        if raw_vl_pwd is not None:
            cfg.victorialogs_password = str(raw_vl_pwd)
        raw_vl_tok = (
            data.get("victorialogs_token") if data.get("victorialogs_token") is not None else vl_sec.get("bearerToken")
        )
        if raw_vl_tok is not None:
            cfg.victorialogs_token = str(raw_vl_tok)
        raw_vl_aid = (
            data.get("victorialogs_account_id")
            if data.get("victorialogs_account_id") is not None
            else vl_sec.get("accountId")
        )
        if raw_vl_aid is not None:
            cfg.victorialogs_account_id = str(raw_vl_aid)
        raw_vl_pid = (
            data.get("victorialogs_project_id")
            if data.get("victorialogs_project_id") is not None
            else vl_sec.get("projectId")
        )
        if raw_vl_pid is not None:
            cfg.victorialogs_project_id = str(raw_vl_pid)
        raw_vl_tls = (
            data.get("victorialogs_tls_verify") if "victorialogs_tls_verify" in data else vl_sec.get("tlsVerify")
        )
        if raw_vl_tls is not None:
            cfg.victorialogs_tls_verify = parse_tls_verify(raw_vl_tls)

        # ClickHouse YAML section & flat keys
        raw_ch_url = data.get("clickhouse_url") if data.get("clickhouse_url") is not None else ch_sec.get("url")
        if raw_ch_url is not None:
            cfg.clickhouse_url = str(raw_ch_url).rstrip("/")
        raw_ch_db = (
            data.get("clickhouse_database") if data.get("clickhouse_database") is not None else ch_sec.get("database")
        )
        if raw_ch_db is not None:
            cfg.clickhouse_database = validate_sql_identifier(str(raw_ch_db), "clickhouse_database")
        raw_ch_tbl = data.get("clickhouse_table") if data.get("clickhouse_table") is not None else ch_sec.get("table")
        if raw_ch_tbl is not None:
            cfg.clickhouse_table = validate_sql_identifier(str(raw_ch_tbl), "clickhouse_table")
        raw_ch_usr = data.get("clickhouse_user") if data.get("clickhouse_user") is not None else ch_sec.get("username")
        if raw_ch_usr is not None:
            cfg.clickhouse_user = str(raw_ch_usr)
        raw_ch_pwd = (
            data.get("clickhouse_password") if data.get("clickhouse_password") is not None else ch_sec.get("password")
        )
        if raw_ch_pwd is not None:
            cfg.clickhouse_password = str(raw_ch_pwd)
        raw_ch_ttl = (
            data.get("clickhouse_ttl_days") if data.get("clickhouse_ttl_days") is not None else ch_sec.get("ttlDays")
        )
        if raw_ch_ttl is not None:
            cfg.clickhouse_ttl_days = parse_ttl_days(raw_ch_ttl)
        raw_ch_tls = data.get("clickhouse_tls_verify") if "clickhouse_tls_verify" in data else ch_sec.get("tlsVerify")
        if raw_ch_tls is not None:
            cfg.clickhouse_tls_verify = parse_tls_verify(raw_ch_tls)

        if "excluded_hosts" in data or "excludedHosts" in data:
            raw_excl = data.get("excluded_hosts", data.get("excludedHosts"))
            cfg.excluded_hosts = parse_excluded_hosts(raw_excl)
        raw_kctx = data.get("kube_context") if data.get("kube_context") is not None else kube_sec.get("context")
        if raw_kctx is not None:
            cfg.kube_context = str(raw_kctx)
        raw_kns = data.get("kube_namespace") if data.get("kube_namespace") is not None else kube_sec.get("namespace")
        if raw_kns is not None:
            cfg.kube_namespace = str(raw_kns) or cfg.kube_namespace
        raw_ktgt = data.get("kube_target") if data.get("kube_target") is not None else kube_sec.get("target")
        if raw_ktgt is not None:
            cfg.kube_target = str(raw_ktgt) or cfg.kube_target
        if data.get("cluster_loki_url") is not None:
            cfg.cluster_loki_url = str(data["cluster_loki_url"]).rstrip("/")
        if data.get("timeout_seconds") is not None:
            cfg.timeout_seconds = max(0.1, float(data["timeout_seconds"]))

    # Environment overrides
    if "NXTFLOW_BACKEND" in os.environ and os.environ["NXTFLOW_BACKEND"].strip():
        cfg.backend = validate_backend(os.environ["NXTFLOW_BACKEND"])
        backend_explicit = True
    if "NXTFLOW_LOKI_URL" in os.environ and os.environ["NXTFLOW_LOKI_URL"].strip():
        cfg.loki_url = os.environ["NXTFLOW_LOKI_URL"].strip().rstrip("/")
        loki_url_explicit = True
    if "NXTFLOW_JOB" in os.environ and os.environ["NXTFLOW_JOB"].strip():
        cfg.job = os.environ["NXTFLOW_JOB"].strip()
    if "NXTFLOW_TLS_VERIFY" in os.environ:
        cfg.tls_verify = parse_tls_verify(os.environ["NXTFLOW_TLS_VERIFY"])
    if "NXTFLOW_LOKI_TOKEN" in os.environ:
        cfg.loki_token = os.environ["NXTFLOW_LOKI_TOKEN"].strip()
    if "NXTFLOW_LOKI_USER" in os.environ:
        cfg.loki_user = os.environ["NXTFLOW_LOKI_USER"].strip()
    elif "NXTFLOW_LOKI_USERNAME" in os.environ:
        cfg.loki_user = os.environ["NXTFLOW_LOKI_USERNAME"].strip()
    if "NXTFLOW_LOKI_PASSWORD" in os.environ:
        cfg.loki_password = os.environ["NXTFLOW_LOKI_PASSWORD"]
    if "NXTFLOW_LOKI_TENANT_ID" in os.environ:
        cfg.loki_tenant_id = os.environ["NXTFLOW_LOKI_TENANT_ID"].strip()

    if "NXTFLOW_VICTORIALOGS_URL" in os.environ and os.environ["NXTFLOW_VICTORIALOGS_URL"].strip():
        cfg.victorialogs_url = os.environ["NXTFLOW_VICTORIALOGS_URL"].strip().rstrip("/")
        vl_url_explicit = True
    if "NXTFLOW_VICTORIALOGS_USER" in os.environ:
        cfg.victorialogs_user = os.environ["NXTFLOW_VICTORIALOGS_USER"].strip()
    elif "NXTFLOW_VICTORIALOGS_USERNAME" in os.environ:
        cfg.victorialogs_user = os.environ["NXTFLOW_VICTORIALOGS_USERNAME"].strip()
    if "NXTFLOW_VICTORIALOGS_PASSWORD" in os.environ:
        cfg.victorialogs_password = os.environ["NXTFLOW_VICTORIALOGS_PASSWORD"]
    if "NXTFLOW_VICTORIALOGS_TOKEN" in os.environ:
        cfg.victorialogs_token = os.environ["NXTFLOW_VICTORIALOGS_TOKEN"].strip()
    if "NXTFLOW_VICTORIALOGS_ACCOUNT_ID" in os.environ:
        cfg.victorialogs_account_id = os.environ["NXTFLOW_VICTORIALOGS_ACCOUNT_ID"].strip()
    if "NXTFLOW_VICTORIALOGS_PROJECT_ID" in os.environ:
        cfg.victorialogs_project_id = os.environ["NXTFLOW_VICTORIALOGS_PROJECT_ID"].strip()
    if os.environ.get("NXTFLOW_VICTORIALOGS_TLS_VERIFY", "").strip():
        cfg.victorialogs_tls_verify = parse_tls_verify(os.environ["NXTFLOW_VICTORIALOGS_TLS_VERIFY"])

    if "NXTFLOW_CLICKHOUSE_URL" in os.environ and os.environ["NXTFLOW_CLICKHOUSE_URL"].strip():
        cfg.clickhouse_url = os.environ["NXTFLOW_CLICKHOUSE_URL"].strip().rstrip("/")
    if "NXTFLOW_CLICKHOUSE_DATABASE" in os.environ and os.environ["NXTFLOW_CLICKHOUSE_DATABASE"].strip():
        cfg.clickhouse_database = validate_sql_identifier(
            os.environ["NXTFLOW_CLICKHOUSE_DATABASE"], "NXTFLOW_CLICKHOUSE_DATABASE"
        )
    if "NXTFLOW_CLICKHOUSE_TABLE" in os.environ and os.environ["NXTFLOW_CLICKHOUSE_TABLE"].strip():
        cfg.clickhouse_table = validate_sql_identifier(
            os.environ["NXTFLOW_CLICKHOUSE_TABLE"], "NXTFLOW_CLICKHOUSE_TABLE"
        )
    if "NXTFLOW_CLICKHOUSE_USER" in os.environ and os.environ["NXTFLOW_CLICKHOUSE_USER"].strip():
        cfg.clickhouse_user = os.environ["NXTFLOW_CLICKHOUSE_USER"].strip()
    elif "NXTFLOW_CLICKHOUSE_USERNAME" in os.environ and os.environ["NXTFLOW_CLICKHOUSE_USERNAME"].strip():
        cfg.clickhouse_user = os.environ["NXTFLOW_CLICKHOUSE_USERNAME"].strip()
    if "NXTFLOW_CLICKHOUSE_PASSWORD" in os.environ:
        cfg.clickhouse_password = os.environ["NXTFLOW_CLICKHOUSE_PASSWORD"]
    if "NXTFLOW_CLICKHOUSE_TTL_DAYS" in os.environ:
        cfg.clickhouse_ttl_days = parse_ttl_days(os.environ["NXTFLOW_CLICKHOUSE_TTL_DAYS"])
    if os.environ.get("NXTFLOW_CLICKHOUSE_TLS_VERIFY", "").strip():
        cfg.clickhouse_tls_verify = parse_tls_verify(os.environ["NXTFLOW_CLICKHOUSE_TLS_VERIFY"])

    if "NXTFLOW_EXCLUDED_HOSTS" in os.environ:
        cfg.excluded_hosts = parse_excluded_hosts(os.environ["NXTFLOW_EXCLUDED_HOSTS"])
    if "NXTFLOW_KUBE_CONTEXT" in os.environ:
        cfg.kube_context = os.environ["NXTFLOW_KUBE_CONTEXT"].strip()
    if "NXTFLOW_KUBE_NAMESPACE" in os.environ and os.environ["NXTFLOW_KUBE_NAMESPACE"].strip():
        cfg.kube_namespace = os.environ["NXTFLOW_KUBE_NAMESPACE"].strip()
    if "NXTFLOW_KUBE_TARGET" in os.environ and os.environ["NXTFLOW_KUBE_TARGET"].strip():
        cfg.kube_target = os.environ["NXTFLOW_KUBE_TARGET"].strip()
    if "NXTFLOW_CLUSTER_LOKI_URL" in os.environ and os.environ["NXTFLOW_CLUSTER_LOKI_URL"].strip():
        cfg.cluster_loki_url = os.environ["NXTFLOW_CLUSTER_LOKI_URL"].strip().rstrip("/")
    if os.environ.get("NXTFLOW_USE_KUBECTL", "").strip() == "1":
        cfg.use_kubectl = True

    # Explicit overrides
    for key, val in overrides.items():
        if val is not None and hasattr(cfg, key):
            if key == "backend":
                if str(val).strip():
                    backend_explicit = True
                val = validate_backend(val)
            elif key in ("loki_url", "victorialogs_url", "clickhouse_url"):
                if key == "loki_url" and str(val).strip():
                    loki_url_explicit = True
                elif key == "victorialogs_url" and str(val).strip():
                    vl_url_explicit = True
                val = str(val).rstrip("/")
            elif key in ("clickhouse_database", "clickhouse_table"):
                val = validate_sql_identifier(str(val), key)
            elif key == "clickhouse_ttl_days":
                val = parse_ttl_days(val)
            elif key in ("tls_verify", "victorialogs_tls_verify", "clickhouse_tls_verify"):
                val = parse_tls_verify(val)
            elif key == "excluded_hosts":
                val = parse_excluded_hosts(val)
            setattr(cfg, key, val)

    if not backend_explicit and loki_url_explicit and not vl_url_explicit:
        cfg.backend = "loki"

    cfg.backend = validate_backend(cfg.backend)
    cfg.clickhouse_database = validate_sql_identifier(cfg.clickhouse_database, "clickhouse_database")
    cfg.clickhouse_table = validate_sql_identifier(cfg.clickhouse_table, "clickhouse_table")
    cfg.clickhouse_ttl_days = parse_ttl_days(cfg.clickhouse_ttl_days)
    cfg.validate_headers()
    return cfg
