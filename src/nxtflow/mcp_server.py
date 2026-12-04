"""nxtflow MCP Server — 10 read-only FastMCP tools over stdio or streamable-http."""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Sequence

from mcp.server.mcpserver import MCPServer
from starlette.requests import Request
from starlette.responses import JSONResponse

from nxtflow import __version__
from nxtflow.backends import BackendError, TelemetryBackend, create_backend_client
from nxtflow.config import NxtflowConfig, clamp_limit, load_config, validate_dir, validate_range
from nxtflow.loki import LokiClient


def create_server(
    config: NxtflowConfig | None = None,
) -> MCPServer:
    """Create and configure the nxtflow MCPServer."""
    mcp = MCPServer("nxtflow")
    cfg = config or load_config()

    def _client() -> TelemetryBackend:
        if cfg.backend == "loki":
            return LokiClient(cfg)
        return create_backend_client(cfg)

    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "nxtflow-mcp", "version": __version__, "backend": cfg.backend})

    @mcp.tool()
    def nxtflow_status(range_str: str = "5m") -> str:
        """Check telemetry backend collector stream registration and recent ingested bytes per site and direction."""
        try:
            valid_range = validate_range(range_str)
            return json.dumps(_client().get_status_data(range_str=valid_range), indent=2)
        except (ValueError, TypeError, BackendError, OSError) as exc:
            return json.dumps({"error": str(exc)}, indent=2)

    @mcp.tool()
    def nxtflow_summary(
        range_str: str = "5m",
        dir_filter: str | None = None,
        site: str | None = None,
    ) -> str:
        """Return bandwidth summary (download/upload/lan/total, avg/p95 bps, share %, and per-site totals)."""
        try:
            valid_range = validate_range(range_str)
            valid_dir = validate_dir(dir_filter)
            return json.dumps(
                _client().get_summary_data(range_str=valid_range, dir_val=valid_dir, site_val=site),
                indent=2,
            )
        except (ValueError, TypeError, BackendError, OSError) as exc:
            return json.dumps({"error": str(exc)}, indent=2)

    @mcp.tool()
    def nxtflow_top_sources(
        limit: int = 10,
        range_str: str = "5m",
        dir_filter: str | None = None,
        site: str | None = None,
    ) -> str:
        """List top source hosts by traffic volume (bits/bytes/share %) sorted descending."""
        try:
            valid_range = validate_range(range_str)
            valid_dir = validate_dir(dir_filter)
            bounded_limit = clamp_limit(limit, 1, 100)
            return json.dumps(
                _client().get_top_data(
                    "src_host",
                    n=bounded_limit,
                    range_str=valid_range,
                    dir_val=valid_dir,
                    site_val=site,
                ),
                indent=2,
            )
        except (ValueError, TypeError, BackendError, OSError) as exc:
            return json.dumps({"error": str(exc)}, indent=2)

    @mcp.tool()
    def nxtflow_top_destinations(
        limit: int = 10,
        range_str: str = "5m",
        dir_filter: str | None = None,
        site: str | None = None,
    ) -> str:
        """List top destination hosts/services by traffic volume sorted descending."""
        try:
            valid_range = validate_range(range_str)
            valid_dir = validate_dir(dir_filter)
            bounded_limit = clamp_limit(limit, 1, 100)
            return json.dumps(
                _client().get_top_data(
                    "dst_host",
                    n=bounded_limit,
                    range_str=valid_range,
                    dir_val=valid_dir,
                    site_val=site,
                ),
                indent=2,
            )
        except (ValueError, TypeError, BackendError, OSError) as exc:
            return json.dumps({"error": str(exc)}, indent=2)

    @mcp.tool()
    def nxtflow_top_connections(
        limit: int = 15,
        range_str: str = "5m",
        dir_filter: str | None = None,
        site: str | None = None,
    ) -> str:
        """List top source -> destination pairs by traffic volume sorted descending."""
        try:
            valid_range = validate_range(range_str)
            valid_dir = validate_dir(dir_filter)
            bounded_limit = clamp_limit(limit, 1, 100)
            return json.dumps(
                _client().get_top_connections_data(
                    n=bounded_limit,
                    range_str=valid_range,
                    dir_val=valid_dir,
                    site_val=site,
                ),
                indent=2,
            )
        except (ValueError, TypeError, BackendError, OSError) as exc:
            return json.dumps({"error": str(exc)}, indent=2)

    @mcp.tool()
    def nxtflow_top_ports(
        limit: int = 10,
        range_str: str = "5m",
        dir_filter: str | None = None,
        site: str | None = None,
    ) -> str:
        """List top destination service ports (<10000) by traffic volume sorted descending."""
        try:
            valid_range = validate_range(range_str)
            valid_dir = validate_dir(dir_filter)
            bounded_limit = clamp_limit(limit, 1, 100)
            return json.dumps(
                _client().get_top_ports_data(
                    n=bounded_limit,
                    range_str=valid_range,
                    dir_val=valid_dir,
                    site_val=site,
                ),
                indent=2,
            )
        except (ValueError, TypeError, BackendError, OSError) as exc:
            return json.dumps({"error": str(exc)}, indent=2)

    @mcp.tool()
    def nxtflow_host_profile(
        host: str,
        range_str: str = "15m",
        site: str | None = None,
    ) -> str:
        """Inspect flows, sites, direction breakdown, top peers, and top ports for a specific host."""
        try:
            valid_range = validate_range(range_str)
            data = _client().get_host_data(name=host, range_str=valid_range, site_val=site)
            return json.dumps(data or {"host": host, "flows": 0}, indent=2)
        except (ValueError, TypeError, BackendError, OSError) as exc:
            return json.dumps({"error": str(exc)}, indent=2)

    @mcp.tool()
    def nxtflow_sessions(
        host: str,
        range_str: str = "5m",
        site: str | None = None,
        limit: int = 25,
    ) -> str:
        """List active 5-tuple sessions (site, src, dst, port, proto, flows, bytes) for a host."""
        try:
            valid_range = validate_range(range_str)
            bounded_limit = clamp_limit(limit, 1, 100)
            return json.dumps(
                _client().get_sessions_data(name=host, range_str=valid_range, site_val=site, limit=bounded_limit),
                indent=2,
            )
        except (ValueError, TypeError, BackendError, OSError) as exc:
            return json.dumps({"error": str(exc)}, indent=2)

    @mcp.tool()
    def nxtflow_search(
        term: str,
        range_str: str = "15m",
        site: str | None = None,
        limit: int = 20,
    ) -> str:
        """Search recent enriched flow logs matching an IP, hostname, port, or protocol."""
        try:
            valid_range = validate_range(range_str)
            bounded_limit = clamp_limit(limit, 1, 100)
            total, rows = _client().get_search_data(
                term=term,
                range_str=valid_range,
                n=bounded_limit,
                site_val=site,
            )
            return json.dumps({"term": term, "total_sampled": total, "flows": rows}, indent=2)
        except (ValueError, TypeError, BackendError, OSError) as exc:
            return json.dumps({"error": str(exc)}, indent=2)

    @mcp.tool()
    def nxtflow_directory(
        range_str: str = "5m",
        site: str | None = None,
    ) -> str:
        """Return IP -> resolved hostname directory discovered from recent flows."""
        try:
            valid_range = validate_range(range_str)
            return json.dumps(_client().get_directory_data(range_str=valid_range, site_val=site), indent=2)
        except (ValueError, TypeError, BackendError, OSError) as exc:
            return json.dumps({"error": str(exc)}, indent=2)

    return mcp


_VALID_TRANSPORTS = ("stdio", "streamable-http", "sse")


def _valid_port(value: str) -> int:
    s = value.strip()
    if not s.isascii():
        raise argparse.ArgumentTypeError(f"invalid port value: {value!r}")
    try:
        port = int(s, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid port value: {value!r}") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port must be between 1 and 65535 (got {port})")
    return port


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    raw_transport = os.environ.get("NXTFLOW_MCP_TRANSPORT", "stdio").strip().lower()
    env_transport = raw_transport if raw_transport in _VALID_TRANSPORTS else "stdio"

    raw_host = os.environ.get("NXTFLOW_MCP_HOST", "127.0.0.1").strip()
    env_host = "127.0.0.1" if not raw_host or "://" in raw_host or any(ch.isspace() for ch in raw_host) else raw_host

    raw_port = os.environ.get("NXTFLOW_MCP_PORT", "").strip()
    env_port = 8000
    # Guard against Kubernetes service-link injection (NXTFLOW_MCP_PORT=tcp://10.x.x.x:8000),
    # non-ASCII Unicode digits (e.g. "²", "٢"), and out-of-range TCP ports.
    if raw_port.isascii() and raw_port.isdecimal():
        candidate_port = int(raw_port)
        if 1 <= candidate_port <= 65535:
            env_port = candidate_port

    env_stateless = os.environ.get("NXTFLOW_MCP_STATELESS_HTTP", "").strip().lower() in ("1", "true", "yes")

    parser = argparse.ArgumentParser(prog="nxtflow-mcp", description="nxtflow read-only FastMCP server")
    parser.add_argument(
        "--transport",
        choices=_VALID_TRANSPORTS,
        default=env_transport,
        help="MCP transport mode (default: stdio)",
    )
    parser.add_argument("--host", default=env_host, help="HTTP bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=_valid_port, default=env_port, help="HTTP bind port (default: 8000)")
    parser.add_argument(
        "--stateless-http",
        action="store_true",
        default=env_stateless,
        help="Enable stateless streamable-http mode",
    )
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Sequence[str] | None = None) -> None:
    args = parse_args(argv)
    mcp = create_server()
    
    if args.transport == "stdio":
        mcp.run(transport=args.transport)
    elif args.transport == "streamable-http":
        mcp.run(transport=args.transport, host=args.host, port=args.port, stateless_http=args.stateless_http)
    elif args.transport == "sse":
        mcp.run(transport=args.transport, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
