"""nxtflow-ui — Starlette + Uvicorn interactive NetFlow telemetry web UI."""

from __future__ import annotations

import argparse
import os
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, TypeVar

import anyio
import uvicorn
from starlette.applications import Starlette
from starlette.datastructures import MutableHeaders
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from nxtflow import __version__
from nxtflow.backends import BackendError, TelemetryBackend, create_backend_client
from nxtflow.config import NxtflowConfig, clamp_limit, load_config, validate_dir, validate_range

T = TypeVar("T")

STATIC_DIR = Path(__file__).resolve().parent / "static"
INDEX_HTML_PATH = STATIC_DIR / "index.html"
FAVICON_SVG_PATH = STATIC_DIR / "favicon.svg"
FAVICON_PNG_PATH = STATIC_DIR / "favicon.png"
DEFAULT_UI_HOST = "127.0.0.1"
DEFAULT_UI_PORT = 8080
MAX_EXCLUDE_HOSTS = 20


class _ApiNoStoreMiddleware:
    """Attach Cache-Control: no-store to every /api/* HTTP response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not str(scope.get("path", "")).startswith("/api/"):
            await self.app(scope, receive, send)
            return

        async def send_with_cache_control(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, send_with_cache_control)


def _reject_control_chars(value: str, label: str) -> str:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError(f"Invalid {label}: control characters are not allowed")
    return value


def _clean_optional_str(value: str | None, label: str) -> str | None:
    if value is None:
        return None
    _reject_control_chars(value, label)
    cleaned = value.strip()
    return cleaned or None


def _clean_required_str(value: str | None, label: str) -> str:
    if value is None:
        raise ValueError(f"Missing required query parameter: {label}")
    _reject_control_chars(value, label)
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"Query parameter {label!r} cannot be empty")
    return cleaned


def _parse_range_param(request: Request, default: str = "15m") -> str:
    raw = request.query_params.get("range")
    if raw is None:
        return validate_range(default)
    return validate_range(raw)


def _parse_dir_param(request: Request) -> str | None:
    raw = request.query_params.get("dir")
    if raw is None:
        return None
    _reject_control_chars(raw, "dir")
    return validate_dir(raw)


def _parse_site_param(request: Request) -> str | None:
    return _clean_optional_str(request.query_params.get("site"), "site")


def _parse_limit_param(request: Request, default: int, max_val: int = 100) -> int:
    raw = request.query_params.get("limit")
    if raw is None or not raw.strip():
        return default
    return clamp_limit(raw.strip(), min_val=1, max_val=max_val)


def _parse_exclude_param(request: Request, max_hosts: int = MAX_EXCLUDE_HOSTS) -> list[str] | None:
    raw_values = request.query_params.getlist("exclude")
    if not raw_values:
        return None
    hosts: list[str] = []
    seen: set[str] = set()
    for raw in raw_values:
        _reject_control_chars(raw, "exclude")
        for part in raw.split(","):
            cleaned = part.strip()
            if not cleaned:
                continue
            if len(cleaned) > 253:
                raise ValueError("Invalid exclude host: exceeds maximum length of 253 characters")
            if cleaned not in seen:
                seen.add(cleaned)
                hosts.append(cleaned)
                if len(hosts) > max_hosts:
                    raise ValueError(f"Too many excluded hosts: maximum {max_hosts} allowed")
    return hosts or None


def create_app(config: NxtflowConfig | None = None) -> Starlette:
    """Create and configure the Starlette ASGI application for nxtflow-ui."""
    cfg = config or load_config()

    async def _run_backend(fn: Callable[[TelemetryBackend], T]) -> T:
        def _exec() -> T:
            client = create_backend_client(cfg)
            return fn(client)

        return await anyio.to_thread.run_sync(_exec)

    async def _handle_api(fn: Callable[[], Any]) -> Response:
        try:
            payload = await fn()
            return JSONResponse(payload)
        except (ValueError, TypeError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except (BackendError, OSError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=502)

    async def index(_request: Request) -> Response:
        if not INDEX_HTML_PATH.is_file():
            return JSONResponse({"error": "UI static bundle not found"}, status_code=404)
        html = INDEX_HTML_PATH.read_text(encoding="utf-8")
        return HTMLResponse(html, media_type="text/html; charset=utf-8")

    async def favicon_svg(_request: Request) -> Response:
        if not FAVICON_SVG_PATH.is_file():
            return JSONResponse({"error": "Favicon not found"}, status_code=404)
        return Response(
            content=FAVICON_SVG_PATH.read_bytes(),
            media_type="image/svg+xml",
            headers={"Cache-Control": "public, max-age=86400"},
        )

    async def favicon_ico(_request: Request) -> Response:
        if not FAVICON_PNG_PATH.is_file():
            return JSONResponse({"error": "Favicon not found"}, status_code=404)
        return Response(
            content=FAVICON_PNG_PATH.read_bytes(),
            media_type="image/png",
            headers={"Cache-Control": "public, max-age=86400"},
        )

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "nxtflow-ui", "version": __version__, "backend": cfg.backend})

    async def api_status(request: Request) -> Response:
        async def _call() -> dict[str, Any]:
            range_str = _parse_range_param(request, default="5m")
            data = await _run_backend(lambda c: c.get_status_data(range_str=range_str))
            if isinstance(data, dict):
                return {"backend": cfg.backend, **data, "version": __version__}
            return data

        return await _handle_api(_call)

    async def api_summary(request: Request) -> Response:
        async def _call() -> dict[str, Any]:
            range_str = _parse_range_param(request, default="15m")
            site_val = _parse_site_param(request)
            dir_val = _parse_dir_param(request)
            return await _run_backend(
                lambda c: c.get_summary_data(range_str=range_str, dir_val=dir_val, site_val=site_val)
            )

        return await _handle_api(_call)

    async def api_top_sources(request: Request) -> Response:
        async def _call() -> list[dict[str, Any]]:
            range_str = _parse_range_param(request, default="15m")
            site_val = _parse_site_param(request)
            dir_val = _parse_dir_param(request)
            limit = _parse_limit_param(request, default=15, max_val=100)
            exclude_hosts = _parse_exclude_param(request)
            extra = {"exclude_hosts": exclude_hosts} if exclude_hosts else {}
            return await _run_backend(
                lambda c: c.get_top_data(
                    "src_host", n=limit, range_str=range_str, dir_val=dir_val, site_val=site_val, **extra
                )
            )

        return await _handle_api(_call)

    async def api_top_destinations(request: Request) -> Response:
        async def _call() -> list[dict[str, Any]]:
            range_str = _parse_range_param(request, default="15m")
            site_val = _parse_site_param(request)
            dir_val = _parse_dir_param(request)
            limit = _parse_limit_param(request, default=15, max_val=100)
            exclude_hosts = _parse_exclude_param(request)
            extra = {"exclude_hosts": exclude_hosts} if exclude_hosts else {}
            return await _run_backend(
                lambda c: c.get_top_data(
                    "dst_host", n=limit, range_str=range_str, dir_val=dir_val, site_val=site_val, **extra
                )
            )

        return await _handle_api(_call)

    async def api_top_connections(request: Request) -> Response:
        async def _call() -> list[dict[str, Any]]:
            range_str = _parse_range_param(request, default="15m")
            site_val = _parse_site_param(request)
            dir_val = _parse_dir_param(request)
            limit = _parse_limit_param(request, default=25, max_val=100)
            exclude_hosts = _parse_exclude_param(request)
            extra = {"exclude_hosts": exclude_hosts} if exclude_hosts else {}
            return await _run_backend(
                lambda c: c.get_top_connections_data(
                    n=limit, range_str=range_str, dir_val=dir_val, site_val=site_val, **extra
                )
            )

        return await _handle_api(_call)

    async def api_top_ports(request: Request) -> Response:
        async def _call() -> list[dict[str, Any]]:
            range_str = _parse_range_param(request, default="15m")
            site_val = _parse_site_param(request)
            dir_val = _parse_dir_param(request)
            limit = _parse_limit_param(request, default=15, max_val=100)
            exclude_hosts = _parse_exclude_param(request)
            extra = {"exclude_hosts": exclude_hosts} if exclude_hosts else {}
            return await _run_backend(
                lambda c: c.get_top_ports_data(
                    n=limit, range_str=range_str, dir_val=dir_val, site_val=site_val, **extra
                )
            )

        return await _handle_api(_call)

    async def api_host(request: Request) -> Response:
        async def _call() -> dict[str, Any]:
            target = _clean_required_str(request.query_params.get("target"), "target")
            range_str = _parse_range_param(request, default="15m")
            site_val = _parse_site_param(request)
            data = await _run_backend(
                lambda c: c.get_host_data(name=target, range_str=range_str, site_val=site_val)
            )
            if data is None:
                return {
                    "host": target,
                    "flows": 0,
                    "bytes": 0,
                    "direction": {},
                    "sites": {},
                    "top_peers": [],
                    "top_ports": [],
                }
            return data

        return await _handle_api(_call)

    async def api_sessions(request: Request) -> Response:
        async def _call() -> list[dict[str, Any]]:
            target = _clean_required_str(request.query_params.get("target"), "target")
            range_str = _parse_range_param(request, default="15m")
            site_val = _parse_site_param(request)
            limit = _parse_limit_param(request, default=50, max_val=200)
            return await _run_backend(
                lambda c: c.get_sessions_data(
                    name=target, range_str=range_str, site_val=site_val, limit=limit
                )
            )

        return await _handle_api(_call)

    async def api_search(request: Request) -> Response:
        async def _call() -> dict[str, Any]:
            term = _clean_optional_str(request.query_params.get("q"), "q") or ""
            dir_val = _parse_dir_param(request)
            peer_term = _clean_optional_str(request.query_params.get("peer"), "peer")
            range_str = _parse_range_param(request, default="15m")
            site_val = _parse_site_param(request)
            limit = _parse_limit_param(request, default=50, max_val=200)
            exclude_hosts = _parse_exclude_param(request)
            extra = {"exclude_hosts": exclude_hosts} if exclude_hosts else {}
            total, rows = await _run_backend(
                lambda c: c.get_search_data(
                    term=term,
                    range_str=range_str,
                    n=limit,
                    site_val=site_val,
                    dir_val=dir_val,
                    peer_term=peer_term,
                    **extra,
                )
            )
            return {
                "term": term,
                "dir": dir_val,
                "peer": peer_term,
                "total_sampled": total,
                "flows": rows,
            }

        return await _handle_api(_call)

    async def api_directory(request: Request) -> Response:
        async def _call() -> dict[str, str]:
            range_str = _parse_range_param(request, default="15m")
            site_val = _parse_site_param(request)
            limit = _parse_limit_param(request, default=500, max_val=2000)
            return await _run_backend(
                lambda c: c.get_directory_data(range_str=range_str, site_val=site_val, limit=limit)
            )

        return await _handle_api(_call)

    routes = [
        Route("/", index, methods=["GET"]),
        Route("/favicon.svg", favicon_svg, methods=["GET"]),
        Route("/favicon.ico", favicon_ico, methods=["GET"]),
        Route("/healthz", healthz, methods=["GET"]),
        Route("/api/status", api_status, methods=["GET"]),
        Route("/api/summary", api_summary, methods=["GET"]),
        Route("/api/top-sources", api_top_sources, methods=["GET"]),
        Route("/api/top-destinations", api_top_destinations, methods=["GET"]),
        Route("/api/top-connections", api_top_connections, methods=["GET"]),
        Route("/api/top-ports", api_top_ports, methods=["GET"]),
        Route("/api/host", api_host, methods=["GET"]),
        Route("/api/sessions", api_sessions, methods=["GET"]),
        Route("/api/search", api_search, methods=["GET"]),
        Route("/api/directory", api_directory, methods=["GET"]),
    ]
    return Starlette(routes=routes, middleware=[Middleware(_ApiNoStoreMiddleware)])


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
    raw_host = os.environ.get("NXTFLOW_UI_HOST", DEFAULT_UI_HOST).strip()
    if not raw_host or "://" in raw_host or any(ch.isspace() for ch in raw_host):
        env_host = DEFAULT_UI_HOST
    else:
        env_host = raw_host

    raw_port = os.environ.get("NXTFLOW_UI_PORT", "").strip()
    env_port = DEFAULT_UI_PORT
    if raw_port.isascii() and raw_port.isdecimal():
        candidate_port = int(raw_port)
        if 1 <= candidate_port <= 65535:
            env_port = candidate_port

    parser = argparse.ArgumentParser(
        prog="nxtflow-ui",
        description="nxtflow interactive NetFlow/IPFIX/sFlow web dashboard",
    )
    parser.add_argument("--host", default=env_host, help=f"HTTP bind host (default: {DEFAULT_UI_HOST})")
    parser.add_argument(
        "--port",
        type=_valid_port,
        default=env_port,
        help=f"HTTP bind port (default: {DEFAULT_UI_PORT})",
    )
    parser.add_argument(
        "--backend",
        choices=("loki", "victorialogs", "clickhouse"),
        default=None,
        help="Override telemetry storage backend (loki|victorialogs|clickhouse)",
    )
    parser.add_argument("--config", dest="config_file", default=None, help="Path to YAML config file")
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Sequence[str] | None = None) -> None:
    args = parse_args(argv)
    cfg = load_config(config_file=args.config_file, backend=args.backend)
    app = create_app(cfg)
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
