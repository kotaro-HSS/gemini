"""Starlette application assembling Host/Origin checks, OAuth 2.1, and MCP Streamable HTTP."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

from .config import AppConfig
from .oauth_server import create_oauth_routes
from .oauth_store import OAuthStore
from .tools_readonly import register_readonly_tools
from .tools_readwrite import register_readwrite_tools
from .tools_shell import register_shell_tools

logger = logging.getLogger("mac_gemini_mcp.app")


class HostOriginMiddleware(BaseHTTPMiddleware):
    """Reject requests with disallowed Host or Origin headers (DNS rebinding protection)."""

    def __init__(self, app: ASGIApp, allowed_hosts: list[str], allowed_origins: list[str]) -> None:
        super().__init__(app)
        self.allowed_hosts = {h.lower() for h in allowed_hosts}
        self.allowed_origins = {o.lower() for o in allowed_origins}

    async def dispatch(self, request: Request, call_next) -> Response:
        host = request.headers.get("host", "").lower()
        if self.allowed_hosts and host not in self.allowed_hosts:
            logger.warning("Rejected Host header", extra={"extra_data": {"host": host}})
            return JSONResponse({"error": "invalid_host"}, status_code=403)

        origin = request.headers.get("origin")
        if origin is not None:
            if not self.allowed_origins or origin.lower() not in self.allowed_origins:
                logger.warning("Rejected Origin header", extra={"extra_data": {"origin": origin}})
                return JSONResponse({"error": "invalid_origin"}, status_code=403)

        return await call_next(request)


class BearerAuthMiddleware(BaseHTTPMiddleware):
    """Require valid Bearer token for /mcp requests."""

    def __init__(self, app: ASGIApp, store: OAuthStore, base_url: str) -> None:
        super().__init__(app)
        self.store = store
        self.resource_metadata_url = f"{base_url}/.well-known/oauth-protected-resource"
        self.expected_resource = f"{base_url}/mcp"

    async def dispatch(self, request: Request, call_next) -> Response:
        if not request.url.path.startswith("/mcp"):
            return await call_next(request)

        auth_header = request.headers.get("authorization", "")
        if not auth_header.startswith("Bearer "):
            return JSONResponse(
                {"error": "unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": f'Bearer resource_metadata="{self.resource_metadata_url}"'},
            )

        token = auth_header[7:].strip()
        row = self.store.verify_access_token(token)
        if not row:
            return JSONResponse(
                {"error": "invalid_token"},
                status_code=401,
                headers={"WWW-Authenticate": f'Bearer error="invalid_token", resource_metadata="{self.resource_metadata_url}"'},
            )

        if row.get("resource") and row["resource"] != self.expected_resource:
            return JSONResponse(
                {"error": "invalid_token"},
                status_code=401,
                headers={"WWW-Authenticate": f'Bearer error="invalid_token", resource_metadata="{self.resource_metadata_url}"'},
            )

        return await call_next(request)


def create_app(cfg: AppConfig) -> Starlette:
    """Create the combined Starlette ASGI application."""
    store = OAuthStore(cfg.auth.db_path)
    mcp = MCPServer("mac-gemini-mcp")
    register_readonly_tools(mcp, cfg)
    if cfg.mcp.mode in ("read_write", "shell"):
        register_readwrite_tools(mcp, cfg)
    if cfg.mcp.mode == "shell" and cfg.shell.enabled:
        register_shell_tools(mcp, cfg)

    mcp_http_app = mcp.streamable_http_app(
        stateless_http=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    @asynccontextmanager
    async def lifespan(app: Starlette):
        async with mcp.session_manager.run():
            yield

    routes = create_oauth_routes(cfg, store)
    app = Starlette(routes=routes, lifespan=lifespan)
    app.mount("/", mcp_http_app)

    app.add_middleware(BearerAuthMiddleware, store=store, base_url=cfg.server.base_url)
    app.add_middleware(
        HostOriginMiddleware,
        allowed_hosts=cfg.server.allowed_hosts,
        allowed_origins=cfg.server.allowed_origins,
    )
    return app
