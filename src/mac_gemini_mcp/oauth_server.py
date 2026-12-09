"""OAuth 2.1 Authorization Server endpoints (RFC 9728, 8414, 7591, 7636, 8707)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import logging
import secrets
import time
from urllib.parse import urlencode, urlparse

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

from .config import AppConfig
from .logging_setup import log_audit
from .oauth_store import OAuthStore

logger = logging.getLogger("mac_gemini_mcp.oauth")
_ph = PasswordHasher()


def is_redirect_uri_allowed(uri: str, allowed_list: list[str]) -> bool:
    """
    Validate redirect_uri against allowlist.
    - Empty allowlist -> deny all.
    - Exact match, OR exact HTTPS hostname match (no wildcards).
    """
    if not allowed_list or not uri:
        return False
    parsed = urlparse(uri)
    if not parsed.scheme or not parsed.netloc:
        return False

    for allowed in allowed_list:
        if "*" in allowed:
            continue
        if uri == allowed:
            return True
        ap = urlparse(allowed)
        if parsed.scheme == "https" and ap.scheme == "https":
            if parsed.hostname and ap.hostname and parsed.hostname.lower() == ap.hostname.lower():
                if (parsed.port or 443) == (ap.port or 443):
                    return True
    return False


def verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    """Verify PKCE S256 code_verifier against code_challenge."""
    if not code_verifier or len(code_verifier) < 43 or len(code_verifier) > 128:
        return False
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(computed, code_challenge)


def _security_headers() -> dict[str, str]:
    return {
        "Content-Security-Policy": (
            "default-src 'none'; "
            "script-src 'unsafe-inline'; "
            "style-src 'unsafe-inline'; "
            "connect-src 'self'; "
            "form-action 'none'; "
            "frame-ancestors 'none'"
        ),
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }


def create_oauth_routes(cfg: AppConfig, store: OAuthStore) -> list[Route]:
    """Create Starlette routes for OAuth 2.1 metadata, DCR, authorize, and token."""
    base = cfg.server.base_url

    async def protected_resource_metadata(request: Request) -> JSONResponse:
        return JSONResponse({
            "resource": f"{base}/mcp",
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
        })

    async def authorization_server_metadata(request: Request) -> JSONResponse:
        return JSONResponse({
            "issuer": base,
            "authorization_endpoint": f"{base}/oauth/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "registration_endpoint": f"{base}/oauth/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
        })

    async def register_client(request: Request) -> JSONResponse:
        if store.count_clients() >= cfg.auth.max_registered_clients:
            return JSONResponse({"error": "too_many_clients"}, status_code=400)
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        redirect_uris = body.get("redirect_uris", [])
        if not isinstance(redirect_uris, list) or not redirect_uris:
            return JSONResponse({"error": "invalid_redirect_uri"}, status_code=400)

        for uri in redirect_uris:
            if not isinstance(uri, str) or not is_redirect_uri_allowed(uri, cfg.auth.allowed_redirect_uris):
                logger.warning("Rejected DCR redirect_uri", extra={"extra_data": {"redirect_uri": uri}})
                log_audit("dcr_rejected", redirect_uri=uri)
                return JSONResponse({"error": "invalid_redirect_uri"}, status_code=400)

        auth_method = body.get("token_endpoint_auth_method", "none")
        if auth_method != "none":
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)

        client_id = f"client_{secrets.token_urlsafe(16)}"
        client_name = str(body.get("client_name", "MCP Client"))[:100]
        store.register_client(client_id, client_name, redirect_uris, auth_method)
        log_audit("dcr_registered", client_id=client_id, client_name=client_name)

        return JSONResponse(
            {
                "client_id": client_id,
                "client_name": client_name,
                "redirect_uris": redirect_uris,
                "token_endpoint_auth_method": "none",
            },
            status_code=201,
        )

    async def authorize_get(request: Request) -> HTMLResponse | JSONResponse:
        params = request.query_params
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        response_type = params.get("response_type", "")
        code_challenge = params.get("code_challenge", "")
        code_challenge_method = params.get("code_challenge_method", "")
        state = params.get("state", "")
        resource = params.get("resource", "")

        if response_type != "code":
            return JSONResponse({"error": "unsupported_response_type"}, status_code=400)
        if code_challenge_method != "S256" or not code_challenge:
            return JSONResponse({"error": "invalid_request", "error_description": "PKCE S256 required"}, status_code=400)

        if not is_redirect_uri_allowed(redirect_uri, cfg.auth.allowed_redirect_uris):
            logger.warning("Rejected authorize redirect_uri", extra={"extra_data": {"redirect_uri": redirect_uri}})
            log_audit("authorize_rejected_redirect_uri", redirect_uri=redirect_uri, client_id=client_id)
            return JSONResponse({"error": "invalid_redirect_uri"}, status_code=400)

        client = store.get_client(client_id)
        if not client or redirect_uri not in client["redirect_uris"]:
            return JSONResponse({"error": "invalid_client"}, status_code=400)

        page = f"""<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MCP Authorization</title>
<style>
  body {{ font-family: -apple-system, sans-serif; max-width: 420px; margin: 60px auto; padding: 0 16px; }}
  input, button {{ width: 100%; padding: 10px; margin-top: 8px; box-sizing: border-box; font-size: 16px; }}
  #err {{ color: #c00; margin-top: 8px; }}
</style>
</head>
<body>
  <h2>Mac MCP サーバー認可</h2>
  <p>クライアント: <strong>{html.escape(client['client_name'])}</strong></p>
  <input id="pass" type="password" placeholder="合言葉を入力" autocomplete="off" />
  <button id="btn" type="button">許可する</button>
  <div id="err"></div>
<script>
document.getElementById('btn').addEventListener('click', async () => {{
  const errEl = document.getElementById('err');
  errEl.textContent = '';
  const res = await fetch('/oauth/authorize/verify', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify({{
      passphrase: document.getElementById('pass').value,
      client_id: {html.escape(client_id)!r},
      redirect_uri: {html.escape(redirect_uri)!r},
      code_challenge: {html.escape(code_challenge)!r},
      state: {html.escape(state)!r},
      resource: {html.escape(resource)!r}
    }})
  }});
  const data = await res.json();
  if (res.ok && data.redirect_to) {{
    location.assign(data.redirect_to);
  }} else {{
    errEl.textContent = data.error_description || data.error || '認証に失敗しました';
  }}
}});
</script>
</body>
</html>"""
        return HTMLResponse(page, headers=_security_headers())

    async def authorize_verify(request: Request) -> JSONResponse:
        client_ip = request.client.host if request.client else "unknown"
        locked, rem = store.check_rate_limit(client_ip)
        if locked:
            log_audit("authorize_locked_out", ip=client_ip, remaining_seconds=rem)
            return JSONResponse(
                {"error": "access_denied", "error_description": f"Locked out. Retry in {rem}s."},
                status_code=429,
                headers=_security_headers(),
            )

        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid_request"}, status_code=400, headers=_security_headers())

        passphrase = str(body.get("passphrase", ""))
        client_id = str(body.get("client_id", ""))
        redirect_uri = str(body.get("redirect_uri", ""))
        code_challenge = str(body.get("code_challenge", ""))
        state = str(body.get("state", ""))
        resource = str(body.get("resource", "")) or None

        if not cfg.auth.passphrase_hash:
            return JSONResponse(
                {"error": "server_error", "error_description": "Passphrase not configured"},
                status_code=500,
                headers=_security_headers(),
            )

        try:
            _ph.verify(cfg.auth.passphrase_hash, passphrase)
        except VerifyMismatchError:
            now_locked = store.record_failed_attempt(
                client_ip, cfg.auth.max_passphrase_attempts, cfg.auth.lockout_seconds
            )
            log_audit("authorize_failed_passphrase", ip=client_ip, client_id=client_id, locked=now_locked)
            return JSONResponse(
                {"error": "access_denied", "error_description": "合言葉が正しくありません"},
                status_code=403,
                headers=_security_headers(),
            )

        store.reset_rate_limit(client_ip)

        if not is_redirect_uri_allowed(redirect_uri, cfg.auth.allowed_redirect_uris):
            return JSONResponse({"error": "invalid_redirect_uri"}, status_code=400, headers=_security_headers())
        client = store.get_client(client_id)
        if not client or redirect_uri not in client["redirect_uris"]:
            return JSONResponse({"error": "invalid_client"}, status_code=400, headers=_security_headers())

        code = secrets.token_urlsafe(32)
        store.save_auth_code(
            code=code,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            resource=resource,
            ttl_seconds=cfg.auth.auth_code_ttl_seconds,
        )
        log_audit("authorize_success", ip=client_ip, client_id=client_id)

        q = {"code": code}
        if state:
            q["state"] = state
        sep = "&" if "?" in redirect_uri else "?"
        redirect_to = f"{redirect_uri}{sep}{urlencode(q)}"
        return JSONResponse({"redirect_to": redirect_to}, headers=_security_headers())

    async def token_endpoint(request: Request) -> JSONResponse:
        form = await request.form()
        grant_type = str(form.get("grant_type", ""))
        client_id = str(form.get("client_id", ""))
        expected_resource = f"{base}/mcp"

        if grant_type == "authorization_code":
            code = str(form.get("code", ""))
            redirect_uri = str(form.get("redirect_uri", ""))
            code_verifier = str(form.get("code_verifier", ""))
            resource = str(form.get("resource", "")) or None

            if resource and resource != expected_resource:
                return JSONResponse({"error": "invalid_target"}, status_code=400)

            row = store.consume_auth_code(code)
            if not row:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if row["expires_at"] < int(time.time()):
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if row["client_id"] != client_id or row["redirect_uri"] != redirect_uri:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if not verify_pkce_s256(code_verifier, row["code_challenge"]):
                return JSONResponse({"error": "invalid_grant"}, status_code=400)

            access_token = secrets.token_urlsafe(32)
            refresh_token = secrets.token_urlsafe(32)
            family_id = secrets.token_urlsafe(16)
            store.save_tokens(
                access_token=access_token,
                refresh_token=refresh_token,
                client_id=client_id,
                family_id=family_id,
                resource=resource or row["resource"] or expected_resource,
                access_ttl=cfg.auth.access_token_ttl_seconds,
                refresh_ttl=cfg.auth.refresh_token_ttl_seconds,
            )
            log_audit("token_issued", client_id=client_id, grant_type="authorization_code")
            return JSONResponse({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": cfg.auth.access_token_ttl_seconds,
                "refresh_token": refresh_token,
            })

        if grant_type == "refresh_token":
            refresh_token = str(form.get("refresh_token", ""))
            status, row = store.rotate_refresh_token(refresh_token)
            if status == "reused" and row:
                log_audit("refresh_token_reuse_detected", client_id=row["client_id"])
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if status != "ok" or not row:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if client_id and row["client_id"] != client_id:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)

            new_access = secrets.token_urlsafe(32)
            new_refresh = secrets.token_urlsafe(32)
            store.save_tokens(
                access_token=new_access,
                refresh_token=new_refresh,
                client_id=row["client_id"],
                family_id=row["family_id"],
                resource=row["resource"],
                access_ttl=cfg.auth.access_token_ttl_seconds,
                refresh_ttl=cfg.auth.refresh_token_ttl_seconds,
            )
            log_audit("token_refreshed", client_id=row["client_id"])
            return JSONResponse({
                "access_token": new_access,
                "token_type": "Bearer",
                "expires_in": cfg.auth.access_token_ttl_seconds,
                "refresh_token": new_refresh,
            })

        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    return [
        Route("/.well-known/oauth-protected-resource", protected_resource_metadata, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server", authorization_server_metadata, methods=["GET"]),
        Route("/oauth/register", register_client, methods=["POST"]),
        Route("/oauth/authorize", authorize_get, methods=["GET"]),
        Route("/oauth/authorize/verify", authorize_verify, methods=["POST"]),
        Route("/oauth/token", token_endpoint, methods=["POST"]),
    ]
