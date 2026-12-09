"""Integration test simulating full OAuth 2.1 + MCP Streamable HTTP client flow."""

import base64
import hashlib
from pathlib import Path

from argon2 import PasswordHasher
from starlette.testclient import TestClient

from mac_gemini_mcp.app import create_app
from mac_gemini_mcp.config import AppConfig, AuthConfig, SandboxConfig, ServerConfig


def test_full_oauth_and_mcp_flow(tmp_path: Path):
    ph = PasswordHasher()
    pass_hash = ph.hash("correct-horse-battery")

    sandbox_dir = tmp_path / "workspace"
    sandbox_dir.mkdir()
    (sandbox_dir / "note.txt").write_text("hello mcp")

    cfg = AppConfig(
        server=ServerConfig(
            host="127.0.0.1",
            port=8443,
            allowed_hosts=["testserver", "127.0.0.1:8443"],
            base_url="https://testserver",
        ),
        auth=AuthConfig(
            passphrase_hash=pass_hash,
            allowed_redirect_uris=["https://gemini.google.com/cb"],
            db_path=str(tmp_path / "oauth.db"),
        ),
        sandbox=SandboxConfig(allowed_roots=[str(sandbox_dir)]),
    )

    app = create_app(cfg)
    with TestClient(app) as client:
        # 1. Unauthenticated /mcp -> 401 with WWW-Authenticate
        r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert r.status_code == 401
        assert "WWW-Authenticate" in r.headers

        # 2. Metadata discovery
        prm = client.get("/.well-known/oauth-protected-resource").json()
        assert prm["resource"] == "https://testserver/mcp"
        asm = client.get("/.well-known/oauth-authorization-server").json()
        assert asm["registration_endpoint"] == "https://testserver/oauth/register"

        # 3. DCR
        dcr = client.post(
            "/oauth/register",
            json={"client_name": "Gemini", "redirect_uris": ["https://gemini.google.com/cb"]},
        )
        assert dcr.status_code == 201
        client_id = dcr.json()["client_id"]

        # 4. Authorize GET (check CSP)
        verifier = "v" * 43
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        auth_page = client.get(
            "/oauth/authorize",
            params={
                "client_id": client_id,
                "redirect_uri": "https://gemini.google.com/cb",
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "xyz",
            },
        )
        assert auth_page.status_code == 200
        assert "form-action 'none'" in auth_page.headers["Content-Security-Policy"]

        # 5. Authorize verify (wrong passphrase -> 403, right -> 200)
        bad = client.post(
            "/oauth/authorize/verify",
            json={
                "passphrase": "wrong",
                "client_id": client_id,
                "redirect_uri": "https://gemini.google.com/cb",
                "code_challenge": challenge,
                "state": "xyz",
            },
        )
        assert bad.status_code == 403

        ok = client.post(
            "/oauth/authorize/verify",
            json={
                "passphrase": "correct-horse-battery",
                "client_id": client_id,
                "redirect_uri": "https://gemini.google.com/cb",
                "code_challenge": challenge,
                "state": "xyz",
            },
        )
        assert ok.status_code == 200
        redirect_to = ok.json()["redirect_to"]
        code = redirect_to.split("code=")[1].split("&")[0]

        # 6. Token exchange
        tok = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": code,
                "redirect_uri": "https://gemini.google.com/cb",
                "code_verifier": verifier,
            },
        )
        assert tok.status_code == 200
        access_token = tok.json()["access_token"]
        refresh_token = tok.json()["refresh_token"]

        # 7. Call /mcp with Bearer token
        mcp_res = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json, text/event-stream",
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert mcp_res.status_code == 200

        # 8. Refresh token
        ref = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": refresh_token,
            },
        )
        assert ref.status_code == 200
        assert ref.json()["access_token"] != access_token
