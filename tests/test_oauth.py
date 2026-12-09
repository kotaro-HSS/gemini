"""Unit tests for OAuth 2.1 validation, PKCE, auth codes, and token rotation."""

import base64
import hashlib
from pathlib import Path

from mac_gemini_mcp.oauth_server import is_redirect_uri_allowed, verify_pkce_s256
from mac_gemini_mcp.oauth_store import OAuthStore


def test_redirect_uri_empty_denies_all():
    assert is_redirect_uri_allowed("https://gemini.google.com/cb", []) is False


def test_redirect_uri_exact_and_https_hostname():
    allowed = ["https://gemini.google.com/oauth/callback"]
    assert is_redirect_uri_allowed("https://gemini.google.com/oauth/callback", allowed) is True
    assert is_redirect_uri_allowed("https://gemini.google.com/other", allowed) is True
    assert is_redirect_uri_allowed("http://gemini.google.com/oauth/callback", allowed) is False
    assert is_redirect_uri_allowed("https://evil.com/oauth/callback", allowed) is False


def test_redirect_uri_rejects_wildcard():
    assert is_redirect_uri_allowed("https://a.example.com/cb", ["https://*.example.com/cb"]) is False


def test_pkce_s256():
    verifier = "a" * 43
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    assert verify_pkce_s256(verifier, challenge) is True
    assert verify_pkce_s256("b" * 43, challenge) is False


def test_auth_code_single_use(tmp_path: Path):
    store = OAuthStore(tmp_path / "oauth.db")
    store.save_auth_code("code123", "c1", "https://ex.com/cb", "chal", "https://srv/mcp", 60)
    first = store.consume_auth_code("code123")
    assert first is not None
    second = store.consume_auth_code("code123")
    assert second is None


def test_refresh_token_rotation_and_reuse_detection(tmp_path: Path):
    store = OAuthStore(tmp_path / "oauth.db")
    store.save_tokens("at1", "rt1", "c1", "fam1", "https://srv/mcp", 1800, 3600)
    assert store.verify_access_token("at1") is not None

    status, row = store.rotate_refresh_token("rt1")
    assert status == "ok" and row is not None

    # Reuse rt1 -> revokes all tokens for c1
    status2, _ = store.rotate_refresh_token("rt1")
    assert status2 == "reused"
    assert store.verify_access_token("at1") is None
