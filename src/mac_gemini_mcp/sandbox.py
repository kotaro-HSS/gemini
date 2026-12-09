"""Filesystem sandbox: realpath resolution, root containment, and deny-list checks."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path

from .config import SandboxConfig

DEFAULT_DENY_PATTERNS = [
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "id_ecdsa",
    "id_ecdsa.*",
]

DEFAULT_DENY_SEGMENTS = frozenset({
    ".ssh",
    ".aws",
    ".gnupg",
    "Keychains",
})

DEFAULT_DENY_SUBPATHS = [
    ".git/config",
    "Library/Keychains",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Firefox",
    "Library/Safari",
]


class SandboxError(PermissionError):
    """Raised when a path violates sandbox rules."""


def resolve_safe_path(raw_path: str, cfg: SandboxConfig) -> Path:
    """
    Resolve raw_path with realpath and verify it is inside allowed_roots
    and does not match any deny-list rules.
    """
    if not cfg.allowed_roots:
        raise SandboxError("No allowed_roots configured; all filesystem access is denied.")

    resolved = Path(os.path.realpath(raw_path))

    allowed = False
    for root_str in cfg.allowed_roots:
        root = Path(os.path.realpath(root_str))
        try:
            resolved.relative_to(root)
            allowed = True
            break
        except ValueError:
            continue

    if not allowed:
        raise SandboxError(f"Path '{raw_path}' is outside allowed_roots.")

    # Check segment-level denies
    for part in resolved.parts:
        if part in DEFAULT_DENY_SEGMENTS:
            raise SandboxError(f"Access denied to protected directory: {part}")

    # Check subpath denies
    resolved_posix = resolved.as_posix()
    for sub in DEFAULT_DENY_SUBPATHS:
        if f"/{sub}" in resolved_posix or resolved_posix.endswith(sub):
            raise SandboxError(f"Access denied to protected path: {sub}")

    # Check filename/glob denies
    name = resolved.name
    for pat in DEFAULT_DENY_PATTERNS + cfg.extra_deny_patterns:
        if fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(resolved_posix, pat):
            raise SandboxError(f"Access denied by deny pattern: {pat}")

    return resolved


def is_binary_file(path: Path, sample_size: int = 8192) -> bool:
    """Heuristically check if a file is binary (contains null bytes)."""
    with path.open("rb") as f:
        chunk = f.read(sample_size)
    return b"\x00" in chunk


def truncate_output(text: str, max_chars: int) -> str:
    """Truncate output if it exceeds max_chars and append an explicit notice."""
    if len(text) <= max_chars:
        return text
    notice = f"\n\n[TRUNCATED: output exceeded {max_chars} characters]"
    return text[: max(0, max_chars - len(notice))] + notice
