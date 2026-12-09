"""Unit tests for filesystem sandbox."""

from pathlib import Path
import pytest

from mac_gemini_mcp.config import SandboxConfig
from mac_gemini_mcp.sandbox import SandboxError, is_binary_file, resolve_safe_path, truncate_output


def test_sandbox_allows_inside_root(tmp_path: Path):
    f = tmp_path / "hello.txt"
    f.write_text("hi")
    cfg = SandboxConfig(allowed_roots=[str(tmp_path)])
    assert resolve_safe_path(str(f), cfg) == f.resolve()


def test_sandbox_blocks_dotdot_escape(tmp_path: Path):
    cfg = SandboxConfig(allowed_roots=[str(tmp_path)])
    with pytest.raises(SandboxError):
        resolve_safe_path(str(tmp_path / ".." / "etc" / "passwd"), cfg)


def test_sandbox_blocks_symlink_escape(tmp_path: Path):
    outside = tmp_path / "outside.txt"
    outside.write_text("secret")
    root = tmp_path / "root"
    root.mkdir()
    link = root / "escape.txt"
    link.symlink_to(outside)

    cfg = SandboxConfig(allowed_roots=[str(root)])
    with pytest.raises(SandboxError):
        resolve_safe_path(str(link), cfg)


@pytest.mark.parametrize("name", [".env", ".env.local", "server.pem", "priv.key", "id_rsa"])
def test_sandbox_blocks_deny_patterns(tmp_path: Path, name: str):
    f = tmp_path / name
    f.write_text("secret")
    cfg = SandboxConfig(allowed_roots=[str(tmp_path)])
    with pytest.raises(SandboxError):
        resolve_safe_path(str(f), cfg)


def test_sandbox_blocks_ssh_dir(tmp_path: Path):
    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()
    f = ssh_dir / "config"
    f.write_text("Host *")
    cfg = SandboxConfig(allowed_roots=[str(tmp_path)])
    with pytest.raises(SandboxError):
        resolve_safe_path(str(f), cfg)


def test_binary_detection(tmp_path: Path):
    b = tmp_path / "bin.dat"
    b.write_bytes(b"\x00\x01\x02")
    assert is_binary_file(b) is True


def test_truncate_output():
    res = truncate_output("a" * 100, 50)
    assert len(res) <= 50 or "[TRUNCATED:" in res
    assert "[TRUNCATED:" in res
