"""Unit tests for read_write tools (write_file, edit_file) and mode gating."""

from pathlib import Path
import pytest
from mcp.server.mcpserver import MCPServer

from mac_gemini_mcp.config import AppConfig, McpConfig, SandboxConfig
from mac_gemini_mcp.sandbox import SandboxError
from mac_gemini_mcp.tools_readwrite import register_readwrite_tools


def _setup_mcp(tmp_path: Path):
    cfg = AppConfig(
        mcp=McpConfig(mode="read_write"),
        sandbox=SandboxConfig(allowed_roots=[str(tmp_path)]),
    )
    mcp = MCPServer("test")
    register_readwrite_tools(mcp, cfg)
    return mcp, cfg


@pytest.mark.asyncio
async def test_write_and_edit_file(tmp_path: Path):
    mcp, _ = _setup_mcp(tmp_path)
    target = tmp_path / "sub" / "doc.txt"

    await mcp.call_tool("write_file", {"path": str(target), "content": "hello world\nsecond line\n"})
    assert target.read_text() == "hello world\nsecond line\n"

    await mcp.call_tool("edit_file", {"path": str(target), "old_text": "hello", "new_text": "hi"})
    assert target.read_text() == "hi world\nsecond line\n"


@pytest.mark.asyncio
async def test_edit_file_requires_unique_match(tmp_path: Path):
    mcp, _ = _setup_mcp(tmp_path)
    target = tmp_path / "dup.txt"
    target.write_text("foo\nfoo\n")

    with pytest.raises(Exception):
        await mcp.call_tool("edit_file", {"path": str(target), "old_text": "foo", "new_text": "bar"})

    with pytest.raises(Exception):
        await mcp.call_tool("edit_file", {"path": str(target), "old_text": "missing", "new_text": "bar"})


@pytest.mark.asyncio
async def test_write_file_blocks_outside_sandbox(tmp_path: Path):
    mcp, _ = _setup_mcp(tmp_path)
    with pytest.raises(Exception):
        await mcp.call_tool("write_file", {"path": str(tmp_path / ".." / "evil.txt"), "content": "x"})
