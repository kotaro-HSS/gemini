"""Unit tests for shell execution tool (run_command)."""

import os
from pathlib import Path
import pytest
from mcp.server.mcpserver import MCPServer

from mac_gemini_mcp.config import AppConfig, McpConfig, SandboxConfig, ShellConfig
from mac_gemini_mcp.tools_shell import register_shell_tools


def _setup_shell(tmp_path: Path, **shell_kwargs):
    cfg = AppConfig(
        mcp=McpConfig(mode="shell"),
        sandbox=SandboxConfig(allowed_roots=[str(tmp_path)]),
        shell=ShellConfig(enabled=True, **shell_kwargs),
    )
    mcp = MCPServer("test")
    register_shell_tools(mcp, cfg)
    return mcp


@pytest.mark.asyncio
async def test_run_command_allowed(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hi")
    mcp = _setup_shell(tmp_path, allowed_commands=["ls", "pwd"])
    res = await mcp.call_tool("run_command", {"command": "ls"})
    assert "a.txt" in str(res)


@pytest.mark.asyncio
async def test_run_command_blocks_unlisted(tmp_path: Path):
    mcp = _setup_shell(tmp_path, allowed_commands=["ls"])
    with pytest.raises(Exception):
        await mcp.call_tool("run_command", {"command": "whoami"})


@pytest.mark.asyncio
async def test_run_command_blocks_outside_cwd(tmp_path: Path):
    mcp = _setup_shell(tmp_path, allowed_commands=["pwd"])
    with pytest.raises(Exception):
        await mcp.call_tool("run_command", {"command": "pwd", "cwd": "/tmp"})


@pytest.mark.asyncio
async def test_run_command_does_not_inherit_env(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SECRET_API_KEY", "super_secret_123")
    mcp = _setup_shell(tmp_path, allowed_commands=["env"])
    res = await mcp.call_tool("run_command", {"command": "env"})
    assert "super_secret_123" not in str(res)
