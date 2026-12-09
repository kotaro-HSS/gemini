"""Shell execution MCP tool (run_command) with allowlist, sandbox cwd, and minimal env."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from .config import AppConfig
from .logging_setup import log_audit
from .sandbox import SandboxError, resolve_safe_path, truncate_output

SHELL_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=True,
)


def register_shell_tools(mcp: MCPServer, cfg: AppConfig) -> None:
    """Register run_command when mcp.mode == 'shell' and shell.enabled is True."""
    max_chars = cfg.mcp.max_output_chars

    @mcp.tool(annotations=SHELL_ANNOTATIONS)
    def run_command(command: str, args: list[str] | None = None, cwd: str | None = None) -> str:
        """Execute a command without a shell inside the sandboxed working directory."""
        if not cfg.shell.allow_all:
            if "/" in command or command not in cfg.shell.allowed_commands:
                log_audit("shell_denied", command=command)
                raise PermissionError(f"Command '{command}' is not in allowed_commands.")

        if cwd is not None:
            work_dir = resolve_safe_path(cwd, cfg.sandbox)
            if not work_dir.is_dir():
                raise ValueError(f"Working directory is not a directory: {cwd}")
        else:
            if not cfg.sandbox.allowed_roots:
                raise SandboxError("No allowed_roots configured for working directory.")
            work_dir = Path(os.path.realpath(cfg.sandbox.allowed_roots[0]))

        cmd_list = [command, *(args or [])]
        minimal_env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin",
            "LANG": "en_US.UTF-8",
            "LC_ALL": "en_US.UTF-8",
        }

        try:
            proc = subprocess.run(
                cmd_list,
                cwd=str(work_dir),
                env=minimal_env,
                shell=False,
                capture_output=True,
                text=True,
                timeout=cfg.shell.timeout_seconds,
            )
            log_audit("shell_exec", command=command, args=args or [], returncode=proc.returncode)
            combined = f"exit_code: {proc.returncode}\n--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}"
            return truncate_output(combined, max_chars)
        except subprocess.TimeoutExpired:
            log_audit("shell_timeout", command=command, args=args or [], timeout=cfg.shell.timeout_seconds)
            raise TimeoutError(f"Command timed out after {cfg.shell.timeout_seconds}s")
