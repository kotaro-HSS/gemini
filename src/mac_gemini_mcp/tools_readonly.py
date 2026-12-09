"""Read-only MCP tools with ToolAnnotations and sandbox enforcement."""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from .config import AppConfig
from .logging_setup import log_audit
from .sandbox import SandboxError, is_binary_file, resolve_safe_path, truncate_output

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def register_readonly_tools(mcp: MCPServer, cfg: AppConfig) -> None:
    """Register list_directory, read_file, search_files, and grep."""
    max_chars = cfg.mcp.max_output_chars

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def list_directory(path: str) -> str:
        """List files and subdirectories in a sandboxed directory."""
        target = resolve_safe_path(path, cfg.sandbox)
        if not target.is_dir():
            raise ValueError(f"Not a directory: {path}")
        entries = []
        for entry in sorted(target.iterdir(), key=lambda p: p.name):
            try:
                resolve_safe_path(str(entry), cfg.sandbox)
            except SandboxError:
                continue
            kind = "dir" if entry.is_dir() else "file"
            entries.append(f"[{kind}] {entry.name}")
        log_audit("tool_call", tool="list_directory", path=str(target))
        return truncate_output("\n".join(entries) if entries else "(empty)", max_chars)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def read_file(path: str, start_line: int = 1, end_line: int | None = None) -> str:
        """Read a UTF-8 text file within the sandbox, optionally specifying 1-based line range."""
        target = resolve_safe_path(path, cfg.sandbox)
        if not target.is_file():
            raise ValueError(f"Not a file: {path}")
        size = target.stat().st_size
        if size > cfg.sandbox.max_read_bytes:
            raise ValueError(f"File too large ({size} bytes > {cfg.sandbox.max_read_bytes} limit)")
        if is_binary_file(target):
            raise ValueError("Binary file reading is not allowed.")

        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        s = max(1, start_line) - 1
        e = len(lines) if end_line is None else min(len(lines), end_line)
        selected = [f"{idx + 1}: {lines[idx]}" for idx in range(s, e)]
        log_audit("tool_call", tool="read_file", path=str(target), start_line=start_line, end_line=end_line)
        return truncate_output("\n".join(selected), max_chars)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def search_files(directory: str, pattern: str = "*", max_results: int = 100) -> str:
        """Search for files matching a glob pattern inside a sandboxed directory."""
        root = resolve_safe_path(directory, cfg.sandbox)
        if not root.is_dir():
            raise ValueError(f"Not a directory: {directory}")
        matches: list[str] = []
        for dirpath, dirnames, filenames in os.walk(root):
            # Prune denied directories
            kept_dirs = []
            for d in dirnames:
                try:
                    resolve_safe_path(os.path.join(dirpath, d), cfg.sandbox)
                    kept_dirs.append(d)
                except SandboxError:
                    continue
            dirnames[:] = kept_dirs

            for fname in filenames:
                if fnmatch.fnmatch(fname, pattern):
                    full = os.path.join(dirpath, fname)
                    try:
                        resolve_safe_path(full, cfg.sandbox)
                        matches.append(full)
                        if len(matches) >= max_results:
                            break
                    except SandboxError:
                        continue
            if len(matches) >= max_results:
                break
        log_audit("tool_call", tool="search_files", directory=str(root), pattern=pattern, count=len(matches))
        return truncate_output("\n".join(matches) if matches else "(no matches)", max_chars)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def grep(directory: str, regex: str, max_results: int = 100) -> str:
        """Search for a regular expression in text files inside a sandboxed directory."""
        root = resolve_safe_path(directory, cfg.sandbox)
        if not root.is_dir():
            raise ValueError(f"Not a directory: {directory}")
        compiled = re.compile(regex)
        results: list[str] = []
        for dirpath, dirnames, filenames in os.walk(root):
            kept_dirs = []
            for d in dirnames:
                try:
                    resolve_safe_path(os.path.join(dirpath, d), cfg.sandbox)
                    kept_dirs.append(d)
                except SandboxError:
                    continue
            dirnames[:] = kept_dirs

            for fname in filenames:
                full = Path(dirpath) / fname
                try:
                    safe_p = resolve_safe_path(str(full), cfg.sandbox)
                    if safe_p.stat().st_size > cfg.sandbox.max_read_bytes or is_binary_file(safe_p):
                        continue
                    for lineno, line in enumerate(safe_p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                        if compiled.search(line):
                            results.append(f"{safe_p}:{lineno}: {line}")
                            if len(results) >= max_results:
                                break
                except (SandboxError, OSError):
                    continue
                if len(results) >= max_results:
                    break
            if len(results) >= max_results:
                break
        log_audit("tool_call", tool="grep", directory=str(root), count=len(results))
        return truncate_output("\n".join(results) if results else "(no matches)", max_chars)
