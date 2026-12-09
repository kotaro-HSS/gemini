"""Read-write MCP tools (write_file, edit_file) with ToolAnnotations and sandbox enforcement."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from .config import AppConfig
from .logging_setup import log_audit
from .sandbox import is_binary_file, resolve_safe_path

WRITE_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=True,
    openWorldHint=False,
)

EDIT_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=False,
)


def register_readwrite_tools(mcp: MCPServer, cfg: AppConfig) -> None:
    """Register write_file and edit_file."""

    @mcp.tool(annotations=WRITE_ANNOTATIONS)
    def write_file(path: str, content: str) -> str:
        """Create or overwrite a UTF-8 text file within the sandbox."""
        target = resolve_safe_path(path, cfg.sandbox)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        log_audit("tool_call", tool="write_file", path=str(target), bytes=len(content.encode("utf-8")))
        return f"Wrote {len(content)} characters to {target}"

    @mcp.tool(annotations=EDIT_ANNOTATIONS)
    def edit_file(path: str, old_text: str, new_text: str) -> str:
        """Replace an exact, unique occurrence of old_text with new_text in a sandboxed file."""
        target = resolve_safe_path(path, cfg.sandbox)
        if not target.is_file():
            raise ValueError(f"Not a file: {path}")
        if is_binary_file(target):
            raise ValueError("Binary file editing is not allowed.")

        original = target.read_text(encoding="utf-8")
        count = original.count(old_text)
        if count == 0:
            raise ValueError("old_text not found in file.")
        if count > 1:
            raise ValueError(f"old_text matched {count} times; it must be unique.")

        updated = original.replace(old_text, new_text, 1)
        target.write_text(updated, encoding="utf-8")
        log_audit("tool_call", tool="edit_file", path=str(target))
        return f"Edited {target} successfully."
