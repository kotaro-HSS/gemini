"""CLI entrypoint for mac-gemini-mcp (serve, set-passphrase)."""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from argon2 import PasswordHasher

from .config import load_config
from .logging_setup import setup_logging


def cmd_set_passphrase(config_path: str) -> int:
    """Hash a passphrase with Argon2id and update config.toml (or print it)."""
    p1 = getpass.getpass("Enter new passphrase: ")
    if len(p1) < 8:
        print("Error: Passphrase must be at least 8 characters.", file=sys.stderr)
        return 1
    p2 = getpass.getpass("Confirm passphrase: ")
    if p1 != p2:
        print("Error: Passphrases do not match.", file=sys.stderr)
        return 1

    ph = PasswordHasher()
    hashed = ph.hash(p1)

    cfg_file = Path(config_path)
    if cfg_file.exists():
        text = cfg_file.read_text(encoding="utf-8")
        lines = text.splitlines()
        updated = False
        new_lines = []
        for line in lines:
            if line.strip().startswith("passphrase_hash"):
                new_lines.append(f'passphrase_hash = "{hashed}"')
                updated = True
            else:
                new_lines.append(line)
        if updated:
            cfg_file.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
            print(f"Updated passphrase_hash in {cfg_file}")
            return 0

    print("Add the following line under [auth] in your config.toml:")
    print(f'passphrase_hash = "{hashed}"')
    return 0


def cmd_serve(config_path: str) -> int:
    """Start the HTTP + MCP server."""
    import uvicorn

    from .app import create_app

    cfg = load_config(config_path)
    logger = setup_logging(cfg.logging.level, cfg.logging.audit_log_path)

    if cfg.mcp.mode == "shell" and cfg.shell.enabled and cfg.shell.allow_all:
        logger.warning("SECURITY WARNING: shell.allow_all is enabled! Arbitrary commands can run.")

    app = create_app(cfg)
    uvicorn.run(app, host=cfg.server.host, port=cfg.server.port, log_level=cfg.logging.level.lower())
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mac-gemini-mcp")
    parser.add_argument("-c", "--config", default="config.toml", help="Path to config.toml")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("set-passphrase", help="Set or update the authorization passphrase")
    sub.add_parser("serve", help="Run the MCP HTTP server")

    args = parser.parse_args(argv)
    if args.command == "set-passphrase":
        return cmd_set_passphrase(args.config)
    if args.command == "serve":
        return cmd_serve(args.config)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
