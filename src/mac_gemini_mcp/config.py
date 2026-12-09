"""Configuration loading and validation using Pydantic and tomllib."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class ServerConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = Field(default=8443, ge=1, le=65535)
    allowed_hosts: list[str] = Field(default_factory=lambda: ["127.0.0.1:8443", "localhost:8443"])
    allowed_origins: list[str] = Field(default_factory=list)
    base_url: str = "https://localhost:8443"

    @field_validator("host")
    @classmethod
    def must_be_loopback(cls, v: str) -> str:
        if v != "127.0.0.1":
            raise ValueError("server.host must be '127.0.0.1' (0.0.0.0 is forbidden)")
        return v

    @field_validator("base_url")
    @classmethod
    def strip_trailing_slash(cls, v: str) -> str:
        return v.rstrip("/")


class AuthConfig(BaseModel):
    passphrase_hash: str = ""
    allowed_redirect_uris: list[str] = Field(default_factory=list)
    access_token_ttl_seconds: int = Field(default=1800, ge=60, le=3600)
    refresh_token_ttl_seconds: int = Field(default=604800, ge=300)
    auth_code_ttl_seconds: int = Field(default=60, ge=10, le=60)
    max_registered_clients: int = Field(default=10, ge=1, le=100)
    max_passphrase_attempts: int = Field(default=5, ge=1, le=20)
    lockout_seconds: int = Field(default=300, ge=10)
    db_path: str = "oauth_state.db"


class McpConfig(BaseModel):
    mode: Literal["read_only", "read_write", "shell"] = "read_only"
    max_output_chars: int = Field(default=50000, ge=1000, le=500000)


class SandboxConfig(BaseModel):
    allowed_roots: list[str] = Field(default_factory=list)
    extra_deny_patterns: list[str] = Field(default_factory=list)
    max_read_bytes: int = Field(default=1048576, ge=1024)


class ShellConfig(BaseModel):
    enabled: bool = False
    allow_all: bool = False
    allowed_commands: list[str] = Field(
        default_factory=lambda: ["ls", "pwd", "cat", "head", "tail", "wc", "grep", "find", "git"]
    )
    timeout_seconds: int = Field(default=30, ge=1, le=300)


class LoggingConfig(BaseModel):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    audit_log_path: str = "logs/audit.log"


class AppConfig(BaseModel):
    server: ServerConfig = Field(default_factory=ServerConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    mcp: McpConfig = Field(default_factory=McpConfig)
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    shell: ShellConfig = Field(default_factory=ShellConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)


def load_config(path: str | Path = "config.toml") -> AppConfig:
    """Load and validate configuration from a TOML file."""
    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")
    with config_path.open("rb") as f:
        data = tomllib.load(f)
    return AppConfig.model_validate(data)
