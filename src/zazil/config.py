"""Runtime settings for Zazil, read from the environment and an optional .env file."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_MOBSF_URL = "http://127.0.0.1:8000"


class ConfigError(Exception):
    """Raised when required settings are missing or invalid."""


def load_dotenv(path: Path) -> dict[str, str]:
    """Parse a minimal KEY=VALUE .env file. Blank lines and # comments are ignored."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :]
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


@dataclass(frozen=True)
class Settings:
    mobsf_url: str
    mobsf_api_key: str

    @classmethod
    def load(cls, env_file: Path | None = None) -> "Settings":
        """Load settings. Real environment variables win over the .env file."""
        file_values = load_dotenv(env_file if env_file is not None else Path.cwd() / ".env")

        def get(name: str, default: str = "") -> str:
            return os.environ.get(name) or file_values.get(name) or default

        url = get("ZAZIL_MOBSF_URL", DEFAULT_MOBSF_URL).rstrip("/")
        key = get("MOBSF_API_KEY")
        if not key:
            raise ConfigError(
                "MOBSF_API_KEY is not set. Add it to .env (see .env.example) "
                "or set it in your environment, using the same value docker compose uses."
            )
        return cls(mobsf_url=url, mobsf_api_key=key)
