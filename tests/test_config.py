from pathlib import Path

import pytest

from zazil.config import ConfigError, Settings, load_dotenv


def test_load_dotenv_parses_quotes_comments_and_bom(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text('﻿# comment\nMOBSF_API_KEY="abc"\nexport ZAZIL_MOBSF_URL=http://x:1/\n\nBAD\n', encoding="utf-8")
    assert load_dotenv(env) == {"MOBSF_API_KEY": "abc", "ZAZIL_MOBSF_URL": "http://x:1/"}


def test_settings_env_wins_over_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = tmp_path / ".env"
    env.write_text("MOBSF_API_KEY=from-file\nZAZIL_MOBSF_URL=http://file:9/\n", encoding="utf-8")
    monkeypatch.setenv("MOBSF_API_KEY", "from-env")
    monkeypatch.delenv("ZAZIL_MOBSF_URL", raising=False)
    settings = Settings.load(env)
    assert settings.mobsf_api_key == "from-env"
    assert settings.mobsf_url == "http://file:9"


def test_settings_requires_api_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MOBSF_API_KEY", raising=False)
    with pytest.raises(ConfigError):
        Settings.load(tmp_path / "missing.env")
