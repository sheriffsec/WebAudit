from __future__ import annotations

from pathlib import Path

from vibeaudit.ai.settings import load_ai_settings


def test_gemini_api_key_alias_and_whitespace_are_supported(tmp_path: Path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "GEMINI_API_KEY = test-key-that-must-stay-local\n"
        "AI_PROVIDER=gemini\n"
        "AI_MODEL=gemini-3.8-flash\n",
        encoding="utf-8",
    )
    for name in ("AI_API_KEY", "GEMINI_API_KEY", "AI_PROVIDER", "AI_MODEL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("VIBEAUDIT_ENV_FILE", str(env_file))

    settings = load_ai_settings()

    assert settings["AI_API_KEY"] == "test-key-that-must-stay-local"
    assert settings["AI_PROVIDER"] == "gemini"
    assert settings["AI_MODEL"] == "gemini-3.8-flash"


def test_gemini_environment_variable_is_supported(monkeypatch):
    monkeypatch.delenv("AI_API_KEY", raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-from-environment")
    monkeypatch.delenv("VIBEAUDIT_ENV_FILE", raising=False)

    assert load_ai_settings()["AI_API_KEY"] == "test-key-from-environment"
