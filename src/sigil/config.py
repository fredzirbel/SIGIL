"""Configuration loading for SIGIL."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_CONFIG = ROOT / "config" / "default.yaml"
LOCAL_CONFIG = ROOT / "config" / "local.yaml"


def load_config() -> dict:
    """Load ``config/default.yaml``, then apply ``config/local.yaml`` on top of it."""
    config: dict = {}
    for path in (DEFAULT_CONFIG, LOCAL_CONFIG):
        if path.exists():
            with open(path, encoding="utf-8") as f:
                _deep_merge(config, yaml.safe_load(f) or {})
    return config


def get_rules_dir() -> Path:
    """Return the folder with the rules that the dashboard shows."""
    return (ROOT / load_config().get("rules_dir", "rules")).resolve()


def get_logs_dir() -> Path:
    """Return the folder with the sample logs that the dashboard tests the rules on."""
    return (ROOT / load_config().get("sample_logs_dir", "sample_logs")).resolve()


def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge override dict into base dict.

    Args:
        base: Base configuration dictionary.
        override: Override values to merge in.

    Returns:
        Merged dictionary (base is modified in-place and returned).
    """
    for key, value in override.items():
        if key in base and isinstance(base[key], dict) and isinstance(value, dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
    return base
