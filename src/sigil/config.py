"""YAML configuration loader with local override support."""

from __future__ import annotations

from pathlib import Path

import yaml

DEFAULT_CONFIG = Path(__file__).resolve().parent.parent.parent / "config" / "default.yaml"
LOCAL_CONFIG = Path(__file__).resolve().parent.parent.parent / "config" / "local.yaml"


def load_config(config_path: Path | None = None) -> dict:
    """Load configuration from YAML with optional local override.

    Precedence: config_path > config/local.yaml > config/default.yaml

    Args:
        config_path: Explicit config file path. If None, uses default + local overlay.

    Returns:
        Merged configuration dictionary.
    """
    config: dict = {}

    # Load default config
    if DEFAULT_CONFIG.exists():
        with open(DEFAULT_CONFIG, encoding="utf-8") as f:
            config = yaml.safe_load(f) or {}

    # Overlay local config (if it exists)
    if LOCAL_CONFIG.exists():
        with open(LOCAL_CONFIG, encoding="utf-8") as f:
            local = yaml.safe_load(f) or {}
            config = _deep_merge(config, local)

    # Overlay explicit config path
    if config_path and config_path.exists():
        with open(config_path, encoding="utf-8") as f:
            explicit = yaml.safe_load(f) or {}
            config = _deep_merge(config, explicit)

    return config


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
