from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


_CONFIG_CACHE: dict[str, Any] | None = None
_CONFIG_CACHE_PATH: Path | None = None


def default_config_home() -> Path:
    config_dir = os.environ.get("XDG_CONFIG_HOME") or os.environ.get("XDG_CONFIG_DIR")
    if not config_dir:
        return Path.home() / ".config"

    config_path = Path(config_dir).expanduser()
    if config_path.is_absolute():
        return config_path
    return Path.home() / ".config"


def default_wallet_dir() -> Path:
    return (default_config_home() / "superuser-digital-identity-wallet").resolve()


def default_wallet_store_file() -> Path:
    return (default_wallet_dir() / "wallet.json").resolve()


def default_wallet_config_file() -> Path:
    return (default_wallet_dir() / "config.json").resolve()


def _resolve_config_path() -> Path:
    configured = os.environ.get("SUPERUSER_DIGITAL_IDENTITY_WALLET_CONFIG_FILE", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return default_wallet_config_file()


def clear_wallet_config_cache() -> None:
    global _CONFIG_CACHE
    global _CONFIG_CACHE_PATH
    _CONFIG_CACHE = None
    _CONFIG_CACHE_PATH = None


def load_wallet_config() -> dict[str, Any]:
    global _CONFIG_CACHE
    global _CONFIG_CACHE_PATH

    path = _resolve_config_path()
    if _CONFIG_CACHE is not None and _CONFIG_CACHE_PATH == path:
        return _CONFIG_CACHE

    if not path.exists():
        _CONFIG_CACHE = {}
        _CONFIG_CACHE_PATH = path
        return _CONFIG_CACHE

    parsed = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise RuntimeError(f"Wallet config at {path} must be a JSON object")

    _CONFIG_CACHE = parsed
    _CONFIG_CACHE_PATH = path
    return _CONFIG_CACHE


def config_value(path: str, default: Any = None) -> Any:
    value: Any = load_wallet_config()
    for segment in path.split("."):
        if not isinstance(value, dict) or segment not in value:
            return default
        value = value[segment]
    return value


def config_bool(path: str, default: bool = False) -> bool:
    value = config_value(path)
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return default
