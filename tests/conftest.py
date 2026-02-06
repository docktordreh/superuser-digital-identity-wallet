from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


import superuser_digital_identity_wallet.config as wallet_config
import superuser_digital_identity_wallet.jwt_utils as jwt_utils


@pytest.fixture(autouse=True)
def _clear_jwt_utils_caches(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(
        "SUPERUSER_DIGITAL_IDENTITY_WALLET_CONFIG_FILE",
        str(tmp_path / "wallet-config.json"),
    )
    wallet_config.clear_wallet_config_cache()
    jwt_utils._SYSTEM_TRUSTED_ROOTS_CACHE = None
    jwt_utils._TSL_TRUSTED_ANCHORS_CACHE = None
