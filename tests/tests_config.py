from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import superuser_digital_identity_wallet.config as wallet_config
import superuser_digital_identity_wallet.jwt_utils as jwt_utils
import superuser_digital_identity_wallet.simulator as simulator


def _write_config(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload), encoding="utf-8")


def _write_root_pem(path: Path) -> None:
    private_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "DE"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Wallet Test"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Wallet Root"),
        ]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(private_key, algorithm=hashes.SHA256())
    )
    path.write_text(
        certificate.public_bytes(serialization.Encoding.PEM).decode("utf-8"),
        encoding="utf-8",
    )


def test_wallet_config_values(monkeypatch, tmp_path: Path) -> None:
    config_path = tmp_path / "wallet-config.json"
    _write_config(
        config_path,
        {
            "store": str(tmp_path / "wallet.json"),
            "log": {"x5c": True},
            "trust": {"allow_system_store": 1},
        },
    )
    monkeypatch.setenv("SUPERUSER_DIGITAL_IDENTITY_WALLET_CONFIG_FILE", str(config_path))

    assert wallet_config.config_value("store") == str(tmp_path / "wallet.json")
    assert wallet_config.config_bool("log.x5c") is True
    assert wallet_config.config_bool("trust.allow_system_store") is True


def test_default_wallet_file_uses_config_store(monkeypatch, tmp_path: Path) -> None:
    config_path = tmp_path / "wallet-config.json"
    expected_store = tmp_path / "config-store.json"
    _write_config(config_path, {"store": str(expected_store)})

    monkeypatch.delenv("SUPERUSER_DIGITAL_IDENTITY_WALLET_STORE", raising=False)
    monkeypatch.setenv("SUPERUSER_DIGITAL_IDENTITY_WALLET_CONFIG_FILE", str(config_path))

    assert simulator._default_wallet_file() == expected_store.resolve()


def test_load_trusted_roots_supports_config_pins(monkeypatch, tmp_path: Path) -> None:
    root_pem = tmp_path / "root.pem"
    _write_root_pem(root_pem)

    config_path = tmp_path / "wallet-config.json"
    _write_config(config_path, {"trust": {"pins": [str(root_pem)]}})

    monkeypatch.delenv("SUPERUSER_DIGITAL_IDENTITY_WALLET_TRUSTED_ROOT_CA_FILE", raising=False)
    monkeypatch.setenv("SUPERUSER_DIGITAL_IDENTITY_WALLET_CONFIG_FILE", str(config_path))

    roots = jwt_utils._load_trusted_roots_from_env()
    assert len(roots) == 1
