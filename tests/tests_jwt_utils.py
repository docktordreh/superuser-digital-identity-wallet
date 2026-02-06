from __future__ import annotations

import base64
import logging
import time
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import superuser_digital_identity_wallet.jwt_utils as jwt_utils


@pytest.fixture(autouse=True)
def _clear_jwks_caches() -> None:
    jwt_utils._ISSUER_JWKS_CACHE.clear()
    jwt_utils._CLIENT_JWKS_CACHE.clear()
    jwt_utils._SYSTEM_TRUSTED_ROOTS_CACHE = None


def _public_jwk(private_key: ec.EllipticCurvePrivateKey, kid: str | None = None) -> dict[str, str]:
    numbers = private_key.public_key().public_numbers()
    x = numbers.x.to_bytes(32, "big")
    y = numbers.y.to_bytes(32, "big")
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": base64.urlsafe_b64encode(x).rstrip(b"=").decode("ascii"),
        "y": base64.urlsafe_b64encode(y).rstrip(b"=").decode("ascii"),
    }
    if kid:
        jwk["kid"] = kid
    return jwk


def _signed_token(
    private_key: ec.EllipticCurvePrivateKey,
    *,
    issuer: str = "https://issuer.example",
    audience: str = "wallet",
    kid: str | None = None,
) -> tuple[str, dict[str, str]]:
    header = {"alg": "ES256", "typ": "JWT"}
    if kid:
        header["kid"] = kid
    payload = {"iss": issuer, "aud": audience, "iat": int(time.time())}
    token = jwt.encode(payload, private_key, algorithm="ES256", headers=header)
    return token, _public_jwk(private_key, kid=kid)


def _x5c_der_b64(private_key: ec.EllipticCurvePrivateKey) -> str:
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "DE"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Wallet Test"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Wallet Test Issuer"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
        .sign(private_key, algorithm=hashes.SHA256())
    )
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")


def _issue_certificate(
    *,
    subject_name: x509.Name,
    issuer_name: x509.Name,
    public_key: ec.EllipticCurvePublicKey,
    issuer_private_key: ec.EllipticCurvePrivateKey,
    is_ca: bool,
) -> x509.Certificate:
    return (
        x509.CertificateBuilder()
        .subject_name(subject_name)
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .sign(issuer_private_key, algorithm=hashes.SHA256())
    )


def test_parse_unverified_header_and_payload() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    token, _ = _signed_token(key)

    header = jwt_utils.parse_unverified_jwt_header(token)
    payload = jwt_utils.parse_unverified_jwt_payload(token)

    assert header["alg"] == "ES256"
    assert payload["iss"] == "https://issuer.example"


def test_verify_jwt_with_jwk_and_jwks() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    token, jwk = _signed_token(key)

    _, payload_jwk = jwt_utils.verify_jwt_with_jwk(
        token,
        jwk,
        issuer="https://issuer.example",
        audience="wallet",
    )
    _, payload_jwks = jwt_utils.verify_jwt_with_jwks(
        token,
        {"keys": [jwk]},
        issuer="https://issuer.example",
        audience="wallet",
    )

    assert payload_jwk["aud"] == "wallet"
    assert payload_jwks["iss"] == "https://issuer.example"


def test_verify_jwt_with_jwks_selects_matching_kid() -> None:
    key_one = ec.generate_private_key(ec.SECP256R1())
    key_two = ec.generate_private_key(ec.SECP256R1())
    token, jwk_one = _signed_token(key_one, kid="kid-one")
    _, jwk_two = _signed_token(key_two, kid="kid-two")

    _, payload = jwt_utils.verify_jwt_with_jwks(
        token,
        {"keys": [jwk_two, jwk_one]},
        issuer="https://issuer.example",
        audience="wallet",
    )
    assert payload["aud"] == "wallet"


def test_resolve_jwks_for_issuer_uses_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_http_get_json(url: str) -> dict:
        calls.append(url)
        if url.endswith("/jwks.json"):
            return {"keys": [{"kty": "oct", "k": "abc"}]}
        return {"jwks_uri": "https://issuer.example/jwks.json"}

    monkeypatch.setattr(jwt_utils, "_http_get_json", fake_http_get_json)

    first = jwt_utils.resolve_jwks_for_issuer("https://issuer.example")
    second = jwt_utils.resolve_jwks_for_issuer("https://issuer.example")

    assert first == second
    assert calls.count("https://issuer.example/jwks.json") == 1


def test_metadata_candidate_urls_include_well_known_paths() -> None:
    urls = jwt_utils._metadata_candidate_urls("https://issuer.example/path/v1")

    assert any(jwt_utils.WELL_KNOWN_CREDENTIAL_ISSUER_PATH in url for url in urls)
    assert any(jwt_utils.WELL_KNOWN_OPENID_CONFIGURATION_PATH in url for url in urls)
    assert any(jwt_utils.WELL_KNOWN_OAUTH_AUTHORIZATION_SERVER_PATH in url for url in urls)


def test_verify_jwt_with_x5c_chain() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    x5c_entry = _x5c_der_b64(key)
    token = jwt.encode(
        {"iss": "https://issuer.example", "iat": int(time.time())},
        key,
        algorithm="ES256",
        headers={"alg": "ES256", "x5c": [x5c_entry]},
    )

    _, payload = jwt_utils.verify_jwt_with_x5c(
        token,
        [x5c_entry],
        issuer="https://issuer.example",
    )

    assert payload["iss"] == "https://issuer.example"


def test_verify_jwt_with_x5c_logs_chain_details(caplog: pytest.LogCaptureFixture) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    x5c_entry = _x5c_der_b64(key)
    token = jwt.encode(
        {"iss": "https://issuer.example", "iat": int(time.time())},
        key,
        algorithm="ES256",
        headers={"alg": "ES256", "x5c": [x5c_entry]},
    )

    with caplog.at_level(logging.INFO, logger=jwt_utils.__name__):
        jwt_utils.verify_jwt_with_x5c(
            token,
            [x5c_entry],
            issuer="https://issuer.example",
        )

    assert "verifying JWT with x5c chain length=1" in caplog.text
    assert "x5c[0]:" in caplog.text


def test_verify_jwt_with_x5c_falls_back_to_system_roots(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    unknown_root_key = ec.generate_private_key(ec.SECP256R1())

    root_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "DE"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Known Root"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Known Root CA"),
        ]
    )
    leaf_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "DE"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Wallet Test"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Wallet Leaf"),
        ]
    )
    unknown_root_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "DE"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Unknown Root"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Unknown Root CA"),
        ]
    )

    trusted_root_cert = _issue_certificate(
        subject_name=root_name,
        issuer_name=root_name,
        public_key=root_key.public_key(),
        issuer_private_key=root_key,
        is_ca=True,
    )
    leaf_cert = _issue_certificate(
        subject_name=leaf_name,
        issuer_name=root_name,
        public_key=leaf_key.public_key(),
        issuer_private_key=root_key,
        is_ca=False,
    )
    unknown_root_cert = _issue_certificate(
        subject_name=unknown_root_name,
        issuer_name=unknown_root_name,
        public_key=unknown_root_key.public_key(),
        issuer_private_key=unknown_root_key,
        is_ca=True,
    )

    x5c_chain = [
        base64.b64encode(leaf_cert.public_bytes(serialization.Encoding.DER)).decode("ascii"),
        base64.b64encode(trusted_root_cert.public_bytes(serialization.Encoding.DER)).decode("ascii"),
    ]
    token = jwt.encode(
        {"iss": "https://issuer.example", "iat": int(time.time())},
        leaf_key,
        algorithm="ES256",
        headers={"alg": "ES256", "x5c": x5c_chain},
    )

    monkeypatch.setattr(jwt_utils, "_load_trusted_roots_from_env", lambda: [unknown_root_cert])
    monkeypatch.setattr(jwt_utils, "_load_system_trusted_roots", lambda: [trusted_root_cert])

    _, payload = jwt_utils.verify_jwt_with_x5c(
        token,
        x5c_chain,
        issuer="https://issuer.example",
    )
    assert payload["iss"] == "https://issuer.example"
