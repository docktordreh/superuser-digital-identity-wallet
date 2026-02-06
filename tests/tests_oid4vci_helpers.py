from __future__ import annotations

import pytest

from superuser_digital_identity_wallet.protocols.oid4vci import (
    _derive_nonce_endpoint,
    _extract_issued_credential,
    _extract_pre_auth_grant,
    _issuer_metadata_urls,
    _token_payload_variants,
)


def test_issuer_metadata_urls_include_expected_well_known_paths() -> None:
    urls = _issuer_metadata_urls("https://issuer.example/tenant/v1/issuer")

    assert urls[0].endswith("/.well-known/openid-credential-issuer")
    assert any(url.endswith("/.well-known/openid-credential-issuer/tenant/v1/issuer") for url in urls)


def test_token_payload_variants_include_pin_and_tx_code_when_provided() -> None:
    variants = _token_payload_variants(
        pre_auth_code="pre-auth",
        user_pin="1234",
        client_id="wallet-client",
    )

    assert any(variant.get("user_pin") == "1234" for variant in variants)
    assert any(variant.get("tx_code") == "1234" for variant in variants)
    assert any(variant.get("client_id") == "wallet-client" for variant in variants)


def test_extract_pre_auth_grant_requires_pre_authorized_code() -> None:
    offer = {
        "grants": {
            "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                "pre-authorized_code": "code-1"
            }
        }
    }
    grant, code = _extract_pre_auth_grant(offer)

    assert code == "code-1"
    assert grant["pre-authorized_code"] == "code-1"

    with pytest.raises(RuntimeError):
        _extract_pre_auth_grant({"grants": {}})


def test_extract_issued_credential_from_supported_shapes() -> None:
    assert _extract_issued_credential({"credential": "cred-a"}) == "cred-a"
    assert _extract_issued_credential({"credentials": ["cred-b"]}) == "cred-b"
    assert _extract_issued_credential({"credential": {"credential": "cred-c"}}) == "cred-c"

    with pytest.raises(RuntimeError):
        _extract_issued_credential({"credential": {"not": "a-string"}})


def test_derive_nonce_endpoint_handles_nested_paths() -> None:
    nested = _derive_nonce_endpoint("https://issuer.example/a/b/c/d")
    root = _derive_nonce_endpoint("https://issuer.example")

    assert nested == "https://issuer.example/a/b/c/nonce"
    assert root == "https://issuer.example/nonce"
