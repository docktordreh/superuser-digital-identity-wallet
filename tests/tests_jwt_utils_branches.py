from __future__ import annotations

import base64
import json

import pytest

import superuser_digital_identity_wallet.jwt_utils as jwt_utils


def _b64url(data: dict) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_parse_unverified_header_invalid_token() -> None:
    with pytest.raises(ValueError):
        jwt_utils.parse_unverified_jwt_header("invalid")
    with pytest.raises(ValueError):
        jwt_utils.parse_unverified_jwt_payload("invalid")


def test_select_jwk_and_jwks_from_document_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    header = {"alg": "ES256", "kid": "kid-2"}
    jwks = {
        "keys": [
            {"kty": "oct", "kid": "kid-1", "k": "abc", "alg": "HS256"},
            {"kty": "oct", "kid": "kid-2", "k": "def", "alg": "HS256"},
        ]
    }
    selected = jwt_utils._select_jwk(jwks, header)
    assert selected["kid"] == "kid-2"

    monkeypatch.setattr(jwt_utils, "_http_get_json", lambda url: {"keys": [{"kty": "oct", "k": "abc"}]})
    nested = jwt_utils._jwks_from_document({"jwks": {"keys": [{"kty": "oct", "k": "abc"}]}})
    via_uri = jwt_utils._jwks_from_document({"jwks_uri": "https://issuer.example/jwks"})
    assert nested and "keys" in nested
    assert via_uri and "keys" in via_uri


def test_resolve_jwks_for_client_failure_and_metadata_candidates() -> None:
    with pytest.raises(RuntimeError):
        jwt_utils.resolve_jwks_for_client("not-a-url")

    urls = jwt_utils._metadata_candidate_urls("https://issuer.example/tenant")
    assert any(jwt_utils.WELL_KNOWN_CREDENTIAL_ISSUER_PATH in url for url in urls)
    assert len(urls) == len(set(urls))


def test_verify_algorithms_rejects_none_and_missing() -> None:
    with pytest.raises(ValueError):
        jwt_utils._verify_algorithms({"alg": "none"})
    with pytest.raises(ValueError):
        jwt_utils._verify_algorithms({})


def test_parse_unverified_header_segment_decoding() -> None:
    token = f"{_b64url({'alg': 'HS256', 'typ': 'JWT'})}.{_b64url({'sub': '123'})}.sig"
    header = jwt_utils.parse_unverified_jwt_header(token)
    payload = jwt_utils.parse_unverified_jwt_payload(token)
    assert header["typ"] == "JWT"
    assert payload["sub"] == "123"
