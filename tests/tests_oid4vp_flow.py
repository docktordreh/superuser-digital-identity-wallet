from __future__ import annotations

import base64
import json
import time
from types import SimpleNamespace
from urllib.parse import quote

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

import superuser_digital_identity_wallet.protocols.oid4vp as oid4vp


class _Response:
    def __init__(self, status_code: int, payload: dict | None = None, text: str = "", headers: dict | None = None):
        self.status_code = status_code
        self._payload = payload or {}
        self.text = text
        self.headers = headers or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"http {self.status_code}")

    def json(self):
        return self._payload


def _public_jwk(private_key: ec.EllipticCurvePrivateKey) -> dict[str, str]:
    numbers = private_key.public_key().public_numbers()
    x = numbers.x.to_bytes(32, "big")
    y = numbers.y.to_bytes(32, "big")
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": base64.urlsafe_b64encode(x).rstrip(b"=").decode("ascii"),
        "y": base64.urlsafe_b64encode(y).rstrip(b"=").decode("ascii"),
    }


def test_parse_request_uri_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(oid4vp.requests, "get", lambda *args, **kwargs: _Response(200, {"ok": True}, headers={"Content-Type": "application/json"}))
    parsed = oid4vp.parse_presentation_request_uri("openid-vc://?request_uri=https%3A%2F%2Fverifier.example%2Freq")
    assert parsed["ok"] is True

    key = ec.generate_private_key(ec.SECP256R1())
    client_id = "https://verifier.example/client"
    payload = {"iss": client_id, "client_id": client_id, "nonce": "n-1", "response_uri": "https://v/cb"}
    header = {"alg": "ES256", "typ": "JWT", "jwk": _public_jwk(key)}
    request_jwt = jwt.encode(payload, key, algorithm="ES256", headers=header)
    monkeypatch.setattr(oid4vp.requests, "get", lambda *args, **kwargs: _Response(200, text=request_jwt, headers={"Content-Type": "text/plain"}))
    parsed = oid4vp.parse_presentation_request_uri("openid-vc://?request_uri=https%3A%2F%2Fverifier.example%2Fjwt")
    assert parsed["nonce"] == "n-1"


def test_verify_request_object_requires_verification_inputs(monkeypatch: pytest.MonkeyPatch) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    payload = {"iss": "https://verifier.example/client", "nonce": "n-1"}
    token = jwt.encode(payload, key, algorithm="ES256", headers={"alg": "ES256", "typ": "JWT"})

    with pytest.raises(RuntimeError):
        oid4vp._verify_request_object_jwt(token, client_id_hint=None)

    monkeypatch.setattr(oid4vp, "resolve_jwks_for_client", lambda client_id: {"keys": [_public_jwk(key)]})
    verified = oid4vp._verify_request_object_jwt(token, client_id_hint="https://verifier.example/client")
    assert verified["nonce"] == "n-1"


def test_build_kb_jwt_vp_token_and_submit(monkeypatch: pytest.MonkeyPatch) -> None:
    holder_key = ec.generate_private_key(ec.SECP256R1())
    kb = oid4vp._build_kb_jwt("issuer~disc~", "aud", "nonce", holder_key)
    parts = kb.split(".")
    assert len(parts) == 3

    disclosure = base64.urlsafe_b64encode(json.dumps(["salt", "email", "alice@example.com"]).encode()).rstrip(b"=").decode()
    sd_jwt = f"a.b.c~{disclosure}"
    vp_without_kb = oid4vp._build_vp_token(sd_jwt, "aud", "nonce", holder_key, ["email"], skip_kb_jwt=True)
    assert vp_without_kb.endswith("~")

    vp_with_kb = oid4vp._build_vp_token(sd_jwt, "aud", "nonce", holder_key, ["email"], skip_kb_jwt=False)
    assert vp_with_kb.count(".") >= 4

    monkeypatch.setattr(oid4vp.requests, "post", lambda *args, **kwargs: _Response(200, {"ok": True}))
    dcql = oid4vp._submit_vp("https://verifier/cb", "vp", None, "state", "cred-id", use_dcql=True)
    pe = oid4vp._submit_vp("https://verifier/cb", "vp", {"id": "s"}, "state", None, use_dcql=False)
    assert dcql["ok"] is True
    assert pe["ok"] is True


def test_submit_vp_errors_and_text_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError):
        oid4vp._submit_vp("https://v", "vp", None, None, None, use_dcql=True)
    with pytest.raises(ValueError):
        oid4vp._submit_vp("https://v", "vp", None, None, "id", use_dcql=False)

    monkeypatch.setattr(oid4vp.requests, "post", lambda *args, **kwargs: _Response(400, text="bad"))
    with pytest.raises(RuntimeError):
        oid4vp._submit_vp("https://v", "vp", {"id": "s"}, None, None, use_dcql=False)

    class _NoJsonResponse(_Response):
        def json(self):
            raise ValueError("no json")

    monkeypatch.setattr(oid4vp.requests, "post", lambda *args, **kwargs: _NoJsonResponse(200, text="plain"))
    fallback = oid4vp._submit_vp("https://v", "vp", {"id": "s"}, None, None, use_dcql=False)
    assert fallback["raw"] == "plain"


def test_present_sd_jwt_credential_end_to_end_orchestrated(monkeypatch: pytest.MonkeyPatch) -> None:
    holder_key = ec.generate_private_key(ec.SECP256R1())
    monkeypatch.setattr(
        oid4vp,
        "parse_presentation_request_uri",
        lambda uri: {
            "client_id": "https://verifier.example/client",
            "response_uri": "https://verifier.example/callback",
            "nonce": "nonce-1",
            "state": "state-1",
            "presentation_definition": {"id": "pd-1", "input_descriptors": [{"id": "desc-1"}]},
            "dcql_query": {},
        },
    )
    monkeypatch.setattr(
        oid4vp,
        "extract_credential_query_and_requested_claims",
        lambda auth_request, requested_claims=None: ("desc-1", ["email"], "presentation_definition"),
    )
    monkeypatch.setattr(oid4vp, "decode_sd_jwt", lambda token: {"payload": {"cnf": {"jwk": {"kty": "EC"}}}})
    monkeypatch.setattr(oid4vp, "_submit_vp", lambda **kwargs: {"submitted": True, **kwargs})

    sd_cred = "issuer.jwt.token~"
    result = oid4vp.present_sd_jwt_credential("openid-vc://request", sd_cred, holder_key)
    assert result["submitted"] is True
    assert result["use_dcql"] is False

    monkeypatch.setattr(oid4vp, "parse_presentation_request_uri", lambda uri: {"client_id": "x"})
    with pytest.raises(RuntimeError):
        oid4vp.present_sd_jwt_credential("openid-vc://request", sd_cred, holder_key)
