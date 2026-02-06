from __future__ import annotations

import base64
import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

import superuser_digital_identity_wallet.protocols.oid4vci as oid4vci


class _Response:
    def __init__(
        self,
        status_code: int = 200,
        payload: dict | None = None,
        text: str = "",
        headers: dict | None = None,
        json_error: Exception | None = None,
    ):
        self.status_code = status_code
        self._payload = payload or {}
        self.text = text
        self.headers = headers or {}
        self._json_error = json_error

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError("http error")

    def json(self):
        if self._json_error is not None:
            raise self._json_error
        return self._payload


def test_http_get_json_and_missing_offer_parameter(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(oid4vci.requests, "get", lambda *args, **kwargs: _Response(payload={"ok": True}))
    payload, _ = oid4vci._http_get_json("https://issuer.example/meta")
    assert payload["ok"] is True

    with pytest.raises(ValueError):
        oid4vci._parse_credential_offer_uri("openid-credential-offer://?foo=bar")


def test_fetch_issuer_metadata_retry_and_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"count": 0}

    def fake_http_get_json(url: str):
        calls["count"] += 1
        if calls["count"] < 2:
            raise RuntimeError("boom")
        return {"credential_endpoint": "https://issuer/credential"}, SimpleNamespace()

    monkeypatch.setattr(oid4vci, "_http_get_json", fake_http_get_json)
    data = oid4vci._fetch_issuer_metadata("https://issuer.example")
    assert data["credential_endpoint"].endswith("/credential")

    monkeypatch.setattr(oid4vci, "_http_get_json", lambda url: (_ for _ in ()).throw(RuntimeError("always")))
    with pytest.raises(RuntimeError):
        oid4vci._fetch_issuer_metadata("https://issuer2.example")


def test_endpoint_resolution_branches() -> None:
    with pytest.raises(RuntimeError):
        oid4vci._derive_token_endpoint_from_credential_endpoint("https://issuer.example/cred")

    token, cred = oid4vci._resolve_endpoints({}, "https://issuer.example/offer/abc")
    assert token.endswith("/token")
    assert cred.endswith("/credential")

    with pytest.raises(RuntimeError):
        oid4vci._resolve_endpoints({}, None)


def test_prompt_pin_and_resolve_nonce_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("builtins.input", lambda _: " 1234 ")
    assert oid4vci._prompt_for_pin({"user_pin_required": True}) == "1234"

    monkeypatch.setattr("builtins.input", lambda _: "")
    assert oid4vci._prompt_for_pin({}) is None

    monkeypatch.setattr(oid4vci, "_fetch_nonce", lambda endpoint, token: "")
    assert oid4vci._resolve_nonce("https://issuer.example/path/a/b/c", "token", "fallback") == "fallback"

    monkeypatch.setattr(oid4vci, "_fetch_nonce", lambda endpoint, token: (_ for _ in ()).throw(RuntimeError("x")))
    assert oid4vci._resolve_nonce("https://issuer.example", "token", "fallback") == "fallback"


def test_build_proof_jwt_and_request_credential_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    token = oid4vci._build_proof_jwt("https://issuer.example/credential", None, key)
    payload_segment = token.split(".")[1]
    decoded_payload = base64.urlsafe_b64decode(payload_segment + "=" * (-len(payload_segment) % 4))
    payload = json.loads(decoded_payload)
    assert payload["aud"] == "https://issuer.example/credential"
    assert "nonce" not in payload

    with pytest.raises(RuntimeError):
        oid4vci._request_credential("https://issuer/credential", "token", "proof", None)

    monkeypatch.setattr(oid4vci.requests, "post", lambda *args, **kwargs: _Response(payload={"credential": "ok"}))
    response = oid4vci._request_credential("https://issuer/credential", "token", "proof", "cfg")
    assert response["credential"] == "ok"


def test_resolve_offer_with_remote_refresh(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        oid4vci,
        "_parse_credential_offer_uri",
        lambda uri: ({"credential_issuer": "https://issuer"}, "https://issuer/offer"),
    )
    monkeypatch.setattr(
        oid4vci,
        "_http_get_json",
        lambda url: ({"credential_issuer": "https://issuer", "refreshed": True}, SimpleNamespace()),
    )
    offer, offer_uri = oid4vci._resolve_offer("openid-credential-offer://x")
    assert offer["refreshed"] is True
    assert offer_uri == "https://issuer/offer"
