from __future__ import annotations

import base64
import json

import pytest

import superuser_digital_identity_wallet.jwt_utils as jwt_utils


class _Response:
    def __init__(self, payload, status_code: int = 200):
        self._payload = payload
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError("http error")

    def json(self):
        return self._payload


def _b64url(value: object) -> str:
    raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_b64url_json_decode_rejects_non_object_segment() -> None:
    encoded_list = _b64url(["not", "an", "object"])
    with pytest.raises(ValueError):
        jwt_utils._b64url_json_decode(encoded_list)


def test_select_jwk_error_paths() -> None:
    with pytest.raises(ValueError):
        jwt_utils._select_jwk({}, {"alg": "ES256"})

    with pytest.raises(ValueError):
        jwt_utils._select_jwk({"keys": ["bad-key"]}, {"alg": "ES256"})


def test_http_get_json_requires_object(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(jwt_utils.requests, "get", lambda *args, **kwargs: _Response([1, 2, 3]))
    with pytest.raises(ValueError):
        jwt_utils._http_get_json("https://issuer.example/meta")


def test_jwks_from_document_none_branch() -> None:
    assert jwt_utils._jwks_from_document({"foo": "bar"}) is None


def test_resolve_jwks_for_issuer_failure_collects_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_http_get_json(url: str):
        raise RuntimeError(f"unreachable:{url}")

    monkeypatch.setattr(jwt_utils, "_http_get_json", fake_http_get_json)
    with pytest.raises(RuntimeError) as exc:
        jwt_utils.resolve_jwks_for_issuer("https://issuer.example")

    assert "Unable to resolve issuer JWKS" in str(exc.value)


def test_resolve_jwks_for_client_failure_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_http_get_json(url: str):
        return {"foo": "bar"}

    monkeypatch.setattr(jwt_utils, "_http_get_json", fake_http_get_json)
    with pytest.raises(RuntimeError) as exc:
        jwt_utils.resolve_jwks_for_client("https://client.example")
    assert "Unable to resolve client JWKS" in str(exc.value)
