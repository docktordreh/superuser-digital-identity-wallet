from __future__ import annotations

import json
from types import SimpleNamespace
from urllib.parse import quote

import pytest

import superuser_digital_identity_wallet.protocols.oid4vci as oid4vci


class _Response:
    def __init__(
        self,
        status_code: int,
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
            raise RuntimeError(f"http {self.status_code}")

    def json(self):
        if self._json_error is not None:
            raise self._json_error
        return self._payload


def test_parse_credential_offer_uri_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    inline_offer = {
        "credential_issuer": "https://issuer.example",
        "grants": {"urn:ietf:params:oauth:grant-type:pre-authorized_code": {"pre-authorized_code": "abc"}},
    }
    uri_inline = f"openid-credential-offer://?credential_offer={quote(json.dumps(inline_offer))}"
    parsed_inline, parsed_uri = oid4vci._parse_credential_offer_uri(uri_inline)
    assert parsed_inline["credential_issuer"] == "https://issuer.example"
    assert parsed_uri is None

    uri_haip_inline = f"haip-vci://credential-offer?credential-offer={quote(json.dumps(inline_offer))}"
    parsed_haip_inline, parsed_haip_uri = oid4vci._parse_credential_offer_uri(uri_haip_inline)
    assert parsed_haip_inline["credential_issuer"] == "https://issuer.example"
    assert parsed_haip_uri is None

    monkeypatch.setattr(oid4vci, "_http_get_json", lambda url: (inline_offer, SimpleNamespace()))
    uri_remote = "openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fissuer.example%2Foffer"
    parsed_remote, remote_uri = oid4vci._parse_credential_offer_uri(uri_remote)
    assert parsed_remote["credential_issuer"] == "https://issuer.example"
    assert remote_uri == "https://issuer.example/offer"

    uri_haip_remote = (
        "haip-vci://credential-offer?"
        "credential-offer-uri=https%3A%2F%2Fissuer.example%2Foffer"
    )
    parsed_haip_remote, remote_haip_uri = oid4vci._parse_credential_offer_uri(uri_haip_remote)
    assert parsed_haip_remote["credential_issuer"] == "https://issuer.example"
    assert remote_haip_uri == "https://issuer.example/offer"

    with pytest.raises(ValueError):
        oid4vci._parse_credential_offer_uri("https://example.com")


def test_fetch_issuer_metadata_and_endpoint_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(oid4vci, "_http_get_json", lambda url: ({"credential_endpoint": "https://i/credential"}, SimpleNamespace()))
    direct = oid4vci._fetch_issuer_metadata("https://issuer.example/.well-known/openid-credential-issuer")
    assert direct["credential_endpoint"] == "https://i/credential"

    token_ep, cred_ep = oid4vci._resolve_endpoints(
        {"credential_endpoint": "https://issuer.example/credential", "token_endpoint": "https://issuer.example/token"},
        None,
    )
    assert token_ep.endswith("/token")
    assert cred_ep.endswith("/credential")

    derived_token, derived_cred = oid4vci._resolve_endpoints({"credential_endpoint": "https://issuer.example/credential"}, None)
    assert derived_token.endswith("/token")
    assert derived_cred.endswith("/credential")


def test_resolve_endpoints_prefers_oauth_metadata_token_endpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_http_get_json(url: str):
        if url == "https://issuer.example/.well-known/oauth-authorization-server":
            return {"token_endpoint": "https://issuer.example/oidc/token"}, SimpleNamespace()
        raise RuntimeError("not found")

    monkeypatch.setattr(oid4vci, "_http_get_json", fake_http_get_json)
    token_ep, credential_ep = oid4vci._resolve_endpoints(
        {
            "credential_issuer": "https://issuer.example",
            "credential_endpoint": "https://backend.issuer.example/credential",
        },
        None,
    )
    assert token_ep == "https://issuer.example/oidc/token"
    assert credential_ep == "https://backend.issuer.example/credential"


def test_get_token_fetch_nonce_and_request_credential(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict] = []

    def fake_post(url, data=None, json=None, headers=None, timeout=None):
        if url.endswith("/nonce"):
            return _Response(200, {"c_nonce": "nonce-from-endpoint"})
        if json is not None:
            return _Response(200, {"credential": "issued-token"})
        calls.append(data or {})
        if len(calls) == 1:
            return _Response(400, text="bad")
        return _Response(200, {"access_token": "token-1", "c_nonce": "nonce-1"})

    monkeypatch.setattr(oid4vci.requests, "post", fake_post)

    token = oid4vci._get_token("https://issuer.example/token", "pre-auth", "1234", "wallet-client")
    assert token["access_token"] == "token-1"
    assert any("user_pin" in payload or "tx_code" in payload for payload in calls)

    nonce = oid4vci._fetch_nonce("https://issuer.example/nonce", "token-1")
    assert nonce == "nonce-from-endpoint"

    credential_response = oid4vci._request_credential(
        "https://issuer.example/credential",
        access_token="token-1",
        proof_jwt="proof",
        credential_configuration_id="cfg-1",
    )
    assert credential_response["credential"] == "issued-token"


def test_get_token_raises_after_all_variants_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(oid4vci.requests, "post", lambda *args, **kwargs: _Response(400, text="fail"))
    with pytest.raises(RuntimeError):
        oid4vci._get_token("https://issuer.example/token", "pre", None, None)


def test_get_token_retries_after_non_json_success_response(monkeypatch: pytest.MonkeyPatch) -> None:
    responses = [
        _Response(
            200,
            text="<html>ok</html>",
            headers={"Content-Type": "text/html"},
            json_error=ValueError("not json"),
        ),
        _Response(200, payload={"access_token": "token-1", "c_nonce": "nonce-1"}),
    ]

    def fake_post(*args, **kwargs):
        return responses.pop(0)

    monkeypatch.setattr(oid4vci.requests, "post", fake_post)
    token = oid4vci._get_token("https://issuer.example/token", "pre-auth", "1234", None)
    assert token["access_token"] == "token-1"


def test_retrieve_credential_from_offer_orchestration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        oid4vci,
        "_resolve_offer",
        lambda uri: (
            {
                "credential_issuer": "https://issuer.example",
                "credential_configuration_ids": ["cfg-1"],
                "grants": {
                    "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                        "pre-authorized_code": "pre-auth"
                    }
                },
            },
            None,
        ),
    )
    monkeypatch.setattr(
        oid4vci,
        "_fetch_issuer_metadata",
        lambda issuer: {"token_endpoint": "https://issuer.example/token", "credential_endpoint": "https://issuer.example/credential"},
    )
    monkeypatch.setattr(oid4vci, "_prompt_for_pin", lambda grant: None)
    monkeypatch.setattr(oid4vci, "_get_token", lambda **kwargs: {"access_token": "token", "c_nonce": "nonce"})
    monkeypatch.setattr(oid4vci, "_resolve_nonce", lambda *args, **kwargs: "nonce")
    monkeypatch.setattr(oid4vci, "_build_proof_jwt", lambda **kwargs: "proof-jwt")
    monkeypatch.setattr(oid4vci, "_request_credential", lambda **kwargs: {"credential": "issued-sd-jwt"})

    result = oid4vci.retrieve_credential_from_offer("openid-credential-offer://?credential_offer=ignored")
    assert result.credential == "issued-sd-jwt"
    assert result.format == "sd-jwt-vc"
