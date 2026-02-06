from __future__ import annotations

import json
import os
import time
from urllib.parse import parse_qs, unquote, urlparse

import jwt
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from eudi_wallet.formats.sd_jwt import b64url
from eudi_wallet.models import RetrievedCredential


def _http_get_json(url: str) -> tuple[dict, requests.Response]:
    response = requests.get(url, timeout=30)
    response.raise_for_status()
    return response.json(), response


def _parse_credential_offer_uri(offer_uri: str) -> tuple[dict, str | None]:
    parsed = urlparse(offer_uri)
    if parsed.scheme != "openid-credential-offer":
        raise ValueError(f"Unexpected scheme: {parsed.scheme}")

    query = parse_qs(parsed.query)
    if "credential_offer" in query:
        raw = unquote(query["credential_offer"][0])
        return json.loads(raw), None

    if "credential_offer_uri" in query:
        uri = query["credential_offer_uri"][0]
        offer_json, _ = _http_get_json(uri)
        return offer_json, uri

    raise ValueError("Missing credential_offer or credential_offer_uri")


def _fetch_issuer_metadata(issuer: str) -> dict:
    if ".well-known" in issuer:
        data, _ = _http_get_json(issuer)
        return data

    tried: list[tuple[str, str]] = []
    urls_to_try = [issuer.rstrip("/") + "/.well-known/openid-credential-issuer"]
    parsed = urlparse(issuer)
    if parsed.scheme and parsed.netloc:
        urls_to_try.append(f"{parsed.scheme}://{parsed.netloc}/.well-known/openid-credential-issuer")
        if parsed.path and parsed.path != "/":
            urls_to_try.append(
                f"{parsed.scheme}://{parsed.netloc}/.well-known/openid-credential-issuer{parsed.path}"
            )

    last_error: Exception | None = None
    for url in urls_to_try:
        try:
            data, _ = _http_get_json(url)
            return data
        except Exception as exc:  # pragma: no cover - network dependent
            tried.append((url, str(exc)))
            last_error = exc

    tried_desc = ", ".join([f"{url} ({message})" for url, message in tried])
    raise RuntimeError(f"Failed to fetch issuer metadata. Tried: {tried_desc}") from last_error


def _derive_token_endpoint_from_credential_endpoint(credential_endpoint: str) -> str:
    if not credential_endpoint.endswith("/credential"):
        raise RuntimeError(f"Cannot derive token endpoint from: {credential_endpoint}")
    return credential_endpoint[: -len("/credential")] + "/token"


def _resolve_endpoints(meta: dict, offer_uri_http: str | None) -> tuple[str, str]:
    credential_endpoint = meta.get("credential_endpoint")
    token_endpoint = meta.get("token_endpoint")

    if credential_endpoint and token_endpoint:
        return token_endpoint, credential_endpoint
    if credential_endpoint and not token_endpoint:
        return _derive_token_endpoint_from_credential_endpoint(credential_endpoint), credential_endpoint

    if offer_uri_http and "/offer/" in offer_uri_http:
        base = offer_uri_http.split("/offer/")[0]
        return base + "/token", base + "/credential"

    raise RuntimeError("Cannot resolve token/credential endpoints from metadata")


def _get_token(
    token_endpoint: str,
    pre_auth_code: str,
    user_pin: str | None,
    client_id: str | None,
) -> dict:
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    base = {
        "grant_type": "urn:ietf:params:oauth:grant-type:pre-authorized_code",
        "pre-authorized_code": pre_auth_code,
    }

    variants: list[dict[str, str]] = []
    for with_client in (False, True):
        payload = dict(base)
        if with_client and client_id:
            payload["client_id"] = client_id
        variants.append(payload)
        if user_pin:
            variants.append({**payload, "user_pin": user_pin})
            variants.append({**payload, "tx_code": user_pin})

    last_status = None
    last_body = None
    for payload in variants:
        response = requests.post(token_endpoint, data=payload, headers=headers, timeout=30)
        if response.status_code < 400:
            return response.json()
        last_status = response.status_code
        last_body = response.text

    raise RuntimeError(f"Token request failed: {last_status} {last_body}")


def _derive_nonce_endpoint(credential_issuer: str) -> str:
    parsed = urlparse(credential_issuer)
    parts = [segment for segment in parsed.path.split("/") if segment]
    if len(parts) >= 4:
        base_path = "/".join(parts[:-1])
        return f"{parsed.scheme}://{parsed.netloc}/{base_path}/nonce"
    return credential_issuer.rstrip("/") + "/nonce"


def _fetch_nonce(nonce_endpoint: str, access_token: str) -> str:
    headers = {"Authorization": f"Bearer {access_token}"}
    response = requests.post(nonce_endpoint, headers=headers, timeout=30)
    response.raise_for_status()
    data = response.json()
    return data.get("c_nonce") or data.get("nonce") or ""


def _build_proof_jwt(
    audience: str,
    nonce: str | None,
    holder_priv: ec.EllipticCurvePrivateKey,
) -> str:
    numbers = holder_priv.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": b64url(numbers.x.to_bytes(32, "big")),
        "y": b64url(numbers.y.to_bytes(32, "big")),
    }
    header = {"typ": "openid4vci-proof+jwt", "alg": "ES256", "jwk": jwk}
    payload = {"iss": "did:example:holder", "aud": audience, "iat": int(time.time())}
    if nonce:
        payload["nonce"] = nonce
    token = jwt.encode(payload, holder_priv, algorithm="ES256", headers=header)
    return token.decode("utf-8") if isinstance(token, bytes) else token


def _request_credential(
    credential_endpoint: str,
    access_token: str,
    proof_jwt: str,
    credential_configuration_id: str | None,
) -> dict:
    headers = {"Authorization": f"Bearer {access_token}"}
    if not credential_configuration_id:
        raise RuntimeError("Missing credential_configuration_id in offer")

    body = {
        "credential_configuration_id": credential_configuration_id,
        "proofs": {"jwt": [proof_jwt]},
    }

    response = requests.post(credential_endpoint, json=body, headers=headers, timeout=30)
    response.raise_for_status()
    return response.json()


def retrieve_credential_from_offer(credential_offer_uri: str) -> RetrievedCredential:
    offer_json, offer_uri_http = _parse_credential_offer_uri(credential_offer_uri)

    if offer_uri_http:
        refreshed_offer, _ = _http_get_json(offer_uri_http)
        offer_json = refreshed_offer

    credential_issuer = offer_json["credential_issuer"]
    grants = offer_json.get("grants", {})
    configuration_ids = offer_json.get("credential_configuration_ids") or []
    metadata = _fetch_issuer_metadata(credential_issuer)
    token_endpoint, credential_endpoint = _resolve_endpoints(metadata, offer_uri_http)

    pre_auth_grant = grants.get("urn:ietf:params:oauth:grant-type:pre-authorized_code") or {}
    pre_auth_code = pre_auth_grant.get("pre-authorized_code")
    if not pre_auth_code:
        raise RuntimeError("Offer missing pre-authorized_code")

    user_pin = None
    if pre_auth_grant.get("user_pin_required") is True:
        user_pin = input("Enter user PIN (required): ").strip() or None
    else:
        maybe_pin = input("Enter PIN/tx_code if required (or press Enter): ").strip()
        user_pin = maybe_pin or None

    token = _get_token(
        token_endpoint=token_endpoint,
        pre_auth_code=pre_auth_code,
        user_pin=user_pin,
        client_id=os.getenv("OID4VCI_CLIENT_ID"),
    )

    access_token = token["access_token"]
    c_nonce = token.get("c_nonce")
    nonce_endpoint = _derive_nonce_endpoint(credential_issuer)
    try:
        fetched_nonce = _fetch_nonce(nonce_endpoint, access_token)
        if fetched_nonce:
            c_nonce = fetched_nonce
    except Exception:
        pass

    holder_priv = ec.generate_private_key(ec.SECP256R1())
    proof_jwt = _build_proof_jwt(
        audience=credential_endpoint,
        nonce=c_nonce,
        holder_priv=holder_priv,
    )
    cred_response = _request_credential(
        credential_endpoint=credential_endpoint,
        access_token=access_token,
        proof_jwt=proof_jwt,
        credential_configuration_id=configuration_ids[0] if configuration_ids else None,
    )

    issued = cred_response.get("credential") or cred_response.get("credentials", [None])[0] or cred_response
    if isinstance(issued, dict) and "credential" in issued:
        issued = issued["credential"]
    if not isinstance(issued, str):
        raise RuntimeError(f"Expected string credential, got {type(issued)}")

    holder_private_key_pem = holder_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    return RetrievedCredential(
        credential=issued,
        holder_private_key_pem=holder_private_key_pem,
        format="sd-jwt-vc",
    )
