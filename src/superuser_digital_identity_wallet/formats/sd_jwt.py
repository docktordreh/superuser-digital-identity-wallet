from __future__ import annotations

import base64
import json
from typing import Any

from superuser_digital_identity_wallet.jwt_utils import (
    X5CTrustError,
    parse_unverified_jwt_header,
    parse_unverified_jwt_payload,
    resolve_jwks_for_issuer,
    verify_jwt_with_jwk,
    verify_jwt_with_jwks,
    verify_jwt_with_x5c,
)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def looks_like_jwt(value: str) -> bool:
    return value.count(".") == 2


def parse_sd_jwt(sd_jwt_credential: str) -> tuple[str, list[str], str | None]:
    parts = sd_jwt_credential.split("~")
    issuer_jwt = parts[0]
    disclosures: list[str] = []
    kb_jwt: str | None = None

    for part in parts[1:]:
        if not part:
            continue
        if looks_like_jwt(part):
            kb_jwt = part
        else:
            disclosures.append(part)

    return issuer_jwt, disclosures, kb_jwt


def decode_disclosure(encoded_disclosure: str) -> list[Any] | None:
    try:
        return json.loads(b64url_decode(encoded_disclosure))
    except Exception:
        return None


def _decode_disclosures(disclosures_raw: list[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    decoded_disclosures: list[dict[str, Any]] = []
    disclosed_claims: dict[str, Any] = {}

    for item in disclosures_raw:
        disclosure = decode_disclosure(item)
        if not disclosure:
            continue
        if len(disclosure) == 3:
            salt, key, value = disclosure
            decoded_disclosures.append({"salt": salt, "key": key, "value": value})
            disclosed_claims[str(key)] = value
            continue
        if len(disclosure) == 2:
            salt, value = disclosure
            decoded_disclosures.append({"salt": salt, "value": value})

    return decoded_disclosures, disclosed_claims


def _decode_kb_jwt(
    kb_jwt_raw: str | None,
    issuer_payload: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not kb_jwt_raw:
        return None, None

    holder_jwk = issuer_payload.get("cnf", {}).get("jwk")
    if not isinstance(holder_jwk, dict):
        raise RuntimeError("Cannot verify key binding JWT: missing cnf.jwk in issuer payload")

    return verify_jwt_with_jwk(kb_jwt_raw, holder_jwk)


def _decode_kb_jwt_unverified(kb_jwt_raw: str | None) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not kb_jwt_raw:
        return None, None

    try:
        return parse_unverified_jwt_header(kb_jwt_raw), parse_unverified_jwt_payload(kb_jwt_raw)
    except Exception:
        return None, None


def _merge_claims(payload: dict[str, Any], disclosed_claims: dict[str, Any]) -> dict[str, Any]:
    claims = {key: value for key, value in payload.items() if key not in ("_sd", "_sd_alg")}
    claims.update(disclosed_claims)
    return claims


def decode_sd_jwt(
    sd_jwt_credential: str,
    *,
    allow_untrusted_x5c: bool = False,
) -> dict[str, Any]:
    issuer_jwt, disclosures_raw, kb_jwt_raw = parse_sd_jwt(sd_jwt_credential)

    issuer_header = parse_unverified_jwt_header(issuer_jwt)
    issuer_payload_hint = parse_unverified_jwt_payload(issuer_jwt)
    issuer = issuer_payload_hint.get("iss")
    if not isinstance(issuer, str) or not issuer:
        raise RuntimeError("Cannot verify SD-JWT issuer signature: missing issuer (iss) claim")

    signature_verified = True
    if isinstance(issuer_header.get("jwk"), dict):
        header, payload = verify_jwt_with_jwk(
            issuer_jwt,
            issuer_header["jwk"],
            issuer=issuer,
            header=issuer_header,
        )
    elif isinstance(issuer_header.get("x5c"), list) and issuer_header["x5c"]:
        try:
            header, payload = verify_jwt_with_x5c(
                issuer_jwt,
                issuer_header["x5c"],
                issuer=issuer,
                header=issuer_header,
            )
        except X5CTrustError:
            if not allow_untrusted_x5c:
                raise
            header = issuer_header
            payload = issuer_payload_hint
            signature_verified = False
    else:
        issuer_jwks = resolve_jwks_for_issuer(issuer)
        header, payload = verify_jwt_with_jwks(
            issuer_jwt,
            issuer_jwks,
            issuer=issuer,
        )

    decoded_disclosures, disclosed_claims = _decode_disclosures(disclosures_raw)
    if signature_verified:
        kb_jwt_header, kb_jwt_payload = _decode_kb_jwt(kb_jwt_raw, payload)
    else:
        kb_jwt_header, kb_jwt_payload = _decode_kb_jwt_unverified(kb_jwt_raw)
    claims = _merge_claims(payload, disclosed_claims)

    return {
        "raw": sd_jwt_credential,
        "issuer_jwt": issuer_jwt,
        "header": header,
        "payload": payload,
        "disclosures_raw": disclosures_raw,
        "disclosures": decoded_disclosures,
        "disclosed_claims": disclosed_claims,
        "kb_jwt_raw": kb_jwt_raw,
        "kb_jwt_header": kb_jwt_header,
        "kb_jwt_payload": kb_jwt_payload,
        "claims": claims,
        "issuer_signature_verified": signature_verified,
    }


def claim_leaf(value: str) -> str:
    claim = value.strip()
    if claim.startswith("$."):
        claim = claim[2:]
    parts = [part for part in claim.split(".") if part]
    leaf = parts[-1] if parts else claim
    return leaf.replace("[*]", "").replace("[]", "")


def select_disclosures(
    all_disclosures: list[str],
    requested_claims: list[str] | None = None,
) -> list[str]:
    if requested_claims is None:
        return all_disclosures

    requested_exact = {str(claim).strip() for claim in requested_claims if str(claim).strip()}
    requested_leafs = {claim_leaf(claim) for claim in requested_exact}

    selected: list[str] = []
    for disclosure in all_disclosures:
        decoded = decode_disclosure(disclosure)
        if decoded and len(decoded) >= 3 and str(decoded[1]) in (requested_exact | requested_leafs):
            selected.append(disclosure)
            continue
        if decoded and len(decoded) == 2:
            selected.append(disclosure)
    return selected


class SDJwtVcFormatHandler:
    format_id = "sd-jwt-vc"

    def decode(self, credential: str, *, allow_untrusted_x5c: bool = False) -> dict[str, Any]:
        return decode_sd_jwt(credential, allow_untrusted_x5c=allow_untrusted_x5c)

    def claim_keys(self, decoded_credential: dict[str, Any]) -> set[str]:
        return {str(key) for key in decoded_credential.get("claims", {}).keys()}

    def matches_requested_claims(
        self,
        decoded_credential: dict[str, Any],
        requested_claims: list[str] | None,
    ) -> bool:
        if not requested_claims:
            return True

        keys = self.claim_keys(decoded_credential)
        key_leafs = {claim_leaf(key) for key in keys}
        for requested in requested_claims:
            request_key = str(requested)
            request_leaf = claim_leaf(request_key)
            if request_key not in keys and request_leaf not in key_leafs:
                return False
        return True
