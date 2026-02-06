from __future__ import annotations

import base64
import json
from typing import Any

import jwt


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


def _decode_kb_jwt(kb_jwt_raw: str | None) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not kb_jwt_raw:
        return None, None

    try:
        kb_jwt_header = jwt.get_unverified_header(kb_jwt_raw)
        kb_jwt_payload = jwt.decode(kb_jwt_raw, options={"verify_signature": False})
        return kb_jwt_header, kb_jwt_payload
    except Exception:
        return None, None


def _merge_claims(payload: dict[str, Any], disclosed_claims: dict[str, Any]) -> dict[str, Any]:
    claims = {key: value for key, value in payload.items() if key not in ("_sd", "_sd_alg")}
    claims.update(disclosed_claims)
    return claims


def decode_sd_jwt(sd_jwt_credential: str) -> dict[str, Any]:
    issuer_jwt, disclosures_raw, kb_jwt_raw = parse_sd_jwt(sd_jwt_credential)
    header = jwt.get_unverified_header(issuer_jwt)
    payload = jwt.decode(issuer_jwt, options={"verify_signature": False})

    decoded_disclosures, disclosed_claims = _decode_disclosures(disclosures_raw)
    kb_jwt_header, kb_jwt_payload = _decode_kb_jwt(kb_jwt_raw)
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

    def decode(self, credential: str) -> dict[str, Any]:
        return decode_sd_jwt(credential)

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
