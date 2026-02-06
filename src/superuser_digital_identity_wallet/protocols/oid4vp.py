from __future__ import annotations

import hashlib
import json
import time
from urllib.parse import parse_qs, unquote, urlparse

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import ec

from superuser_digital_identity_wallet.formats.sd_jwt import (
    b64url,
    claim_leaf,
    decode_sd_jwt,
    parse_sd_jwt,
    select_disclosures,
)
from superuser_digital_identity_wallet.jwt_utils import (
    parse_unverified_jwt_header,
    parse_unverified_jwt_payload,
    resolve_jwks_for_client,
    verify_jwt_with_x5c,
    verify_jwt_with_jwk,
    verify_jwt_with_jwks,
)


def _sha256_b64url(data: str) -> str:
    return b64url(hashlib.sha256(data.encode("utf-8")).digest())


def _ec_public_jwk(pub: ec.EllipticCurvePublicKey) -> dict[str, str]:
    nums = pub.public_numbers()
    x = nums.x.to_bytes(32, "big")
    y = nums.y.to_bytes(32, "big")
    return {"kty": "EC", "crv": "P-256", "x": b64url(x), "y": b64url(y)}


def _http_get_json(url: str) -> dict:
    response = requests.get(url, timeout=30)
    response.raise_for_status()
    return response.json()


def _verify_request_object_jwt(
    raw_jwt: str,
    client_id_hint: str | None = None,
    client_jwks_hint: str | None = None,
) -> dict:
    header = parse_unverified_jwt_header(raw_jwt)
    payload_hint = parse_unverified_jwt_payload(raw_jwt)
    resolved_client_id = client_id_hint
    if not resolved_client_id and isinstance(payload_hint.get("client_id"), str):
        resolved_client_id = payload_hint["client_id"]

    header_jwk = header.get("jwk")
    if isinstance(header_jwk, dict):
        _, payload = verify_jwt_with_jwk(
            raw_jwt,
            header_jwk,
            issuer=resolved_client_id,
            header=header,
        )
        return payload

    header_x5c = header.get("x5c")
    if isinstance(header_x5c, list) and header_x5c:
        _, payload = verify_jwt_with_x5c(
            raw_jwt,
            header_x5c,
            issuer=None,
            header=header,
        )
        payload_client_id = payload.get("client_id")
        if (
            resolved_client_id
            and isinstance(payload_client_id, str)
            and payload_client_id != resolved_client_id
        ):
            raise RuntimeError(
                "Request object client_id mismatch between URI hint and signed payload"
            )
        return payload

    if not resolved_client_id:
        raise RuntimeError(
            "Cannot verify request object JWT signature: missing client_id and header jwk"
        )

    try:
        client_jwks = resolve_jwks_for_client(resolved_client_id)
    except RuntimeError:
        if not client_jwks_hint:
            raise
        client_jwks = resolve_jwks_for_client(client_jwks_hint)
    _, payload = verify_jwt_with_jwks(raw_jwt, client_jwks, issuer=resolved_client_id)
    return payload


def _parse_inline_auth_request(query: dict[str, list[str]]) -> dict:
    auth_request: dict = {}
    for key in [
        "client_id",
        "response_uri",
        "response_type",
        "nonce",
        "state",
        "presentation_definition",
        "dcql_query",
    ]:
        if key not in query:
            continue
        value = query[key][0]
        if key in ["presentation_definition", "dcql_query"]:
            auth_request[key] = json.loads(unquote(value))
            continue
        auth_request[key] = value

    if "presentation_definition_uri" in query:
        pd_uri = query["presentation_definition_uri"][0]
        auth_request["presentation_definition"] = _http_get_json(pd_uri)

    return auth_request


def parse_presentation_request_uri(uri: str) -> dict:
    parsed = urlparse(uri)
    query = parse_qs(parsed.query)
    client_id_hint = query.get("client_id", [None])[0]

    if "request_uri" in query:
        request_uri = query["request_uri"][0]
        response = requests.get(request_uri, timeout=30)
        response.raise_for_status()
        content_type = response.headers.get("Content-Type", "")
        if "application/json" in content_type:
            return response.json()
        return _verify_request_object_jwt(
            response.text,
            client_id_hint=client_id_hint,
            client_jwks_hint=request_uri,
        )

    if "request" in query:
        raw = unquote(query["request"][0])
        return _verify_request_object_jwt(raw, client_id_hint=client_id_hint)

    return _parse_inline_auth_request(query)


def _extract_dcql_credential_claims(credentials: list[dict]) -> list[str] | None:
    claims_spec = credentials[0].get("claims", []) if credentials else []
    if not claims_spec:
        return None

    requested_claims: list[str] = []
    for claim in claims_spec:
        if not isinstance(claim, dict) or "path" not in claim:
            continue
        path_value = claim.get("path")
        if not isinstance(path_value, list) or not path_value:
            continue

        if all(isinstance(segment, str) for segment in path_value):
            path_segments = [segment for segment in path_value if segment]
            if not path_segments:
                continue

            treat_as_multiple_paths = len(path_segments) > 1 and any(
                segment.startswith("$") or "." in segment or "[" in segment
                for segment in path_segments
            )
            if treat_as_multiple_paths:
                requested_claims.extend(claim_leaf(segment) for segment in path_segments)
                continue

            requested_claims.append(claim_leaf(".".join(path_segments)))
            continue

        for path in path_value:
            if isinstance(path, list):
                segments = [str(segment) for segment in path if str(segment)]
                if segments:
                    requested_claims.append(claim_leaf(".".join(segments)))
                continue
            requested_claims.append(claim_leaf(str(path)))
    return requested_claims


def _extract_presentation_definition_claims(input_descriptors: list[dict]) -> list[str] | None:
    def _descriptor_paths(descriptor: dict) -> list[str]:
        constraints = descriptor.get("constraints", {})
        fields = constraints.get("fields", [])
        paths: list[str] = []
        for field in fields:
            paths.extend([claim_leaf(str(path)) for path in field.get("path", [])])
        return paths

    requested_claims: list[str] = []
    for descriptor in input_descriptors:
        requested_claims.extend(_descriptor_paths(descriptor))
    if not requested_claims:
        return None
    return requested_claims


def _extract_from_dcql(
    dcql_query: dict,
    requested_claims: list[str] | None,
) -> tuple[str | None, list[str] | None]:
    credentials = dcql_query.get("credentials", [])
    if not credentials:
        return None, requested_claims

    credential_query_id = credentials[0].get("id")
    if requested_claims is not None:
        return credential_query_id, requested_claims
    return credential_query_id, _extract_dcql_credential_claims(credentials)


def _extract_from_presentation_definition(
    presentation_definition: dict,
    requested_claims: list[str] | None,
) -> tuple[str | None, list[str] | None]:
    input_descriptors = presentation_definition.get("input_descriptors", [])
    if not input_descriptors:
        return None, requested_claims

    credential_query_id = input_descriptors[0].get("id")
    if requested_claims is not None:
        return credential_query_id, requested_claims
    return credential_query_id, _extract_presentation_definition_claims(input_descriptors)


def extract_credential_query_and_requested_claims(
    auth_request: dict,
    requested_claims: list[str] | None = None,
) -> tuple[str | None, list[str] | None, str]:
    presentation_definition = auth_request.get("presentation_definition", {})
    dcql_query = auth_request.get("dcql_query", {})

    credential_query_id = None
    request_format = "presentation_definition"

    if dcql_query:
        request_format = "dcql"
        credential_query_id, requested_claims = _extract_from_dcql(dcql_query, requested_claims)

    if not credential_query_id and presentation_definition:
        credential_query_id, requested_claims = _extract_from_presentation_definition(
            presentation_definition,
            requested_claims,
        )

    return credential_query_id, requested_claims, request_format


def _build_kb_jwt(
    sd_jwt_with_disclosures: str,
    audience: str,
    nonce: str,
    holder_priv: ec.EllipticCurvePrivateKey,
) -> str:
    header = {"typ": "kb+jwt", "alg": "ES256"}
    payload = {
        "iat": int(time.time()),
        "aud": audience,
        "nonce": nonce,
        "sd_hash": _sha256_b64url(sd_jwt_with_disclosures),
    }
    token = jwt.encode(payload, holder_priv, algorithm="ES256", headers=header)
    return token.decode("utf-8") if isinstance(token, bytes) else token


def _build_vp_token(
    sd_jwt_credential: str,
    audience: str,
    nonce: str,
    holder_priv: ec.EllipticCurvePrivateKey | None,
    requested_claims: list[str] | None,
    skip_kb_jwt: bool,
) -> str:
    issuer_jwt, all_disclosures, _ = parse_sd_jwt(sd_jwt_credential)
    selected_disclosures = select_disclosures(all_disclosures, requested_claims)

    sd_jwt_presentation = issuer_jwt + "~"
    if selected_disclosures:
        sd_jwt_presentation = issuer_jwt + "~" + "~".join(selected_disclosures) + "~"

    if skip_kb_jwt or holder_priv is None:
        return sd_jwt_presentation
    kb_jwt = _build_kb_jwt(sd_jwt_presentation, audience, nonce, holder_priv)
    return sd_jwt_presentation + kb_jwt


def _build_presentation_submission(presentation_definition: dict) -> dict:
    descriptors = presentation_definition.get("input_descriptors", [])
    descriptor_map = []
    for index, descriptor in enumerate(descriptors):
        descriptor_map.append(
            {
                "id": descriptor["id"],
                "format": "vc+sd-jwt",
                "path": "$" if len(descriptors) == 1 else f"$[{index}]",
            }
        )

    return {
        "id": f"presentation_submission_{int(time.time())}",
        "definition_id": presentation_definition.get("id", "unknown"),
        "descriptor_map": descriptor_map,
    }


def _submit_vp(
    response_uri: str,
    vp_token: str,
    presentation_submission: dict | None,
    state: str | None,
    credential_query_id: str | None,
    use_dcql: bool,
) -> dict:
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if use_dcql:
        if not credential_query_id:
            raise ValueError("credential_query_id required for DCQL")
        data = {"vp_token": json.dumps({credential_query_id: [vp_token]})}
    else:
        if not presentation_submission:
            raise ValueError("presentation_submission required for Presentation Exchange")
        data = {
            "vp_token": json.dumps([vp_token]),
            "presentation_submission": json.dumps(presentation_submission),
        }

    if state:
        data["state"] = state

    response = requests.post(response_uri, data=data, headers=headers, timeout=30)
    if response.status_code >= 400:
        raise RuntimeError(f"VP submission failed: {response.status_code} - {response.text}")

    try:
        return response.json()
    except Exception:
        return {"status": "success", "raw": response.text}


def present_sd_jwt_credential(
    presentation_request_uri: str,
    sd_jwt_credential: str,
    holder_priv: ec.EllipticCurvePrivateKey,
    requested_claims: list[str] | None = None,
) -> dict:
    auth_request = parse_presentation_request_uri(presentation_request_uri)
    client_id = auth_request.get("client_id", "")
    response_uri = auth_request.get("response_uri") or auth_request.get("redirect_uri", "")
    nonce = auth_request.get("nonce", "")
    state = auth_request.get("state")
    presentation_definition = auth_request.get("presentation_definition", {})
    dcql_query = auth_request.get("dcql_query", {})

    if not response_uri:
        raise RuntimeError("No response_uri in presentation request")

    credential_query_id, requested_claims, _ = extract_credential_query_and_requested_claims(
        auth_request=auth_request,
        requested_claims=requested_claims,
    )

    decoded_sd_jwt = decode_sd_jwt(sd_jwt_credential)
    has_cnf = "cnf" in decoded_sd_jwt.get("payload", {})
    skip_kb_jwt = not has_cnf

    vp_token = _build_vp_token(
        sd_jwt_credential=sd_jwt_credential,
        audience=client_id or response_uri,
        nonce=nonce,
        holder_priv=holder_priv,
        requested_claims=requested_claims,
        skip_kb_jwt=skip_kb_jwt,
    )

    use_dcql = bool(dcql_query)
    presentation_submission = None if use_dcql else _build_presentation_submission(presentation_definition)

    return _submit_vp(
        response_uri=response_uri,
        vp_token=vp_token,
        presentation_submission=presentation_submission,
        state=state,
        credential_query_id=credential_query_id,
        use_dcql=use_dcql,
    )
