from __future__ import annotations

import base64
import json
from urllib.parse import quote

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from superuser_digital_identity_wallet.protocols.oid4vp import (
    _build_presentation_submission,
    extract_credential_query_and_requested_claims,
    parse_presentation_request_uri,
)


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


def test_extract_claims_from_dcql_query() -> None:
    auth_request = {
        "dcql_query": {
            "credentials": [
                {
                    "id": "cred-id",
                    "claims": [{"path": ["$.person.email", "$.person.name"]}],
                }
            ]
        }
    }

    query_id, requested_claims, request_format = extract_credential_query_and_requested_claims(auth_request)

    assert query_id == "cred-id"
    assert requested_claims == ["email", "name"]
    assert request_format == "dcql"


def test_extract_claims_from_presentation_definition() -> None:
    auth_request = {
        "presentation_definition": {
            "input_descriptors": [
                {
                    "id": "descriptor-1",
                    "constraints": {
                        "fields": [{"path": ["$.credentialSubject.familyName"]}],
                    },
                }
            ]
        }
    }

    query_id, requested_claims, request_format = extract_credential_query_and_requested_claims(auth_request)

    assert query_id == "descriptor-1"
    assert requested_claims == ["familyName"]
    assert request_format == "presentation_definition"


def test_parse_inline_presentation_request_uri() -> None:
    pd = {"id": "pd-1", "input_descriptors": [{"id": "desc-1", "constraints": {"fields": []}}]}
    uri = (
        "openid-vc://?client_id=https%3A%2F%2Fverifier.example"
        "&response_uri=https%3A%2F%2Fverifier.example%2Fcallback"
        f"&presentation_definition={quote(json.dumps(pd))}"
    )

    parsed = parse_presentation_request_uri(uri)
    assert parsed["client_id"] == "https://verifier.example"
    assert parsed["presentation_definition"]["id"] == "pd-1"


def test_parse_request_object_jwt_from_query_param() -> None:
    verifier_key = ec.generate_private_key(ec.SECP256R1())
    verifier_jwk = _public_jwk(verifier_key)
    client_id = "https://verifier.example/client"
    payload = {
        "iss": client_id,
        "client_id": client_id,
        "response_uri": "https://verifier.example/callback",
        "nonce": "nonce-123",
    }
    headers = {"alg": "ES256", "typ": "JWT", "jwk": verifier_jwk}
    request_object_jwt = jwt.encode(payload, verifier_key, algorithm="ES256", headers=headers)
    uri = f"openid-vc://?request={quote(request_object_jwt)}"

    parsed = parse_presentation_request_uri(uri)

    assert parsed["client_id"] == client_id
    assert parsed["nonce"] == "nonce-123"


def test_build_presentation_submission_descriptor_map() -> None:
    presentation_definition = {
        "id": "pd-123",
        "input_descriptors": [{"id": "a"}, {"id": "b"}],
    }

    submission = _build_presentation_submission(presentation_definition)

    assert submission["definition_id"] == "pd-123"
    assert submission["descriptor_map"][0]["path"] == "$[0]"
    assert submission["descriptor_map"][1]["path"] == "$[1]"
