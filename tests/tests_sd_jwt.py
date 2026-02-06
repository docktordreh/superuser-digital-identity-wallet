from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from superuser_digital_identity_wallet.formats.sd_jwt import (
    SDJwtVcFormatHandler,
    claim_leaf,
    decode_disclosure,
    decode_sd_jwt,
    parse_sd_jwt,
    select_disclosures,
)
import superuser_digital_identity_wallet.jwt_utils as jwt_utils
from superuser_digital_identity_wallet.jwt_utils import X5CTrustError


PROMPT_ISSUER_JWT = (
    "eyJhbGciOiJFUzI1NiIsInR5cCI6ImRjK3NkLWp3dCIsIng1YyI6WyJNSUlDSkRDQ0FjbWdBd0lCQWdJQkFUQUtCZ2d"
    "xaGtqT1BRUURBakE3TVFzd0NRWURWUVFHRXdKRVJURWFNQmdHQTFVRUNnd1JVSEp2WTJsMmFYTWdUMjVsSUVOdmNtVX"
    "hFREFPQmdOVkJBTU1CMUp2YjNRZ1EwRXdIaGNOTWpZd01qQTFNVEl3TVRJd1doY05NamN3TWpBMU1USXdNVEl3V2pCR"
    "01Rc3dDUVlEVlFRR0V3SkVSVEVhTUJnR0ExVUVDZ3dSVUhKdlkybDJhWE1nVDI1bElFTnZjbVV4R3pBWkJnTlZCQU1N"
    "RWtsemMzVmxjaUJEWlhKMGFXWnBZMkYwWlRCWk1CTUdCeXFHU000OUFnRUdDQ3FHU000OUF3RUhBMElBQkw5Slc2aW9"
    "vV1FjT0pGN0dBQ1pVdHdReElYSTFpMlZuelAwNUQ0RXR6NHVWVElBamNXRXNZU3R0YmNWNDk3LzhJa1N0UWIya3ZsU0"
    "9zUFk2OFp4VjZlamdiSXdnYTh3Q1FZRFZSMFRCQUl3QURBTEJnTlZIUThFQkFNQ0JlQXdIUVlEVlIwT0JCWUVGRWpjNk"
    "QzYzQyR1B1OGJYQ3BnOGNMd2pFSDZuTUhZR0ExVWRJd1J2TUcyQUZGbXNHVk5jb1J2R1FsNUJIREtZSUVhWU1nWjFvVC"
    "trUFRBN01Rc3dDUVlEVlFRR0V3SkVSVEVhTUJnR0ExVUVDZ3dSVUhKdlkybDJhWE1nVDI1bElFTnZjbVV4RURBT0JnTl"
    "ZCQU1NQjFKdmIzUWdRMEdDRkY4TDNzc25UK0RVcXJNNXR4Q2ZKaFFjaFFPdU1Bb0dDQ3FHU000OUJBTUNBMGtBTUVZQ0"
    "lRRE1TeFRON0lzSjhoNWdna2hNZVczMndnZDVkVTVYc2RJZzQreGoyYnlTR3dJaEFMalNNVndJUm11blk3bVRwOS8reit"
    "mU01pYklVKzRpNXYzZW9wYThzNGtrIiwiTUlJQ0x6Q0NBZFNnQXdJQkFnSVVYd3ZleXlkUDROU3Fzem0zRUo4bUZCeUZB"
    "NjR3Q2dZSUtvWkl6ajBFQXdJd096RUxNQWtHQTFVRUJoTUNSRVV4R2pBWUJnTlZCQW9NRVZCeWIyTnBkbWx6SUU5dVpT"
    "QkRiM0psTVJBd0RnWURWUVFEREFkU2IyOTBJRU5CTUI0WERUSTJNREl3TlRFeU1EQTFNMW9YRFRNMk1ESXdNekV5TURB"
    "MU0xb3dPekVMTUFrR0ExVUVCaE1DUkVVeEdqQVlCZ05WQkFvTUVWQnliMk5wZG1seklFOXVaU0JEYjNKbE1SQXdEZ1lE"
    "VlFRRERBZFNiMjkwSUVOQk1Ga3dFd1lIS29aSXpqMENBUVlJS29aSXpqMERBUWNEUWdBRXEwUzlKRFZJWDZ3WkVxVzVS"
    "K1BJc0plSHVLTE1ab1hDOXBLZWZUUXpmV250bHFoTU9pUVJGQUxMVDVEY3NlWnZTcnlVUjM3YkY5bS85czZoUTMvSWlh"
    "T0J0VENCc2pBTUJnTlZIUk1FQlRBREFRSC9NQXNHQTFVZER3UUVBd0lCQmpBZEJnTlZIUTRFRmdRVVdhd1pVMXloRzha"
    "Q1hrRWNNcGdnUnBneUJuVXdkZ1lEVlIwakJHOHdiWUFVV2F3WlUxeWhHOFpDWGtFY01wZ2dScGd5Qm5XaFA2UTlNRHN4"
    "Q3pBSkJnTlZCQVlUQWtSRk1Sb3dHQVlEVlFRS0RCRlFjbTlqYVhacGN5QlBibVVnUTI5eVpURVFNQTRHQTFVRUF3d0hV"
    "bTl2ZENCRFFZSVVYd3ZleXlkUDROU3Fzem0zRUo4bUZCeUZBNjR3Q2dZSUtvWkl6ajBFQXdJRFNRQXdSZ0loQUpRaU1V"
    "YXQxS3ZCTFlZWWZSbDcveTdPRmdIWXhoNmFBbUlJOXhROUpTVVpBaUVBNnQyZFJLK2xkYkNiWVkxbHYzRFFVYnhCdG1S"
    "aG1SZ2NTeU5oR0hCYzFnQT0iXX0.eyJpYXQiOjE3NzAyOTY3MjcsImV4cCI6MTgzMzM2ODcyNywibmJmIjoxNzcwMjk2"
    "NzI3LCJpc3MiOiJodHRwczovLzA3YmYtMmEwMi04MDcxLTNlODMtMWNjMC1jNjlkLTZiYjQtMTIyNC1kNDk4Lm5ncm9r"
    "LWZyZWUuYXBwL3NzaS9vcGVuaWQ0dmNpL2RyYWZ0LTEzLzhlNTIzZWM1LTA2ZTUtNDNkZi05MWU2LTlhZTlkZGY5NjA4"
    "MSIsImNuZiI6eyJqd2siOnsia3R5IjoiRUMiLCJjcnYiOiJQLTI1NiIsIngiOiJPbW5qU0NzQlBHd3VqMzlFRndrYmxI"
    "Z043Y3Rqa3lfOFlnSXkyYVVYckhNIiwieSI6Im0tYkpsSGczVHZ0MlNOSUxiMEhGWEttQms3NGlJTGpxVGs5ODU4Sk5j"
    "YWsifX0sInZjdCI6Imh0dHBzOi8vMDdiZi0yYTAyLTgwNzEtM2U4My0xY2MwLWM2OWQtNmJiNC0xMjI0LWQ0OTgubmdy"
    "b2stZnJlZS5hcHAvc3NpL3ZjdC92MS9iYzU3YmUyZi00MGJlLTQ0ZmMtOWY1NS1kYTZjZDczNDkyYWQvOGU1MjNlYzUt"
    "MDZlNS00M2RmLTkxZTYtOWFlOWRkZjk2MDgxIiwidmN0I2ludGVncml0eSI6InNoYTI1Ni1uRG1JemtIeVdRVmkvTyt0"
    "SjBkTHAxbCtHNUFuWk1CS2dtVmw5L1hOWVdFPSIsIl9zZCI6WyJMVEdqMU9PZVRCUnZ1SlA5VkhKU0JodXcwRFBKVzJF"
    "STRydWphSF9GcDdBIiwiWUpqMTFUWkI1WDlWekVqLWhZczdlbGwxSzNyMDJ0WjZvblRKZDhUVjlfNCIsInBOZHdIQ3oy"
    "R0E2ZzFXTS1HQ3IyVjVzcC01TTBKRDlMTndNUlpRY2VKQTgiLCJyUFUxVDJFRWhJS3ZQUlV0dHdoUktLTnN6ZTdHbUx0"
    "amJ1ODc0RW4zdEtjIiwieVExMjV0ZmNUN19Pb0t2Z3hTeDlPLUJ6Y3JDZWx2dXdDb0J1eUJUdlFUWSJdLCJfc2RfYWxn"
    "Ijoic2hhLTI1NiIsInN0YXR1cyI6eyJzdGF0dXNfbGlzdCI6eyJpZHgiOjEsInVyaSI6Imh0dHBzOi8vMDdiZi0yYTAy"
    "LTgwNzEtM2U4My0xY2MwLWM2OWQtNmJiNC0xMjI0LWQ0OTgubmdyb2stZnJlZS5hcHAvc3NpL3Jldm9jYXRpb24vdjEv"
    "bGlzdC9iMmE3YmU5NC0wMjM1LTQ2YzMtOWEzOS0zNDNjZjI5NzZjY2YifX19.hwtit4qXcnWtPmU_aFdA0XpXq5xrOs"
    "9mk2egM6CiTM6OwAxeb1BrIvkHZ15quR5KslIfp0RD0WlR-2Z--UKstA"
)
PROMPT_DISCLOSURE_EMAIL = "WyJ3THM3OU1nM2hXX1N5clhsVUZEZW1nIiwiZW1haWwiLCJqb2huQHBhcnRuZXIuY29tIl0"
PROMPT_KB_JWT = (
    "eyJhbGciOiJFUzI1NiIsInR5cCI6ImtiK2p3dCJ9.eyJpYXQiOjE3NzAyOTY3MzAsImF1ZCI6Ing1MDlfc2FuX2Ruczow"
    "N2JmLTJhMDItODA3MS0zZTgzLTFjYzAtYzY5ZC02YmI0LTEyMjQtZDQ5OC5uZ3Jvay1mcmVlLmFwcCIsIm5vbmNlIjoi"
    "MWZCbko4cnd3UUZOZmxqckZPTWZybXFhSzdkbExTSTYiLCJzZF9oYXNoIjoiLWtQcUtMZi0ydnMzMmg5VWUySjNIVk9q"
    "WUpwd0NkaV85LTRLZmNFV1BCWSJ9.48bBJ1qd9hlLPwmySmNW-hl3_dmtfvHGhUdJEo5IRfEQCw7kmQIPvydIj1SaumXv"
    "SsgxJcDkKyKUscbmYUvx7A"
)


def _b64url_json(value: object) -> str:
    payload = json.dumps(value, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")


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


def _build_signed_sd_jwt() -> tuple[str, dict[str, str]]:
    issuer_private = ec.generate_private_key(ec.SECP256R1())
    holder_private = ec.generate_private_key(ec.SECP256R1())

    issuer_jwk = _public_jwk(issuer_private)
    holder_jwk = _public_jwk(holder_private)

    issuer_payload = {
        "iss": "https://issuer.example",
        "sub": "did:example:holder",
        "cnf": {"jwk": holder_jwk},
        "_sd": ["digest-1"],
        "_sd_alg": "sha-256",
    }
    issuer_header = {
        "alg": "ES256",
        "typ": "dc+sd-jwt",
        "jwk": issuer_jwk,
    }
    issuer_jwt = jwt.encode(issuer_payload, issuer_private, algorithm="ES256", headers=issuer_header)

    disclosure_email = _b64url_json(["salt-a", "email", "alice@example.com"])
    disclosure_name = _b64url_json(["salt-b", "name", "Alice Example"])

    kb_header = {"alg": "ES256", "typ": "kb+jwt"}
    kb_payload = {"iat": int(time.time()), "nonce": "n-123", "aud": "wallet-simulator"}
    kb_jwt = jwt.encode(kb_payload, holder_private, algorithm="ES256", headers=kb_header)

    sd_jwt = f"{issuer_jwt}~{disclosure_email}~{disclosure_name}~{kb_jwt}"
    return sd_jwt, {"email": "alice@example.com", "name": "Alice Example"}


def _x5c_der_b64(private_key: ec.EllipticCurvePrivateKey) -> str:
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "DE"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Wallet Test"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Wallet Test Issuer"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
        .sign(private_key, algorithm=hashes.SHA256())
    )
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")


def _build_signed_sd_jwt_with_x5c() -> str:
    issuer_private = ec.generate_private_key(ec.SECP256R1())
    holder_private = ec.generate_private_key(ec.SECP256R1())
    holder_jwk = _public_jwk(holder_private)

    issuer_payload = {
        "iss": "https://issuer.example",
        "cnf": {"jwk": holder_jwk},
        "_sd": ["digest-1"],
        "_sd_alg": "sha-256",
    }
    issuer_header = {
        "alg": "ES256",
        "typ": "dc+sd-jwt",
        "x5c": [_x5c_der_b64(issuer_private)],
    }
    issuer_jwt = jwt.encode(issuer_payload, issuer_private, algorithm="ES256", headers=issuer_header)

    disclosure_email = _b64url_json(["salt-a", "email", "alice@example.com"])
    kb_payload = {"iat": int(time.time()), "nonce": "n-123", "aud": "wallet-simulator"}
    kb_jwt = jwt.encode(kb_payload, holder_private, algorithm="ES256", headers={"alg": "ES256", "typ": "kb+jwt"})
    return f"{issuer_jwt}~{disclosure_email}~{kb_jwt}"


def _tamper_signature(token: str) -> str:
    head, body, sig = token.split(".")
    replacement = "A" if sig[0] != "A" else "B"
    return f"{head}.{body}.{replacement}{sig[1:]}"


def test_parse_sd_jwt_uses_prompt_example_parts() -> None:
    sd_jwt = "~".join([PROMPT_ISSUER_JWT, PROMPT_DISCLOSURE_EMAIL, PROMPT_KB_JWT])
    issuer_jwt, disclosures, kb_jwt = parse_sd_jwt(sd_jwt)

    assert issuer_jwt == PROMPT_ISSUER_JWT
    assert disclosures == [PROMPT_DISCLOSURE_EMAIL]
    assert kb_jwt == PROMPT_KB_JWT


def test_decode_disclosure_from_prompt_email_entry() -> None:
    decoded = decode_disclosure(PROMPT_DISCLOSURE_EMAIL)
    assert decoded == ["wLs79Mg3hW_SyrXlUFDemg", "email", "john@partner.com"]


def test_decode_sd_jwt_verifies_signatures_and_merges_disclosures() -> None:
    sd_jwt, expected_claims = _build_signed_sd_jwt()
    decoded = decode_sd_jwt(sd_jwt)

    assert decoded["payload"]["iss"] == "https://issuer.example"
    assert decoded["kb_jwt_payload"]["aud"] == "wallet-simulator"
    assert decoded["claims"]["email"] == expected_claims["email"]
    assert decoded["claims"]["name"] == expected_claims["name"]
    assert "_sd" not in decoded["claims"]


def test_decode_sd_jwt_rejects_tampered_issuer_signature() -> None:
    sd_jwt, _ = _build_signed_sd_jwt()
    issuer_jwt, disclosures, kb_jwt = parse_sd_jwt(sd_jwt)
    tampered = "~".join([_tamper_signature(issuer_jwt), *disclosures, kb_jwt or ""])

    with pytest.raises(jwt.exceptions.InvalidTokenError):
        decode_sd_jwt(tampered)


def test_select_disclosures_filters_by_claim_names() -> None:
    email = _b64url_json(["salt-a", "email", "alice@example.com"])
    age = _b64url_json(["salt-b", "age", 30])
    arr = _b64url_json(["salt-c", {"foo": "bar"}])

    selected = select_disclosures([email, age, arr], requested_claims=["email"])
    assert selected == [email, arr]


def test_claim_leaf_and_handler_requested_claim_match() -> None:
    sd_jwt, _ = _build_signed_sd_jwt()
    decoded = decode_sd_jwt(sd_jwt)
    handler = SDJwtVcFormatHandler()

    assert claim_leaf("$.a.b[*].email") == "email"
    assert handler.matches_requested_claims(decoded, ["$.person.email"])
    assert not handler.matches_requested_claims(decoded, ["missing_claim"])


def test_decode_sd_jwt_verifies_via_x5c_when_no_jwk_or_jwks(monkeypatch: pytest.MonkeyPatch) -> None:
    sd_jwt = _build_signed_sd_jwt_with_x5c()
    issuer_jwt, _, _ = parse_sd_jwt(sd_jwt)
    issuer_header = jwt.get_unverified_header(issuer_jwt)
    trusted_root = x509.load_der_x509_certificate(base64.b64decode(issuer_header["x5c"][0]))
    monkeypatch.setattr(jwt_utils, "_load_trusted_roots_from_env", lambda: [trusted_root])

    monkeypatch.setattr(
        "superuser_digital_identity_wallet.formats.sd_jwt.resolve_jwks_for_issuer",
        lambda issuer: (_ for _ in ()).throw(RuntimeError("jwks should not be called")),
    )

    decoded = decode_sd_jwt(sd_jwt)
    assert decoded["payload"]["iss"] == "https://issuer.example"
    assert decoded["claims"]["email"] == "alice@example.com"


def test_decode_sd_jwt_can_fallback_to_unverified_payload_on_x5c_trust_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sd_jwt = _build_signed_sd_jwt_with_x5c()

    def _raise_x5c_trust_error(*args, **kwargs):
        raise X5CTrustError("untrusted issuer x5c")

    monkeypatch.setattr(
        "superuser_digital_identity_wallet.formats.sd_jwt.verify_jwt_with_x5c",
        _raise_x5c_trust_error,
    )

    with pytest.raises(X5CTrustError):
        decode_sd_jwt(sd_jwt)

    decoded = decode_sd_jwt(sd_jwt, allow_untrusted_x5c=True)
    assert decoded["payload"]["iss"] == "https://issuer.example"
    assert decoded["issuer_signature_verified"] is False
