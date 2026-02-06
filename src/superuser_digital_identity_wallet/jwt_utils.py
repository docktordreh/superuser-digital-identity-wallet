from __future__ import annotations

import base64
import json
import logging
import os
import ssl
import warnings
from typing import Any
from urllib.parse import urlparse

import jwt
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.utils import CryptographyDeprecationWarning


_ISSUER_JWKS_CACHE: dict[str, dict[str, Any]] = {}
_CLIENT_JWKS_CACHE: dict[str, dict[str, Any]] = {}
_SYSTEM_TRUSTED_ROOTS_CACHE: list[x509.Certificate] | None = None
_LOGGER = logging.getLogger(__name__)


class X5CTrustError(RuntimeError):
    """Raised when x5c chain trust anchor validation fails."""

WELL_KNOWN_SEGMENT = ".well-known"
WELL_KNOWN_CREDENTIAL_ISSUER_PATH = "/.well-known/openid-credential-issuer"
WELL_KNOWN_OPENID_CONFIGURATION_PATH = "/.well-known/openid-configuration"
WELL_KNOWN_OAUTH_AUTHORIZATION_SERVER_PATH = "/.well-known/oauth-authorization-server"


def _b64url_json_decode(value: str) -> dict[str, Any]:
    padded = value + "=" * (-len(value) % 4)
    decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
    parsed = json.loads(decoded)
    if not isinstance(parsed, dict):
        raise ValueError("JWT segment is not a JSON object")
    return parsed


def parse_unverified_jwt_payload(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Expected compact JWT format")
    return _b64url_json_decode(parts[1])


def parse_unverified_jwt_header(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Expected compact JWT format")
    return _b64url_json_decode(parts[0])


def _verify_algorithms(header: dict[str, Any]) -> list[str]:
    alg = str(header.get("alg", "")).strip()
    if not alg or alg.lower() == "none":
        raise ValueError("Unsupported JWT algorithm")
    return [alg]


def _select_jwk(jwks: dict[str, Any], header: dict[str, Any]) -> dict[str, Any]:
    keys = jwks.get("keys")
    if not isinstance(keys, list) or not keys:
        raise ValueError("JWKS does not contain keys")

    kid = str(header.get("kid", "")).strip()
    if kid:
        by_kid = [key for key in keys if isinstance(key, dict) and key.get("kid") == kid]
        if by_kid:
            return by_kid[0]

    alg = str(header.get("alg", "")).strip()
    if alg:
        by_alg = [
            key
            for key in keys
            if isinstance(key, dict) and (not key.get("alg") or str(key.get("alg")) == alg)
        ]
        if by_alg:
            return by_alg[0]

    first = keys[0]
    if not isinstance(first, dict):
        raise ValueError("JWKS key is malformed")
    return first


def verify_jwt_with_jwk(
    token: str,
    jwk: dict[str, Any],
    *,
    audience: str | None = None,
    issuer: str | None = None,
    header: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    resolved_header = header if header is not None else parse_unverified_jwt_header(token)
    key = jwt.PyJWK.from_dict(jwk).key
    payload = jwt.decode(
        token,
        key=key,
        algorithms=_verify_algorithms(resolved_header),
        audience=audience,
        issuer=issuer,
        options={"verify_aud": audience is not None},
    )
    if not isinstance(payload, dict):
        raise ValueError("Verified JWT payload is not an object")
    return resolved_header, payload


def verify_jwt_with_jwks(
    token: str,
    jwks: dict[str, Any],
    *,
    audience: str | None = None,
    issuer: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    header = parse_unverified_jwt_header(token)
    jwk = _select_jwk(jwks, header)
    return verify_jwt_with_jwk(
        token,
        jwk,
        audience=audience,
        issuer=issuer,
        header=header,
    )


def _load_x509_der(encoded: str) -> x509.Certificate:
    der = base64.b64decode(encoded)
    return x509.load_der_x509_certificate(der)


def _load_pem_certificates(pem_blob: str) -> list[x509.Certificate]:
    certificates: list[x509.Certificate] = []
    marker = "-----END CERTIFICATE-----"
    chunks = pem_blob.split(marker)
    for chunk in chunks:
        if "-----BEGIN CERTIFICATE-----" not in chunk:
            continue
        pem = (chunk + marker).encode("utf-8")
        certificates.append(x509.load_pem_x509_certificate(pem))
    return certificates


def _verify_certificate_signature(child: x509.Certificate, issuer_public_key: Any) -> None:
    hash_algorithm = child.signature_hash_algorithm
    if hash_algorithm is None:
        raise ValueError("Certificate signature hash algorithm is missing")

    if isinstance(issuer_public_key, rsa.RSAPublicKey):
        issuer_public_key.verify(
            child.signature,
            child.tbs_certificate_bytes,
            padding.PKCS1v15(),
            hash_algorithm,
        )
        return
    if isinstance(issuer_public_key, ec.EllipticCurvePublicKey):
        issuer_public_key.verify(
            child.signature,
            child.tbs_certificate_bytes,
            ec.ECDSA(hash_algorithm),
        )
        return
    raise ValueError(f"Unsupported certificate public key type: {type(issuer_public_key)}")


def _cert_summary(certificate: x509.Certificate) -> str:
    subject = certificate.subject.rfc4514_string() or "<empty-subject>"
    issuer = certificate.issuer.rfc4514_string() or "<empty-issuer>"
    fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
    return f"subject='{subject}', issuer='{issuer}', sha256={fingerprint}"


def _is_x5c_trace_enabled() -> bool:
    value = os.environ.get("SUPERUSER_DIGITAL_IDENTITY_WALLET_LOG_X5C", "").strip().lower()
    return value in {"1", "true", "yes", "on"}


def _log_x5c(message: str, *args: object) -> None:
    if _is_x5c_trace_enabled():
        _LOGGER.warning(message, *args)
        return
    _LOGGER.info(message, *args)


def _load_trusted_roots_from_env() -> list[x509.Certificate]:
    roots_file = os.environ.get("SUPERUSER_DIGITAL_IDENTITY_WALLET_TRUSTED_ROOT_CA_FILE", "").strip()
    if not roots_file:
        return []

    roots: list[x509.Certificate] = []
    for path in [item.strip() for item in roots_file.split(",") if item.strip()]:
        with open(path, encoding="utf-8") as handle:
            pem_blob = handle.read()
        roots.extend(_load_pem_certificates(pem_blob))
    return roots


def _load_system_trusted_roots() -> list[x509.Certificate]:
    global _SYSTEM_TRUSTED_ROOTS_CACHE
    if _SYSTEM_TRUSTED_ROOTS_CACHE is not None:
        return _SYSTEM_TRUSTED_ROOTS_CACHE

    roots: list[x509.Certificate] = []
    try:
        context = ssl.create_default_context()
        for der in context.get_ca_certs(binary_form=True):
            cert = _load_der_certificate_with_compat_warnings_ignored(der)
            if cert is not None:
                roots.append(cert)
    except Exception:
        roots = []

    if not roots:
        try:
            import certifi

            certifi_context = ssl.create_default_context(cafile=certifi.where())
            for der in certifi_context.get_ca_certs(binary_form=True):
                cert = _load_der_certificate_with_compat_warnings_ignored(der)
                if cert is not None:
                    roots.append(cert)
        except Exception:
            roots = []

    _SYSTEM_TRUSTED_ROOTS_CACHE = roots
    return roots


def _load_der_certificate_with_compat_warnings_ignored(der: bytes) -> x509.Certificate | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", category=CryptographyDeprecationWarning)
            return x509.load_der_x509_certificate(der)
    except Exception:
        return None


def _is_certificate_trusted_by_roots(certificate: x509.Certificate, roots: list[x509.Certificate]) -> bool:
    for root in roots:
        if certificate.fingerprint(hashes.SHA256()) == root.fingerprint(hashes.SHA256()):
            return True
        try:
            _verify_certificate_signature(certificate, root.public_key())
            return True
        except Exception:
            continue
    return False


def _verify_x5c_chain_if_trusted_roots_present(chain: list[x509.Certificate]) -> None:
    for index, certificate in enumerate(chain):
        _log_x5c("x5c[%s]: %s", index, _cert_summary(certificate))

    for index in range(len(chain) - 1):
        _verify_certificate_signature(chain[index], chain[index + 1].public_key())

    env_roots = _load_trusted_roots_from_env()
    if not env_roots:
        _log_x5c(
            "x5c trust anchor check skipped: SUPERUSER_DIGITAL_IDENTITY_WALLET_TRUSTED_ROOT_CA_FILE is not configured"
        )
        return

    top = chain[-1]
    if _is_certificate_trusted_by_roots(top, env_roots):
        _log_x5c("x5c trust anchor matched configured roots: %s", _cert_summary(top))
        return

    system_roots = _load_system_trusted_roots()
    if _is_certificate_trusted_by_roots(top, system_roots):
        _log_x5c("x5c trust anchor matched system trust store: %s", _cert_summary(top))
        return

    raise X5CTrustError(
        "JWT x5c chain is not trusted by configured roots or system trust store. "
        "Configure SUPERUSER_DIGITAL_IDENTITY_WALLET_TRUSTED_ROOT_CA_FILE with the root CA PEM if needed."
    )


def verify_jwt_with_x5c(
    token: str,
    x5c_chain: list[str],
    *,
    audience: str | None = None,
    issuer: str | None = None,
    header: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if not x5c_chain:
        raise ValueError("x5c chain is empty")

    _log_x5c("verifying JWT with x5c chain length=%s", len(x5c_chain))
    resolved_header = header if header is not None else parse_unverified_jwt_header(token)
    certificates = [_load_x509_der(item) for item in x5c_chain]
    _verify_x5c_chain_if_trusted_roots_present(certificates)
    leaf_public_key = certificates[0].public_key()
    if not isinstance(leaf_public_key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
        raise ValueError(f"Unsupported x5c leaf public key type: {type(leaf_public_key)}")
    payload = jwt.decode(
        token,
        key=leaf_public_key,
        algorithms=_verify_algorithms(resolved_header),
        audience=audience,
        issuer=issuer,
        options={"verify_aud": audience is not None},
    )
    if not isinstance(payload, dict):
        raise ValueError("Verified JWT payload is not an object")
    return resolved_header, payload


def _http_get_json(url: str) -> dict[str, Any]:
    response = requests.get(url, timeout=30)
    response.raise_for_status()
    parsed = response.json()
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object from {url}")
    return parsed


def _metadata_candidate_urls(identifier: str) -> list[str]:
    if WELL_KNOWN_SEGMENT in identifier:
        return [identifier]

    parsed = urlparse(identifier)
    if not (parsed.scheme and parsed.netloc):
        return []

    host = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path or ""
    urls = [
        identifier.rstrip("/") + WELL_KNOWN_CREDENTIAL_ISSUER_PATH,
        host + WELL_KNOWN_CREDENTIAL_ISSUER_PATH,
        host + WELL_KNOWN_OPENID_CONFIGURATION_PATH,
        host + WELL_KNOWN_OAUTH_AUTHORIZATION_SERVER_PATH,
    ]
    if path and path != "/":
        urls.extend(
            [
                host + WELL_KNOWN_CREDENTIAL_ISSUER_PATH + path,
                host + WELL_KNOWN_OPENID_CONFIGURATION_PATH + path,
                host + WELL_KNOWN_OAUTH_AUTHORIZATION_SERVER_PATH + path,
            ]
        )

    seen: set[str] = set()
    deduped: list[str] = []
    for url in urls:
        if url in seen:
            continue
        seen.add(url)
        deduped.append(url)
    return deduped


def _jwks_from_document(document: dict[str, Any]) -> dict[str, Any] | None:
    if isinstance(document.get("keys"), list):
        return document

    jwks = document.get("jwks")
    if isinstance(jwks, dict) and isinstance(jwks.get("keys"), list):
        return jwks

    jwks_uri = document.get("jwks_uri")
    if isinstance(jwks_uri, str) and jwks_uri:
        return _http_get_json(jwks_uri)

    return None


def resolve_jwks_for_issuer(issuer: str) -> dict[str, Any]:
    cached = _ISSUER_JWKS_CACHE.get(issuer)
    if cached is not None:
        return cached

    errors: list[str] = []
    for url in _metadata_candidate_urls(issuer):
        try:
            metadata = _http_get_json(url)
            jwks = _jwks_from_document(metadata)
            if jwks is None:
                errors.append(f"{url} (missing jwks/jwks_uri)")
                continue
            _ISSUER_JWKS_CACHE[issuer] = jwks
            return jwks
        except Exception as exc:
            errors.append(f"{url} ({exc})")

    detail = ", ".join(errors)
    raise RuntimeError(f"Unable to resolve issuer JWKS for {issuer}. Tried: {detail}")


def resolve_jwks_for_client(client_id: str) -> dict[str, Any]:
    cached = _CLIENT_JWKS_CACHE.get(client_id)
    if cached is not None:
        return cached

    errors: list[str] = []
    candidate_urls: list[str] = []
    parsed = urlparse(client_id)
    if parsed.scheme and parsed.netloc:
        candidate_urls.append(client_id)
        candidate_urls.extend(_metadata_candidate_urls(client_id))

    seen: set[str] = set()
    for url in candidate_urls:
        if url in seen:
            continue
        seen.add(url)
        try:
            document = _http_get_json(url)
            jwks = _jwks_from_document(document)
            if jwks is None:
                errors.append(f"{url} (missing jwks/jwks_uri)")
                continue
            _CLIENT_JWKS_CACHE[client_id] = jwks
            return jwks
        except Exception as exc:
            errors.append(f"{url} ({exc})")

    detail = ", ".join(errors)
    raise RuntimeError(f"Unable to resolve client JWKS for {client_id}. Tried: {detail}")
