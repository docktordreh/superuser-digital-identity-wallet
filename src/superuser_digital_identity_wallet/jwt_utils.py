from __future__ import annotations

import base64
import json
import logging
import os
import ssl
import warnings
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlparse

import jwt
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.utils import CryptographyDeprecationWarning

from superuser_digital_identity_wallet.config import config_bool, config_value


_ISSUER_JWKS_CACHE: dict[str, dict[str, Any]] = {}
_CLIENT_JWKS_CACHE: dict[str, dict[str, Any]] = {}
_SYSTEM_TRUSTED_ROOTS_CACHE: list[x509.Certificate] | None = None
_TSL_TRUSTED_ANCHORS_CACHE: list[x509.Certificate] | None = None
_LOGGER = logging.getLogger(__name__)


class X5CTrustError(RuntimeError):
    """Raised when x5c chain trust anchor validation fails."""


TSL_NS = "http://uri.etsi.org/02231/v2#"
DS_NS = "http://www.w3.org/2000/09/xmldsig#"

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


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_or_config_bool(env_name: str, config_path: str, default: bool = False) -> bool:
    if os.environ.get(env_name) is not None:
        return _env_bool(env_name, default=default)
    return config_bool(config_path, default=default)


def _path_entries_from_raw(value: Any) -> list[str]:
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def _is_x5c_trace_enabled() -> bool:
    return _env_or_config_bool(
        "SUPERUSER_DIGITAL_IDENTITY_WALLET_LOG_X5C",
        "log.x5c",
        default=False,
    )


def _log_x5c(message: str, *args: object) -> None:
    if _is_x5c_trace_enabled():
        _LOGGER.warning(message, *args)
        return
    _LOGGER.info(message, *args)


def _load_trusted_roots_from_env() -> list[x509.Certificate]:
    configured_roots = os.environ.get("SUPERUSER_DIGITAL_IDENTITY_WALLET_TRUSTED_ROOT_CA_FILE")
    if configured_roots is None:
        root_paths = _path_entries_from_raw(config_value("trust.pins", []))
    else:
        root_paths = _path_entries_from_raw(configured_roots)

    if not root_paths:
        return []

    roots: list[x509.Certificate] = []
    for path in root_paths:
        with open(path, encoding="utf-8") as handle:
            pem_blob = handle.read()
        roots.extend(_load_pem_certificates(pem_blob))
    return roots


def _load_der_certificate_from_base64(encoded: str) -> x509.Certificate | None:
    try:
        der = base64.b64decode(encoded)
        return _load_der_certificate_with_compat_warnings_ignored(der)
    except Exception:
        return None


def _dedupe_certificates(certificates: list[x509.Certificate]) -> list[x509.Certificate]:
    deduped: list[x509.Certificate] = []
    seen: set[str] = set()
    for certificate in certificates:
        fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        deduped.append(certificate)
    return deduped


def _read_bytes_from_file_or_url(path: str | None, url: str | None) -> bytes | None:
    if path:
        with open(path, "rb") as handle:
            return handle.read()

    if not url:
        return None

    response = requests.get(url, timeout=30)
    response.raise_for_status()
    return response.content


def _load_trust_list_signer_pins() -> list[x509.Certificate]:
    signer_pins_raw = os.environ.get("SUPERUSER_DIGITAL_IDENTITY_WALLET_TRUST_LIST_SIGNER_CERT_FILE")
    if signer_pins_raw is None:
        signer_paths = _path_entries_from_raw(config_value("trust.tsl_signer_pins", []))
    else:
        signer_paths = _path_entries_from_raw(signer_pins_raw)

    if not signer_paths:
        return []

    certificates: list[x509.Certificate] = []
    for path in signer_paths:
        with open(path, encoding="utf-8") as handle:
            certificates.extend(_load_pem_certificates(handle.read()))
    return _dedupe_certificates(certificates)


def _verify_trust_list_xml_signature(tsl_xml: bytes, signer_pins: list[x509.Certificate]) -> None:
    if not signer_pins:
        raise RuntimeError(
            "Trust list is configured but trust list signer pins are missing. "
            "Configure SUPERUSER_DIGITAL_IDENTITY_WALLET_TRUST_LIST_SIGNER_CERT_FILE."
        )

    try:
        from signxml.exceptions import InvalidSignature
        from signxml.verifier import XMLVerifier
    except Exception as exc:
        raise RuntimeError("Missing dependency for XML trust list verification: install signxml") from exc

    verification_errors: list[str] = []
    for pin in signer_pins:
        cert_pem = pin.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        try:
            XMLVerifier().verify(tsl_xml, x509_cert=cert_pem, expect_references=False)
            return
        except InvalidSignature as exc:
            verification_errors.append(str(exc))
        except Exception as exc:
            verification_errors.append(str(exc))

    detail = verification_errors[-1] if verification_errors else "signature mismatch"
    raise RuntimeError(f"Trust list XML signature validation failed against configured signer pins: {detail}")


def _extract_tsl_trust_anchors(tsl_xml: bytes) -> list[x509.Certificate]:
    root = ET.fromstring(tsl_xml)

    direct_path = (
        f".//{{{TSL_NS}}}ServiceDigitalIdentity/"
        f"{{{TSL_NS}}}DigitalId/"
        f"{{{TSL_NS}}}X509Certificate"
    )
    ds_path = (
        f".//{{{TSL_NS}}}ServiceDigitalIdentity/"
        f"{{{TSL_NS}}}DigitalId/"
        f"{{{DS_NS}}}X509Data/"
        f"{{{DS_NS}}}X509Certificate"
    )

    certificates: list[x509.Certificate] = []
    for element in list(root.findall(direct_path)) + list(root.findall(ds_path)):
        if not element.text:
            continue
        certificate = _load_der_certificate_from_base64(element.text.strip())
        if certificate is not None:
            certificates.append(certificate)

    return _dedupe_certificates(certificates)


def _load_tsl_trust_anchors() -> list[x509.Certificate]:
    global _TSL_TRUSTED_ANCHORS_CACHE
    if _TSL_TRUSTED_ANCHORS_CACHE is not None:
        return _TSL_TRUSTED_ANCHORS_CACHE

    tsl_file = os.environ.get("SUPERUSER_DIGITAL_IDENTITY_WALLET_TRUST_LIST_TSL_FILE")
    if tsl_file is None:
        tsl_file = config_value("trust.tsl_file")

    tsl_url = os.environ.get("SUPERUSER_DIGITAL_IDENTITY_WALLET_TRUST_LIST_TSL_URL")
    if tsl_url is None:
        tsl_url = config_value("trust.tsl_url")

    tsl_xml = _read_bytes_from_file_or_url(
        path=str(tsl_file).strip() if isinstance(tsl_file, str) and tsl_file.strip() else None,
        url=str(tsl_url).strip() if isinstance(tsl_url, str) and tsl_url.strip() else None,
    )
    if not tsl_xml:
        _TSL_TRUSTED_ANCHORS_CACHE = []
        return []

    signer_pins = _load_trust_list_signer_pins()
    _verify_trust_list_xml_signature(tsl_xml, signer_pins)

    anchors = _extract_tsl_trust_anchors(tsl_xml)
    if not anchors:
        raise RuntimeError("Trust list XML did not contain parseable trust anchors")

    _TSL_TRUSTED_ANCHORS_CACHE = anchors
    return anchors


def _allow_system_trust_store() -> bool:
    return _env_or_config_bool(
        "SUPERUSER_DIGITAL_IDENTITY_WALLET_ALLOW_SYSTEM_TRUST_STORE",
        "trust.allow_system_store",
        default=False,
    )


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

    top = chain[-1]

    env_roots = _load_trusted_roots_from_env()
    if env_roots:
        if _is_certificate_trusted_by_roots(top, env_roots):
            _log_x5c("x5c trust anchor matched configured local pins: %s", _cert_summary(top))
            return
        _log_x5c("x5c trust anchor did not match configured local pins")
    else:
        _log_x5c(
            "x5c local pins not configured: SUPERUSER_DIGITAL_IDENTITY_WALLET_TRUSTED_ROOT_CA_FILE is empty"
        )

    try:
        trust_list_anchors = _load_tsl_trust_anchors()
    except Exception as exc:
        raise X5CTrustError(f"Failed to load trusted anchors from trust list XML: {exc}") from exc
    if trust_list_anchors:
        if _is_certificate_trusted_by_roots(top, trust_list_anchors):
            _log_x5c("x5c trust anchor matched trust list anchors: %s", _cert_summary(top))
            return
        _log_x5c("x5c trust anchor did not match trust list anchors")
    else:
        _log_x5c(
            "trust list XML anchors not configured: set trust list XML env vars to enable provider trust"
        )

    if _allow_system_trust_store():
        system_roots = _load_system_trusted_roots()
        if _is_certificate_trusted_by_roots(top, system_roots):
            _log_x5c("x5c trust anchor matched system trust store: %s", _cert_summary(top))
            return
        _log_x5c("x5c trust anchor did not match system trust store")

    raise X5CTrustError(
        "JWT x5c chain is not trusted by configured local pins or trust list XML anchors. "
        "Configure SUPERUSER_DIGITAL_IDENTITY_WALLET_TRUSTED_ROOT_CA_FILE and/or trust list XML env vars."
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
        current = path.rstrip("/")
        while current and current != "/":
            urls.extend(
                [
                    host + WELL_KNOWN_CREDENTIAL_ISSUER_PATH + current,
                    host + WELL_KNOWN_OPENID_CONFIGURATION_PATH + current,
                    host + WELL_KNOWN_OAUTH_AUTHORIZATION_SERVER_PATH + current,
                ]
            )
            if "/" not in current[1:]:
                break
            current = current.rsplit("/", 1)[0]
            if not current.startswith("/"):
                current = f"/{current}"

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


def _client_id_metadata_base_candidates(client_id: str) -> list[str]:
    if client_id.startswith("x509_san_dns:"):
        host = client_id.split(":", 1)[1].strip().strip("/")
        if host:
            return [f"https://{host}"]
        return []

    if client_id.startswith("verifier_attestation:"):
        value = client_id.split(":", 1)[1].strip()
        if not value:
            return []
        if value.startswith("http://") or value.startswith("https://"):
            return [value.rstrip("/")]
        return [f"https://{value.strip('/')}" ]

    return []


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

    for base in _client_id_metadata_base_candidates(client_id):
        candidate_urls.append(base)
        candidate_urls.extend(_metadata_candidate_urls(base))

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
