from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from eudi_wallet.formats import (
    CredentialFormatHandler,
    MDocFormatHandler,
    SDJwtVcFormatHandler,
    W3cVcJoseCoseFormatHandler,
)
from eudi_wallet.models import StoredCredential
from eudi_wallet.protocols import (
    extract_credential_query_and_requested_claims,
    parse_presentation_request_uri,
    present_sd_jwt_credential,
    retrieve_credential_from_offer,
)
from eudi_wallet.store import WalletStore
from eudi_wallet.tui import CredentialDetailsView


def _default_wallet_file() -> Path:
    store_override = os.environ.get("EUDI_WALLET_STORE")
    if store_override:
        return Path(store_override).expanduser().resolve()

    config_dir = os.environ.get("XDG_CONFIG_HOME") or os.environ.get("XDG_CONFIG_DIR")
    if config_dir:
        config_path = Path(config_dir).expanduser()
        if not config_path.is_absolute():
            config_path = Path.home() / ".config"
    else:
        config_path = Path.home() / ".config"

    return (config_path / "eudi-wallet-simulator" / "wallet.json").resolve()


DEFAULT_WALLET_FILE = _default_wallet_file()


def _utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class EudiWalletSimulator:
    """Standalone wallet simulator (one-core agnostic)."""

    def __init__(self, store_path: Path | None = None):
        self.store = WalletStore(store_path or DEFAULT_WALLET_FILE)
        self.details_view = CredentialDetailsView()
        self.handlers: dict[str, CredentialFormatHandler] = {
            SDJwtVcFormatHandler.format_id: SDJwtVcFormatHandler(),
            W3cVcJoseCoseFormatHandler.format_id: W3cVcJoseCoseFormatHandler(),
            MDocFormatHandler.format_id: MDocFormatHandler(),
        }

    def _handler_for_format(self, format_id: str) -> CredentialFormatHandler:
        if format_id not in self.handlers:
            raise ValueError(f"Unsupported credential format: {format_id}")
        return self.handlers[format_id]

    def _guess_label(self, decoded: dict[str, Any]) -> str:
        claims = decoded.get("claims", {})
        name = claims.get("name")
        email = claims.get("email")
        if name and email:
            return f"{name} <{email}>"
        if name:
            return str(name)
        if email:
            return str(email)
        if claims.get("type"):
            return str(claims["type"])
        issuer = decoded.get("payload", {}).get("iss")
        return str(issuer) if issuer else "credential"

    def receive_credential(self, offer_uri: str, label: str | None = None) -> StoredCredential:
        retrieved = retrieve_credential_from_offer(offer_uri)
        handler = self._handler_for_format(retrieved.format)
        decoded = handler.decode(retrieved.credential)
        resolved_label = label or self._guess_label(decoded)

        stored = StoredCredential(
            id=str(uuid4()),
            label=resolved_label,
            format=retrieved.format,
            credential=retrieved.credential,
            holder_private_key_pem=retrieved.holder_private_key_pem,
            received_at=_utcnow(),
            offer_uri=offer_uri,
        )
        self.store.add_credential(stored)
        return stored

    def list_credentials(self) -> list[StoredCredential]:
        return self.store.list_credentials()

    def get_credential(self, credential_id: str) -> StoredCredential | None:
        return self.store.get_credential(credential_id)

    def delete_credential(self, credential_id: str) -> bool:
        return self.store.delete_credential(credential_id)

    def decode_credential(self, credential_id: str) -> dict[str, Any]:
        credential = self.get_credential(credential_id)
        if credential is None:
            raise ValueError(f"Credential not found: {credential_id}")
        handler = self._handler_for_format(credential.format)
        return handler.decode(credential.credential)

    def present_for_verification(
        self,
        credential_id: str,
        presentation_request_uri: str,
        requested_claims: list[str] | None = None,
    ) -> dict[str, Any]:
        credential = self.get_credential(credential_id)
        if credential is None:
            raise ValueError(f"Credential not found: {credential_id}")

        if credential.format != SDJwtVcFormatHandler.format_id:
            raise NotImplementedError(
                "Presentation is currently implemented only for sd-jwt-vc credentials"
            )

        holder_priv_raw = serialization.load_pem_private_key(
            credential.holder_private_key_pem.encode("utf-8"),
            password=None,
        )
        holder_priv = holder_priv_raw
        if not isinstance(holder_priv, ec.EllipticCurvePrivateKey):
            raise RuntimeError("Holder key is not an EC private key")

        return present_sd_jwt_credential(
            presentation_request_uri=presentation_request_uri,
            sd_jwt_credential=credential.credential,
            holder_priv=holder_priv,
            requested_claims=requested_claims,
        )

    def _print_credentials_table_for(self, credentials: list[StoredCredential]) -> None:
        if not credentials:
            print("No stored credentials")
            return

        print(f"{'#':<4}{'ID':<10}{'Format':<16}{'Received':<27}{'Label':<35}Claim keys")
        print("-" * 130)
        for index, credential in enumerate(credentials, start=1):
            handler = self._handler_for_format(credential.format)
            decoded = handler.decode(credential.credential)
            keys = sorted(handler.claim_keys(decoded))
            key_preview = ", ".join(keys[:5])
            if len(keys) > 5:
                key_preview += ", ..."
            print(
                f"{index:<4}{credential.id[:8]:<10}{credential.format[:14]:<16}"
                f"{credential.received_at:<27}{credential.label[:33]:<35}{key_preview}"
            )

    def _print_credentials_table(self) -> None:
        self._print_credentials_table_for(self.list_credentials())

    def print_credential_details(self, credential_id: str) -> None:
        credential = self.get_credential(credential_id)
        if credential is None:
            raise ValueError(f"Credential not found: {credential_id}")

        decoded = self._handler_for_format(credential.format).decode(credential.credential)
        self.details_view.show(credential, decoded)

    def _matches_request(
        self,
        credential: StoredCredential,
        requested_claims: list[str] | None,
    ) -> bool:
        handler = self._handler_for_format(credential.format)
        decoded = handler.decode(credential.credential)
        return handler.matches_requested_claims(decoded, requested_claims)

    def find_matching_credentials(
        self,
        presentation_request_uri: str,
    ) -> tuple[list[StoredCredential], list[str] | None]:
        auth_request = parse_presentation_request_uri(presentation_request_uri)
        _, requested_claims, _ = extract_credential_query_and_requested_claims(auth_request)

        matching = [
            credential
            for credential in self.list_credentials()
            if self._matches_request(credential, requested_claims)
        ]
        return matching, requested_claims

    def prompt_select_credential(
        self,
        credentials: list[StoredCredential] | None = None,
    ) -> str | None:
        credentials = credentials if credentials is not None else self.list_credentials()
        if not credentials:
            print("No stored credentials")
            return None

        self._print_credentials_table_for(credentials)
        choice = input("Select credential by number or full id: ").strip()
        if not choice:
            return None

        if choice.isdigit():
            index = int(choice) - 1
            if 0 <= index < len(credentials):
                return credentials[index].id
            print("Invalid index")
            return None

        credential = self.get_credential(choice)
        if credential is None:
            print("Credential id not found")
            return None
        return credential.id

    def prompt_select_credential_for_request(self, presentation_request_uri: str) -> str | None:
        matching, requested_claims = self.find_matching_credentials(presentation_request_uri)
        if requested_claims:
            print("Requested claims from verification request:")
            print("- " + ", ".join(requested_claims))
        else:
            print("No explicit claim filters found in request")

        if not matching:
            print("No stored credentials match the verification request")
            return None

        print(f"Matching credentials: {len(matching)}")
        return self.prompt_select_credential(credentials=matching)

    def run_tui(self) -> None:
        while True:
            print("\nEUDI Wallet Simulator")
            print("-" * 32)
            print("1) Receive credential from offer")
            print("2) List stored credentials")
            print("3) View credential details")
            print("4) Present credential for verification")
            print("5) Delete credential")
            print("0) Exit")

            choice = input("Select action: ").strip()
            if choice == "0":
                return

            try:
                if choice == "1":
                    offer_uri = input("Credential offer URI: ").strip()
                    label = input("Optional label (enter to auto): ").strip() or None
                    stored = self.receive_credential(offer_uri=offer_uri, label=label)
                    print(f"Stored credential: {stored.id}")
                    continue

                if choice == "2":
                    self._print_credentials_table()
                    continue

                if choice == "3":
                    credential_id = self.prompt_select_credential()
                    if credential_id:
                        self.print_credential_details(credential_id)
                    continue

                if choice == "4":
                    request_uri = input("OID4VP presentation request URI: ").strip()
                    credential_id = self.prompt_select_credential_for_request(request_uri)
                    if not credential_id:
                        continue
                    claims_input = input(
                        "Claims to disclose (comma-separated, enter for all): "
                    ).strip()
                    requested_claims = None
                    if claims_input:
                        requested_claims = [
                            claim.strip() for claim in claims_input.split(",") if claim.strip()
                        ]
                    result = self.present_for_verification(
                        credential_id=credential_id,
                        presentation_request_uri=request_uri,
                        requested_claims=requested_claims,
                    )
                    print("Verification response:")
                    print(json.dumps(result, indent=2))
                    continue

                if choice == "5":
                    credential_id = self.prompt_select_credential()
                    if credential_id and self.delete_credential(credential_id):
                        print("Credential deleted")
                    elif credential_id:
                        print("Credential not found")
                    continue

                print("Unknown option")
            except Exception as exc:
                print(f"Action failed: {exc}")
