from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from superuser_digital_identity_wallet.config import (
    config_value,
    default_config_home,
    default_wallet_store_file,
)
from superuser_digital_identity_wallet.formats import (
    CredentialFormatHandler,
    MDocFormatHandler,
    SDJwtVcFormatHandler,
    W3cVcJoseCoseFormatHandler,
)
from superuser_digital_identity_wallet.jwt_utils import X5CTrustError
from superuser_digital_identity_wallet.models import StoredCredential
from superuser_digital_identity_wallet.parsing import parse_claims_csv
from superuser_digital_identity_wallet.protocols import (
    extract_credential_query_and_requested_claims,
    parse_presentation_request_uri,
    present_sd_jwt_credential,
    retrieve_credential_from_offer,
)
from superuser_digital_identity_wallet.store import WalletStore
from superuser_digital_identity_wallet.tui import (
    CredentialDetailsView,
    CredentialListRow,
    CredentialListView,
    WalletMainMenuView,
)


def _default_config_home() -> Path:
    return default_config_home()


def _default_wallet_file() -> Path:
    store_override = os.environ.get("SUPERUSER_DIGITAL_IDENTITY_WALLET_STORE")
    if store_override:
        return Path(store_override).expanduser().resolve()

    configured_store = config_value("store")
    if isinstance(configured_store, str) and configured_store.strip():
        return Path(configured_store).expanduser().resolve()

    return default_wallet_store_file()


DEFAULT_WALLET_FILE = _default_wallet_file()


def _utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class SuperuserDigitalIdentityWalletSimulator:
    """Standalone wallet simulator (one-core agnostic)."""

    def __init__(self, store_path: Path | None = None):
        self.store = WalletStore(store_path or DEFAULT_WALLET_FILE)
        self.details_view = CredentialDetailsView()
        self.list_view = CredentialListView()
        self.menu_view = WalletMainMenuView()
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

    def _decode_with_handler(
        self,
        handler: CredentialFormatHandler,
        credential: str,
        allow_untrusted_x5c: bool = False,
    ) -> dict[str, Any]:
        if not allow_untrusted_x5c:
            return handler.decode(credential)

        try:
            return handler.decode(credential, allow_untrusted_x5c=True)  # type: ignore[call-arg]
        except TypeError as exc:
            if "allow_untrusted_x5c" not in str(exc):
                raise
            return handler.decode(credential)

    def _decode_retrieved_credential(
        self,
        format_id: str,
        credential: str,
        allow_untrusted_x5c: bool = False,
    ) -> dict[str, Any]:
        handler = self._handler_for_format(format_id)
        return self._decode_with_handler(
            handler=handler,
            credential=credential,
            allow_untrusted_x5c=allow_untrusted_x5c,
        )

    def _decode_stored_credential(self, credential: StoredCredential) -> dict[str, Any]:
        handler = self._handler_for_format(credential.format)
        return self._decode_with_handler(
            handler=handler,
            credential=credential.credential,
            allow_untrusted_x5c=credential.allow_untrusted_x5c,
        )

    def _prompt_ignore_untrusted_x5c(self, error: Exception) -> bool:
        print("Warning: issuer x5c certificate chain could not be trusted.")
        print(f"Reason: {error}")
        choice = input("Ignore this and store credential anyway? [y/N]: ").strip().lower()
        return choice in {"y", "yes"}

    def receive_credential(self, offer_uri: str, label: str | None = None) -> StoredCredential:
        retrieved = retrieve_credential_from_offer(offer_uri)
        allow_untrusted_x5c = False
        try:
            decoded = self._decode_retrieved_credential(
                format_id=retrieved.format,
                credential=retrieved.credential,
            )
        except X5CTrustError as exc:
            if retrieved.format != SDJwtVcFormatHandler.format_id:
                raise
            if not self._prompt_ignore_untrusted_x5c(exc):
                raise
            allow_untrusted_x5c = True
            decoded = self._decode_retrieved_credential(
                format_id=retrieved.format,
                credential=retrieved.credential,
                allow_untrusted_x5c=True,
            )
        resolved_label = label or self._guess_label(decoded)

        stored = StoredCredential(
            id=str(uuid4()),
            label=resolved_label,
            format=retrieved.format,
            credential=retrieved.credential,
            holder_private_key_pem=retrieved.holder_private_key_pem,
            received_at=_utcnow(),
            offer_uri=offer_uri,
            allow_untrusted_x5c=allow_untrusted_x5c,
        )
        self.store.add_credential(stored)
        return stored

    def list_credentials(self) -> list[StoredCredential]:
        return self.store.list_credentials()

    def get_credential(self, credential_id: str) -> StoredCredential | None:
        return self.store.get_credential(credential_id)

    def delete_credential(self, credential_id: str) -> bool:
        return self.store.delete_credential(credential_id)

    def _require_credential(self, credential_id: str) -> StoredCredential:
        credential = self.get_credential(credential_id)
        if credential is None:
            raise ValueError(f"Credential not found: {credential_id}")
        return credential

    def decode_credential(self, credential_id: str) -> dict[str, Any]:
        credential = self._require_credential(credential_id)
        return self._decode_stored_credential(credential)

    def present_for_verification(
        self,
        credential_id: str,
        presentation_request_uri: str,
        requested_claims: list[str] | None = None,
    ) -> dict[str, Any]:
        credential = self._require_credential(credential_id)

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

    def _claim_key_preview(self, credential: StoredCredential) -> str:
        handler = self._handler_for_format(credential.format)
        decoded = self._decode_stored_credential(credential)
        keys = sorted(handler.claim_keys(decoded))
        preview = ", ".join(keys[:5])
        if len(keys) > 5:
            return preview + ", ..."
        return preview

    def _print_credentials_table_for(self, credentials: list[StoredCredential]) -> None:
        if not credentials:
            print("No stored credentials")
            return

        print(f"{'#':<4}{'ID':<10}{'Format':<16}{'Received':<27}{'Label':<35}Claim keys")
        print("-" * 130)
        for index, credential in enumerate(credentials, start=1):
            key_preview = self._claim_key_preview(credential)
            print(
                f"{index:<4}{credential.id[:8]:<10}{credential.format[:14]:<16}"
                f"{credential.received_at:<27}{credential.label[:33]:<35}{key_preview}"
            )

    def _print_credentials_table(self) -> None:
        self._print_credentials_table_for(self.list_credentials())

    def _credential_rows(self, credentials: list[StoredCredential]) -> list[CredentialListRow]:
        rows: list[CredentialListRow] = []
        for index, credential in enumerate(credentials, start=1):
            rows.append(
                CredentialListRow(
                    index=index,
                    credential_id=credential.id,
                    format_id=credential.format,
                    received_at=credential.received_at,
                    label=credential.label,
                    claim_preview=self._claim_key_preview(credential),
                )
            )
        return rows

    def _show_credentials_with_scroll(
        self,
        credentials: list[StoredCredential],
        *,
        title: str,
    ) -> None:
        rows = self._credential_rows(credentials)
        self.list_view.show(rows, title=title)

    def _select_credential_with_scroll(
        self,
        credentials: list[StoredCredential],
        *,
        title: str,
    ) -> str | None:
        rows = self._credential_rows(credentials)
        selected_row = self.list_view.select(rows, title=title)
        if selected_row is None:
            return None
        if selected_row < 0 or selected_row >= len(credentials):
            return None
        return credentials[selected_row].id

    def print_credential_details(self, credential_id: str) -> None:
        credential = self._require_credential(credential_id)

        decoded = self._decode_stored_credential(credential)
        self.details_view.show(credential, decoded)

    def _matches_request(
        self,
        credential: StoredCredential,
        requested_claims: list[str] | None,
    ) -> bool:
        handler = self._handler_for_format(credential.format)
        decoded = self._decode_stored_credential(credential)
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

        selected_with_scroll = self._select_credential_with_scroll(
            credentials,
            title="Select credential",
        )
        if selected_with_scroll:
            return selected_with_scroll
        if sys.stdin.isatty() and sys.stdout.isatty():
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

    def _print_main_menu(self) -> None:
        print("\nSuperuser Digital Identity Wallet")
        print("-" * 32)
        print("1) Receive credential from offer")
        print("2) List stored credentials")
        print("3) View credential details")
        print("4) Present credential for verification")
        print("5) Delete credential")
        print("0) Exit")

    def _prompt_requested_claims(self) -> list[str] | None:
        claims_input = input("Claims to disclose (comma-separated, enter for all): ").strip()
        if not claims_input:
            return None
        return parse_claims_csv(claims_input)

    def _handle_receive_action(self) -> None:
        offer_uri = input("Credential offer URI: ").strip()
        label = input("Optional label (enter to auto): ").strip() or None
        stored = self.receive_credential(offer_uri=offer_uri, label=label)
        print(f"Stored credential: {stored.id}")

    def _handle_list_action(self) -> None:
        credentials = self.list_credentials()
        if sys.stdin.isatty() and sys.stdout.isatty():
            self._show_credentials_with_scroll(credentials, title="Stored credentials")
            return
        self._print_credentials_table_for(credentials)

    def _handle_view_action(self) -> None:
        credential_id = self.prompt_select_credential()
        if credential_id:
            self.print_credential_details(credential_id)

    def _handle_present_action(self) -> None:
        request_uri = input("OID4VP presentation request URI: ").strip()
        credential_id = self.prompt_select_credential_for_request(request_uri)
        if not credential_id:
            return

        requested_claims = self._prompt_requested_claims()
        result = self.present_for_verification(
            credential_id=credential_id,
            presentation_request_uri=request_uri,
            requested_claims=requested_claims,
        )
        print("Verification response:")
        print(json.dumps(result, indent=2))

    def _handle_delete_action(self) -> None:
        credential_id = self.prompt_select_credential()
        if credential_id and self.delete_credential(credential_id):
            print("Credential deleted")
            return
        if credential_id:
            print("Credential not found")

    def _handle_menu_choice(self, choice: str) -> bool:
        actions = {
            "1": self._handle_receive_action,
            "2": self._handle_list_action,
            "3": self._handle_view_action,
            "4": self._handle_present_action,
            "5": self._handle_delete_action,
        }
        action = actions.get(choice)
        if action is None:
            return False
        action()
        return True

    def _run_tui_iteration(self) -> bool:
        self._print_main_menu()
        choice = input("Select action: ").strip()
        if choice == "0":
            return False

        try:
            if not self._handle_menu_choice(choice):
                print("Unknown option")
        except Exception as exc:
            print(f"Action failed: {exc}")
        return True

    def run_tui(self) -> None:
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            while self._run_tui_iteration():
                continue
            return

        while True:
            choice = self.menu_view.select_action()
            if choice in (None, "0"):
                return

            try:
                if not self._handle_menu_choice(choice):
                    print("Unknown option")
            except Exception as exc:
                print(f"Action failed: {exc}")

            if choice in {"1", "4", "5"}:
                input("\nPress Enter to return to menu...")
