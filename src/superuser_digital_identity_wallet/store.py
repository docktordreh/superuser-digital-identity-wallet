from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from superuser_digital_identity_wallet.models import StoredCredential


class WalletStore:
    """JSON-backed credential store."""

    def __init__(self, path: Path):
        self.path = path

    def _load_raw(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"credentials": []}
        return json.loads(self.path.read_text(encoding="utf-8"))

    def _save_raw(self, payload: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def list_credentials(self) -> list[StoredCredential]:
        payload = self._load_raw()
        items: list[StoredCredential] = []
        for entry in payload.get("credentials", []):
            # Backward compatibility for previously stored entries.
            items.append(
                StoredCredential(
                    id=str(entry.get("id", "")),
                    label=str(entry.get("label", "credential")),
                    format=str(entry.get("format", "sd-jwt-vc")),
                    credential=str(entry.get("credential", "")),
                    holder_private_key_pem=str(entry.get("holder_private_key_pem", "")),
                    received_at=str(entry.get("received_at", "")),
                    offer_uri=entry.get("offer_uri"),
                    allow_untrusted_x5c=bool(entry.get("allow_untrusted_x5c", False)),
                )
            )
        items.sort(key=lambda item: item.received_at, reverse=True)
        return items

    def add_credential(self, credential: StoredCredential) -> StoredCredential:
        payload = self._load_raw()
        credentials = payload.setdefault("credentials", [])
        credentials.append(asdict(credential))
        self._save_raw(payload)
        return credential

    def get_credential(self, credential_id: str) -> StoredCredential | None:
        return next(
            (credential for credential in self.list_credentials() if credential.id == credential_id),
            None,
        )

    def delete_credential(self, credential_id: str) -> bool:
        payload = self._load_raw()
        existing = payload.get("credentials", [])
        filtered = [item for item in existing if item.get("id") != credential_id]
        if len(filtered) == len(existing):
            return False
        payload["credentials"] = filtered
        self._save_raw(payload)
        return True
