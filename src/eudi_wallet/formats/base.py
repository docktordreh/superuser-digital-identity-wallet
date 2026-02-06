from __future__ import annotations

from typing import Any, Protocol


class CredentialFormatHandler(Protocol):
    format_id: str

    def decode(self, credential: str) -> dict[str, Any]:
        ...

    def claim_keys(self, decoded_credential: dict[str, Any]) -> set[str]:
        ...

    def matches_requested_claims(
        self,
        decoded_credential: dict[str, Any],
        requested_claims: list[str] | None,
    ) -> bool:
        ...
