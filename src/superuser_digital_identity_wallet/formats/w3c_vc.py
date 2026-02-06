from __future__ import annotations

from typing import Any


class W3cVcJoseCoseFormatHandler:
    """Placeholder for future W3C VC support with JOSE/COSE envelopes."""

    format_id = "w3c-vc-jose-cose"

    def decode(self, credential: str) -> dict[str, Any]:
        raise NotImplementedError(
            "W3C VC JOSE/COSE support is not implemented yet"
        )

    def claim_keys(self, decoded_credential: dict[str, Any]) -> set[str]:
        return set()

    def matches_requested_claims(
        self,
        decoded_credential: dict[str, Any],
        requested_claims: list[str] | None,
    ) -> bool:
        return False
