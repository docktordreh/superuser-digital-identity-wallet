from __future__ import annotations

from typing import Any


class MDocFormatHandler:
    """Placeholder for future ISO/IEC 18013-5 mDoc support."""

    format_id = "mdoc-iso18013-5"

    def decode(self, credential: str) -> dict[str, Any]:
        raise NotImplementedError("mDoc ISO/IEC 18013-5 support is not implemented yet")

    def claim_keys(self, decoded_credential: dict[str, Any]) -> set[str]:
        return set()

    def matches_requested_claims(
        self,
        decoded_credential: dict[str, Any],
        requested_claims: list[str] | None,
    ) -> bool:
        return False
