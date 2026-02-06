from __future__ import annotations


def parse_claims_csv(raw: str) -> list[str]:
    return [claim.strip() for claim in raw.split(",") if claim.strip()]
