from __future__ import annotations

from dataclasses import dataclass


@dataclass
class StoredCredential:
    id: str
    label: str
    format: str
    credential: str
    holder_private_key_pem: str
    received_at: str
    offer_uri: str | None
    allow_untrusted_x5c: bool = False


@dataclass
class DetailPanel:
    title: str
    lines: list[str]
    column: int
    weight: int
    scroll_y: int = 0
    scroll_x: int = 0


@dataclass
class RetrievedCredential:
    credential: str
    holder_private_key_pem: str
    format: str = "sd-jwt-vc"
