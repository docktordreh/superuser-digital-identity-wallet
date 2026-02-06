from __future__ import annotations

import json
from pathlib import Path

from superuser_digital_identity_wallet.models import StoredCredential
from superuser_digital_identity_wallet.parsing import parse_claims_csv
from superuser_digital_identity_wallet.store import WalletStore


def _credential(credential_id: str, received_at: str) -> StoredCredential:
    return StoredCredential(
        id=credential_id,
        label=f"label-{credential_id}",
        format="sd-jwt-vc",
        credential="token",
        holder_private_key_pem="pem",
        received_at=received_at,
        offer_uri="openid-credential-offer://example",
    )


def test_parse_claims_csv_trims_and_filters_empty() -> None:
    claims = parse_claims_csv(" email, name ,,   age  ,")
    assert claims == ["email", "name", "age"]


def test_wallet_store_roundtrip_add_list_get_delete(tmp_path: Path) -> None:
    store = WalletStore(tmp_path / "wallet.json")
    first = _credential("a", "2026-02-06T10:00:00Z")
    second = _credential("b", "2026-02-06T11:00:00Z")

    store.add_credential(first)
    store.add_credential(second)

    listed = store.list_credentials()
    assert [item.id for item in listed] == ["b", "a"]
    assert store.get_credential("a") is not None
    assert store.delete_credential("a")
    assert store.get_credential("a") is None
    assert not store.delete_credential("missing")


def test_wallet_store_backward_compatible_defaults(tmp_path: Path) -> None:
    path = tmp_path / "wallet.json"
    path.write_text(json.dumps({"credentials": [{"id": "legacy", "credential": "legacy-token"}]}))
    store = WalletStore(path)

    item = store.list_credentials()[0]
    assert item.id == "legacy"
    assert item.label == "credential"
    assert item.format == "sd-jwt-vc"
    assert item.holder_private_key_pem == ""
    assert item.offer_uri is None
    assert item.allow_untrusted_x5c is False
