from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

import superuser_digital_identity_wallet.simulator as sim_mod
from superuser_digital_identity_wallet.jwt_utils import X5CTrustError
from superuser_digital_identity_wallet.models import RetrievedCredential, StoredCredential
from superuser_digital_identity_wallet.simulator import SuperuserDigitalIdentityWalletSimulator


class _DummyHandler:
    format_id = "sd-jwt-vc"

    def decode(self, credential: str) -> dict:
        return {
            "claims": {
                "name": "Alice",
                "email": "alice@example.com",
                "type": "Doc",
            },
            "payload": {"iss": "https://issuer.example"},
        }

    def claim_keys(self, decoded_credential: dict) -> set[str]:
        return set(decoded_credential.get("claims", {}).keys())

    def matches_requested_claims(self, decoded_credential: dict, requested_claims: list[str] | None) -> bool:
        if not requested_claims:
            return True
        keys = set(decoded_credential.get("claims", {}).keys())
        return all(str(item).split(".")[-1] in keys for item in requested_claims)


class _UntrustedX5CHandler:
    format_id = "sd-jwt-vc"

    def decode(self, credential: str, *, allow_untrusted_x5c: bool = False) -> dict:
        if not allow_untrusted_x5c:
            raise X5CTrustError("JWT x5c chain is not trusted")
        return {
            "claims": {
                "name": "Alice",
                "email": "alice@example.com",
            },
            "payload": {"iss": "https://issuer.example"},
        }

    def claim_keys(self, decoded_credential: dict) -> set[str]:
        return set(decoded_credential.get("claims", {}).keys())

    def matches_requested_claims(self, decoded_credential: dict, requested_claims: list[str] | None) -> bool:
        if not requested_claims:
            return True
        keys = set(decoded_credential.get("claims", {}).keys())
        return all(str(item).split(".")[-1] in keys for item in requested_claims)


def _ec_pem() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


def _credential(credential_id: str = "cred-1", fmt: str = "sd-jwt-vc", pem: str | None = None) -> StoredCredential:
    return StoredCredential(
        id=credential_id,
        label="Alice",
        format=fmt,
        credential="token",
        holder_private_key_pem=pem or _ec_pem(),
        received_at="2026-02-06T12:00:00+00:00",
        offer_uri="offer://x",
    )


def test_default_wallet_path_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SUPERUSER_DIGITAL_IDENTITY_WALLET_STORE", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", "/tmp/xdg-home")
    assert sim_mod._default_wallet_file() == Path(
        "/tmp/xdg-home/superuser-digital-identity-wallet/wallet.json"
    )

    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("SUPERUSER_DIGITAL_IDENTITY_WALLET_STORE", "~/wallet.json")
    assert sim_mod._default_wallet_file().name == "wallet.json"


def test_receive_decode_and_delete_credential(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    simulator = SuperuserDigitalIdentityWalletSimulator(tmp_path / "wallet.json")
    simulator.handlers = {"sd-jwt-vc": _DummyHandler()}

    monkeypatch.setattr(
        sim_mod,
        "retrieve_credential_from_offer",
        lambda offer_uri: RetrievedCredential(credential="token", holder_private_key_pem=_ec_pem(), format="sd-jwt-vc"),
    )

    stored = simulator.receive_credential("offer://x")
    assert stored.label == "Alice <alice@example.com>"

    decoded = simulator.decode_credential(stored.id)
    assert decoded["claims"]["email"] == "alice@example.com"
    assert simulator.delete_credential(stored.id)


def test_receive_credential_can_ignore_untrusted_x5c_interactively(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    simulator = SuperuserDigitalIdentityWalletSimulator(tmp_path / "wallet.json")
    simulator.handlers = {"sd-jwt-vc": _UntrustedX5CHandler()}

    monkeypatch.setattr(
        sim_mod,
        "retrieve_credential_from_offer",
        lambda offer_uri: RetrievedCredential(credential="token", holder_private_key_pem=_ec_pem(), format="sd-jwt-vc"),
    )
    monkeypatch.setattr("builtins.input", lambda _: "yes")

    stored = simulator.receive_credential("offer://x")
    assert stored.allow_untrusted_x5c is True

    decoded = simulator.decode_credential(stored.id)
    assert decoded["claims"]["email"] == "alice@example.com"


def test_receive_credential_raises_when_untrusted_x5c_not_ignored(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    simulator = SuperuserDigitalIdentityWalletSimulator(tmp_path / "wallet.json")
    simulator.handlers = {"sd-jwt-vc": _UntrustedX5CHandler()}

    monkeypatch.setattr(
        sim_mod,
        "retrieve_credential_from_offer",
        lambda offer_uri: RetrievedCredential(credential="token", holder_private_key_pem=_ec_pem(), format="sd-jwt-vc"),
    )
    monkeypatch.setattr("builtins.input", lambda _: "n")

    with pytest.raises(X5CTrustError):
        simulator.receive_credential("offer://x")


def test_present_for_verification_success_and_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    simulator = SuperuserDigitalIdentityWalletSimulator(tmp_path / "wallet.json")
    simulator.handlers = {"sd-jwt-vc": _DummyHandler()}

    stored = _credential("cred-ok")
    simulator.store.add_credential(stored)

    monkeypatch.setattr(sim_mod, "present_sd_jwt_credential", lambda **kwargs: {"ok": True, **kwargs})
    result = simulator.present_for_verification("cred-ok", "request://uri", ["email"])
    assert result["ok"] is True
    assert result["requested_claims"] == ["email"]

    simulator.store.add_credential(_credential("cred-bad", fmt="w3c-vc-jose-cose"))
    with pytest.raises(NotImplementedError):
        simulator.present_for_verification("cred-bad", "request://uri")

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = rsa_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    simulator.store.add_credential(_credential("cred-rsa", pem=rsa_pem))
    with pytest.raises(RuntimeError):
        simulator.present_for_verification("cred-rsa", "request://uri")


def test_find_matching_credentials_and_selection_flows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    simulator = SuperuserDigitalIdentityWalletSimulator(tmp_path / "wallet.json")
    simulator.handlers = {"sd-jwt-vc": _DummyHandler()}

    a = _credential("a")
    b = _credential("b")
    simulator.store.add_credential(a)
    simulator.store.add_credential(b)

    monkeypatch.setattr(sim_mod, "parse_presentation_request_uri", lambda uri: {"x": 1})
    monkeypatch.setattr(
        sim_mod,
        "extract_credential_query_and_requested_claims",
        lambda auth_request: ("id", ["email"], "dcql"),
    )
    matching, claims = simulator.find_matching_credentials("request://uri")
    assert len(matching) == 2
    assert claims == ["email"]

    monkeypatch.setattr("builtins.input", lambda _: "1")
    assert simulator.prompt_select_credential([a, b]) == "a"

    monkeypatch.setattr("builtins.input", lambda _: "99")
    assert simulator.prompt_select_credential([a]) is None
    assert "Invalid index" in capsys.readouterr().out

    monkeypatch.setattr("builtins.input", lambda _: "missing")
    assert simulator.prompt_select_credential([a]) is None


def test_menu_handlers_and_tui_iteration(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    simulator = SuperuserDigitalIdentityWalletSimulator(tmp_path / "wallet.json")
    simulator.handlers = {"sd-jwt-vc": _DummyHandler()}

    called: list[str] = []
    monkeypatch.setattr(simulator, "_handle_receive_action", lambda: called.append("receive"))
    monkeypatch.setattr(simulator, "_handle_list_action", lambda: called.append("list"))
    monkeypatch.setattr(simulator, "_handle_view_action", lambda: called.append("view"))
    monkeypatch.setattr(simulator, "_handle_present_action", lambda: called.append("present"))
    monkeypatch.setattr(simulator, "_handle_delete_action", lambda: called.append("delete"))

    assert simulator._handle_menu_choice("1")
    assert simulator._handle_menu_choice("2")
    assert simulator._handle_menu_choice("3")
    assert simulator._handle_menu_choice("4")
    assert simulator._handle_menu_choice("5")
    assert not simulator._handle_menu_choice("x")
    assert called == ["receive", "list", "view", "present", "delete"]

    monkeypatch.setattr("builtins.input", lambda _: "0")
    assert simulator._run_tui_iteration() is False

    sequence = iter([True, False])
    monkeypatch.setattr(simulator, "_run_tui_iteration", lambda: next(sequence))
    simulator.run_tui()


def test_guess_label_and_print_details(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    simulator = SuperuserDigitalIdentityWalletSimulator(tmp_path / "wallet.json")
    simulator.handlers = {"sd-jwt-vc": _DummyHandler()}

    assert simulator._guess_label({"claims": {"name": "A", "email": "a@b"}}) == "A <a@b>"
    assert simulator._guess_label({"claims": {"name": "A"}}) == "A"
    assert simulator._guess_label({"claims": {"email": "a@b"}}) == "a@b"
    assert simulator._guess_label({"claims": {"type": "T"}}) == "T"
    assert simulator._guess_label({"payload": {"iss": "iss"}}) == "iss"
    assert simulator._guess_label({}) == "credential"

    cred = _credential("show-1")
    simulator.store.add_credential(cred)
    seen: list[str] = []
    monkeypatch.setattr(simulator.details_view, "show", lambda c, d: seen.append(c.id))
    simulator.print_credential_details("show-1")
    assert seen == ["show-1"]
