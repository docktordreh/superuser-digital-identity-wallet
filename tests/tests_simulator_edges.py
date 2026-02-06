from __future__ import annotations

from pathlib import Path

import pytest

import superuser_digital_identity_wallet.simulator as sim_mod
from superuser_digital_identity_wallet.models import StoredCredential
from superuser_digital_identity_wallet.simulator import SuperuserDigitalIdentityWalletSimulator


class _ManyKeysHandler:
    format_id = "sd-jwt-vc"

    def decode(self, credential: str) -> dict:
        return {"claims": {f"k{i}": i for i in range(8)}, "payload": {"iss": "issuer"}}

    def claim_keys(self, decoded_credential: dict) -> set[str]:
        return set(decoded_credential.get("claims", {}).keys())

    def matches_requested_claims(self, decoded_credential: dict, requested_claims: list[str] | None) -> bool:
        if not requested_claims:
            return True
        keys = set(decoded_credential.get("claims", {}).keys())
        return all(item in keys for item in requested_claims)


def _stored(credential_id: str = "id-1") -> StoredCredential:
    return StoredCredential(
        id=credential_id,
        label="lbl",
        format="sd-jwt-vc",
        credential="raw",
        holder_private_key_pem="",
        received_at="2026-02-06T10:00:00+00:00",
        offer_uri=None,
    )


def test_default_config_home_relative_and_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("XDG_CONFIG_DIR", raising=False)
    fallback = sim_mod._default_config_home()
    assert fallback.name == ".config"

    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/path")
    relative = sim_mod._default_config_home()
    assert relative.name == ".config"


def test_handler_require_preview_and_table_empty(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    simulator = SuperuserDigitalIdentityWalletSimulator(tmp_path / "wallet.json")
    simulator.handlers = {"sd-jwt-vc": _ManyKeysHandler()}

    with pytest.raises(ValueError):
        simulator._handler_for_format("missing")

    with pytest.raises(ValueError):
        simulator._require_credential("missing")

    cred = _stored("a")
    preview = simulator._claim_key_preview(cred)
    assert preview.endswith("...")

    simulator._print_credentials_table_for([])
    assert "No stored credentials" in capsys.readouterr().out


def test_prompt_requested_claims_and_selection_for_request(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    simulator = SuperuserDigitalIdentityWalletSimulator(tmp_path / "wallet.json")
    simulator.handlers = {"sd-jwt-vc": _ManyKeysHandler()}

    monkeypatch.setattr("builtins.input", lambda _: "")
    assert simulator._prompt_requested_claims() is None

    monkeypatch.setattr("builtins.input", lambda _: "email, name")
    assert simulator._prompt_requested_claims() == ["email", "name"]

    monkeypatch.setattr(simulator, "find_matching_credentials", lambda uri: ([], ["email"]))
    assert simulator.prompt_select_credential_for_request("req://x") is None
    assert "No stored credentials match" in capsys.readouterr().out

    monkeypatch.setattr(simulator, "find_matching_credentials", lambda uri: ([_stored("a")], None))
    monkeypatch.setattr(simulator, "prompt_select_credential", lambda credentials=None: "a")
    assert simulator.prompt_select_credential_for_request("req://x") == "a"


def test_action_handlers_and_run_iteration_error_path(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    simulator = SuperuserDigitalIdentityWalletSimulator(tmp_path / "wallet.json")
    simulator.handlers = {"sd-jwt-vc": _ManyKeysHandler()}

    # receive
    inputs = iter(["offer://x", "custom-label"])
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))
    monkeypatch.setattr(simulator, "receive_credential", lambda offer_uri, label=None: _stored("new"))
    simulator._handle_receive_action()
    assert "Stored credential" in capsys.readouterr().out

    # list
    called = {"list": 0}
    monkeypatch.setattr(simulator, "_print_credentials_table", lambda: called.__setitem__("list", called["list"] + 1))
    simulator._handle_list_action()
    assert called["list"] == 1

    # view with no selection
    monkeypatch.setattr(simulator, "prompt_select_credential", lambda credentials=None: None)
    simulator._handle_view_action()

    # present with no selected credential
    monkeypatch.setattr("builtins.input", lambda _: "request://x")
    monkeypatch.setattr(simulator, "prompt_select_credential_for_request", lambda uri: None)
    simulator._handle_present_action()

    # delete paths
    monkeypatch.setattr(simulator, "prompt_select_credential", lambda credentials=None: "x")
    monkeypatch.setattr(simulator, "delete_credential", lambda credential_id: False)
    simulator._handle_delete_action()
    assert "Credential not found" in capsys.readouterr().out

    # run iteration unknown + exception
    monkeypatch.setattr("builtins.input", lambda _: "z")
    assert simulator._run_tui_iteration() is True
    assert "Unknown option" in capsys.readouterr().out

    monkeypatch.setattr("builtins.input", lambda _: "1")
    monkeypatch.setattr(simulator, "_handle_menu_choice", lambda choice: (_ for _ in ()).throw(RuntimeError("boom")))
    assert simulator._run_tui_iteration() is True
    assert "Action failed" in capsys.readouterr().out
