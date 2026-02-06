from __future__ import annotations

import argparse
import sys
from types import SimpleNamespace

import pytest

import superuser_digital_identity_wallet_cli as wallet_cli


class _FakeSimulator:
    def __init__(self):
        self.calls: list[tuple[str, tuple, dict]] = []

    def run_tui(self):
        self.calls.append(("run_tui", tuple(), {}))

    def _print_credentials_table(self):
        self.calls.append(("list", tuple(), {}))

    def receive_credential(self, offer_uri: str, label: str | None = None):
        self.calls.append(("receive", (offer_uri, label), {}))
        return SimpleNamespace(id="stored-1")

    def print_credential_details(self, credential_id: str):
        self.calls.append(("view", (credential_id,), {}))

    def present_for_verification(self, credential_id: str, presentation_request_uri: str, requested_claims=None):
        self.calls.append(("present", (credential_id, presentation_request_uri, requested_claims), {}))
        return {"ok": True}

    def delete_credential(self, credential_id: str):
        self.calls.append(("delete", (credential_id,), {}))
        return credential_id == "ok"


def test_build_parser_contains_commands() -> None:
    parser = wallet_cli._build_parser()
    help_text = parser.format_help()
    assert "receive" in help_text
    assert "present" in help_text
    assert "delete" in help_text


def test_main_dispatches_commands(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    fake = _FakeSimulator()
    monkeypatch.setattr(wallet_cli, "_build_simulator", lambda store: fake)

    monkeypatch.setattr(sys, "argv", ["superuser_digital_identity_wallet_cli.py", "list"])
    wallet_cli.main()
    assert fake.calls[-1][0] == "list"

    monkeypatch.setattr(
        sys,
        "argv",
        ["superuser_digital_identity_wallet_cli.py", "receive", "offer://x", "--label", "lbl"],
    )
    wallet_cli.main()
    assert fake.calls[-1][0] == "receive"

    monkeypatch.setattr(sys, "argv", ["superuser_digital_identity_wallet_cli.py", "view", "cred-1"])
    wallet_cli.main()
    assert fake.calls[-1][0] == "view"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "superuser_digital_identity_wallet_cli.py",
            "present",
            "cred-1",
            "req://x",
            "--claims",
            "email,name",
        ],
    )
    wallet_cli.main()
    assert fake.calls[-1][0] == "present"
    assert fake.calls[-1][1][2] == ["email", "name"]

    monkeypatch.setattr(sys, "argv", ["superuser_digital_identity_wallet_cli.py", "delete", "ok"])
    wallet_cli.main()
    assert fake.calls[-1][0] == "delete"

    monkeypatch.setattr(sys, "argv", ["superuser_digital_identity_wallet_cli.py"])
    wallet_cli.main()
    assert fake.calls[-1][0] == "run_tui"

    output = capsys.readouterr().out
    assert "Stored credential id" in output


def test_main_raises_for_unsupported_command(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeSimulator()

    class _FakeParser:
        def parse_args(self):
            return argparse.Namespace(command="unsupported", store="/tmp/wallet.json")

    monkeypatch.setattr(wallet_cli, "_build_parser", lambda: _FakeParser())
    monkeypatch.setattr(wallet_cli, "_build_simulator", lambda store: fake)

    with pytest.raises(RuntimeError):
        wallet_cli.main()
