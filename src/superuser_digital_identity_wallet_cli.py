#!/usr/bin/env python3
"""Wallet simulator CLI wrapper.

The implementation lives in the standalone `superuser_digital_identity_wallet` package.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Callable

from superuser_digital_identity_wallet.parsing import parse_claims_csv
from superuser_digital_identity_wallet.simulator import (
    DEFAULT_WALLET_FILE,
    SuperuserDigitalIdentityWalletSimulator,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Superuser digital identity wallet simulator")
    parser.add_argument(
        "--store",
        default=str(DEFAULT_WALLET_FILE),
        help=f"wallet JSON store path (default: {DEFAULT_WALLET_FILE})",
    )

    sub = parser.add_subparsers(dest="command")
    sub.add_parser("tui", help="Open interactive wallet TUI")
    sub.add_parser("list", help="List stored credentials")

    receive = sub.add_parser("receive", help="Receive and store credential from offer URI")
    receive.add_argument("offer_uri", help="openid-credential-offer URI")
    receive.add_argument("--label", help="optional custom label")

    view = sub.add_parser("view", help="Show credential details")
    view.add_argument("credential_id", help="stored credential id")

    present = sub.add_parser("present", help="Present a stored credential to verifier")
    present.add_argument("credential_id", help="stored credential id")
    present.add_argument("request_uri", help="OID4VP request URI")
    present.add_argument(
        "--claims",
        help="comma-separated claim keys; default presents all available disclosures",
    )

    delete = sub.add_parser("delete", help="Delete stored credential")
    delete.add_argument("credential_id", help="stored credential id")

    return parser


def _build_simulator(store_path: str) -> SuperuserDigitalIdentityWalletSimulator:
    return SuperuserDigitalIdentityWalletSimulator(Path(store_path).expanduser().resolve())


def _run_tui(simulator: SuperuserDigitalIdentityWalletSimulator, _args: argparse.Namespace) -> None:
    simulator.run_tui()


def _run_list(simulator: SuperuserDigitalIdentityWalletSimulator, _args: argparse.Namespace) -> None:
    simulator._print_credentials_table()


def _run_receive(simulator: SuperuserDigitalIdentityWalletSimulator, args: argparse.Namespace) -> None:
    stored = simulator.receive_credential(offer_uri=args.offer_uri, label=args.label)
    print(f"Stored credential id: {stored.id}")


def _run_view(simulator: SuperuserDigitalIdentityWalletSimulator, args: argparse.Namespace) -> None:
    simulator.print_credential_details(args.credential_id)


def _run_present(simulator: SuperuserDigitalIdentityWalletSimulator, args: argparse.Namespace) -> None:
    requested_claims = None
    if args.claims:
        requested_claims = parse_claims_csv(args.claims)

    result = simulator.present_for_verification(
        credential_id=args.credential_id,
        presentation_request_uri=args.request_uri,
        requested_claims=requested_claims,
    )
    print(json.dumps(result, indent=2))


def _run_delete(simulator: SuperuserDigitalIdentityWalletSimulator, args: argparse.Namespace) -> None:
    deleted = simulator.delete_credential(args.credential_id)
    print("Deleted" if deleted else "Credential not found")


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()
    simulator = _build_simulator(args.store)

    handlers: dict[str | None, Callable[[SuperuserDigitalIdentityWalletSimulator, argparse.Namespace], None]] = {
        None: _run_tui,
        "tui": _run_tui,
        "list": _run_list,
        "receive": _run_receive,
        "view": _run_view,
        "present": _run_present,
        "delete": _run_delete,
    }
    handler = handlers.get(args.command)
    if handler:
        handler(simulator, args)
        return

    raise RuntimeError(f"Unsupported command: {args.command}")


if __name__ == "__main__":
    main()
