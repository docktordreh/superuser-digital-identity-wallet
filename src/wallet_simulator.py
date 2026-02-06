#!/usr/bin/env python3
"""Wallet simulator CLI wrapper.

The implementation lives in the standalone `eudi_wallet` package.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from eudi_wallet.simulator import DEFAULT_WALLET_FILE, EudiWalletSimulator


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="EUDI wallet simulator")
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


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()

    simulator = EudiWalletSimulator(Path(args.store).expanduser().resolve())

    if args.command in (None, "tui"):
        simulator.run_tui()
        return

    if args.command == "list":
        simulator._print_credentials_table()
        return

    if args.command == "receive":
        stored = simulator.receive_credential(offer_uri=args.offer_uri, label=args.label)
        print(f"Stored credential id: {stored.id}")
        return

    if args.command == "view":
        simulator.print_credential_details(args.credential_id)
        return

    if args.command == "present":
        requested_claims = None
        if args.claims:
            requested_claims = [claim.strip() for claim in args.claims.split(",") if claim.strip()]
        result = simulator.present_for_verification(
            credential_id=args.credential_id,
            presentation_request_uri=args.request_uri,
            requested_claims=requested_claims,
        )
        print(json.dumps(result, indent=2))
        return

    if args.command == "delete":
        deleted = simulator.delete_credential(args.credential_id)
        print("Deleted" if deleted else "Credential not found")
        return

    raise RuntimeError(f"Unsupported command: {args.command}")


if __name__ == "__main__":
    main()
