# superuser-digital-identity-wallet

Developer wallet for testing digital identity credential retrieval and presentation flows.

This project is intentionally a **DEV wallet**, not a production wallet. It is built to test holder-side protocol behavior (especially OID4VCI + OID4VP with SD-JWT VC), inspect credentials, and debug interoperability quickly.

## What it does

- Receive credentials from OID4VCI credential offers.
- Store credentials locally in a simple JSON wallet store.
- Decode and inspect SD-JWT VC credentials (including disclosures and key binding details).
- Match credentials against OID4VP requests and submit presentations.
- Browse credential details in a terminal UI with panels, scrolling, and copy/export helpers.

## Suggested screenshots

If you add visuals to docs or slides, these are the most useful:

1. **Receive flow**: CLI command + successful "Stored credential id" output.
2. **List view**: credential table with format, label, and claim key preview.
3. **Details TUI**: multi-panel inspector (claims, disclosures, metadata, signatures).
4. **Presentation flow**: OID4VP request handling and verifier submission response.

## Quick start

```bash
python -m venv .env
source .env/bin/activate
pip install -e .
python src/superuser_digital_identity_wallet_cli.py --help
```

Wallet storage location:

- Default: `${XDG_CONFIG_HOME:-~/.config}/superuser-digital-identity-wallet/wallet.json`
- Override: `SUPERUSER_DIGITAL_IDENTITY_WALLET_STORE=/path/to/wallet.json`

## Dev note

Private keys are stored with credentials for local testing convenience. Treat the wallet store as sensitive test data.
