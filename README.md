# eudi_wallet_simulator

Standalone EUDI wallet simulator focused on holder-side behavior, independent of one-core APIs.

## Architecture

The codebase is split into composable layers:

- `src/eudi_wallet/simulator.py`
  - Main wallet application service.
  - Orchestrates storage, protocol execution, format handlers, and interactive CLI flows.

- `src/eudi_wallet/store.py`
  - JSON-backed credential storage.
  - Backward-compatible loading for existing wallet files.

- `src/eudi_wallet/models.py`
  - Core data structures (`StoredCredential`, `DetailPanel`, `RetrievedCredential`).

- `src/eudi_wallet/protocols/`
  - `oid4vci.py`: Receive credentials from OID4VCI offers.
  - `oid4vp.py`: Parse OID4VP requests and submit presentations.

- `src/eudi_wallet/formats/`
  - `sd_jwt.py`: Current implemented format handler.
  - `w3c_vc.py`: Extension point for W3C VC with JOSE/COSE.
  - `mdoc.py`: Extension point for ISO/IEC 18013-5 mDoc.

- `src/eudi_wallet/tui/details.py`
  - Curses-based credential inspector with panel navigation, scrolling, wrapping,
    color support, clipboard integration, and `$EDITOR` handoff.

- `src/wallet_simulator.py`
  - CLI entrypoint wrapper around the standalone wallet package.

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
python src/wallet_simulator.py --help
```

Default wallet store path:

- `${XDG_CONFIG_HOME:-~/.config}/eudi-wallet-simulator/wallet.json`
- If set, `EUDI_WALLET_STORE` overrides this path.
