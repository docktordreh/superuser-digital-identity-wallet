"""Standalone EUDI wallet package.

This package is intentionally decoupled from one-core specific APIs so the
wallet can evolve independently and support additional credential formats.
"""

from eudi_wallet.simulator import EudiWalletSimulator

__all__ = ["EudiWalletSimulator"]
