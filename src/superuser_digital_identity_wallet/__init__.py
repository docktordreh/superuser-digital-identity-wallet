"""Standalone digital identity wallet package.

This package is intentionally decoupled from one-core specific APIs so the
wallet can evolve independently and support additional credential formats.
"""

from superuser_digital_identity_wallet.simulator import SuperuserDigitalIdentityWalletSimulator

__all__ = ["SuperuserDigitalIdentityWalletSimulator"]
