from __future__ import annotations

import pytest

from superuser_digital_identity_wallet.formats.mdoc import MDocFormatHandler
from superuser_digital_identity_wallet.formats.w3c_vc import W3cVcJoseCoseFormatHandler


def test_placeholder_handlers_have_stable_default_behavior() -> None:
    mdoc = MDocFormatHandler()
    w3c = W3cVcJoseCoseFormatHandler()

    with pytest.raises(NotImplementedError):
        mdoc.decode("raw")
    with pytest.raises(NotImplementedError):
        w3c.decode("raw")

    assert mdoc.claim_keys({}) == set()
    assert w3c.claim_keys({}) == set()
    assert mdoc.matches_requested_claims({}, ["x"]) is False
    assert w3c.matches_requested_claims({}, ["x"]) is False
