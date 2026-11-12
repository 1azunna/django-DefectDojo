"""Shared by every Pro test that counts queries."""
from time import monotonic
from unittest.mock import patch


class PinnedMfaClockMixin:

    """
    Pins the clock of dojo.pro.identity.mfa for the test.

    force_login reads the MFA stamp afresh, and mfa.settings_stamp then reuses it for STAMP_TTL_SECONDS (10 s) per
    process: a test still counting queries more than 10 s after sign-in (a slow full run) would make whichever request
    crosses the interval run one more query. With the clock pinned the stamp read at sign-in holds for the whole test,
    so query counts never depend on how long the test has run. A test that moves the clock itself (patching
    mfa.monotonic inside the test) still can.

    The pin is entered in unittest's ``_callSetUp``, before ``setUp`` runs, so it holds for sign-ins made in setUp and
    for test classes whose setUp does not call super().
    """

    def _callSetUp(self):
        self.enterContext(patch("dojo.pro.identity.mfa.monotonic", return_value=monotonic()))
        super()._callSetUp()
