"""Shared by every Pro test that counts queries."""
from time import monotonic
from unittest.mock import patch

from dojo.pro.rules import signals as rules_signals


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


class PinnedRulesListenerMixin:

    """
    Holds the Rules engine's per-request listener re-check for the test.

    Every request_started runs dojo.pro.rules.signals.recheck_on_request, which re-reads the "is any On Finding Event
    rule enabled" flag at most once per LISTENER_CACHE_SECONDS (60 s) per process; the flag is cached for the same
    60 s, so the re-check is a query. The interval runs from the process's last check, not from the test's start, so
    in a long run whichever counted request crosses it runs one more query, however short the test. With the
    interval made endless and the last check stamped at set-up, no counted request re-checks. A rule saved in the
    test still re-checks (sync_finding_listener(force=True) ignores the interval).
    """

    def _callSetUp(self):
        self.enterContext(patch.object(rules_signals, "LISTENER_CACHE_SECONDS", float("inf")))
        self.enterContext(patch.object(rules_signals, "_listener_checked_at", monotonic()))
        super()._callSetUp()


class SeededBehaviourSettingsMixin:

    """
    Seeds System Settings' behaviour fields from the environment before the test, as a running instance has.

    Since upstream 3.6.0 (dojo.system_settings.behaviour) the first read of an empty behaviour field writes the
    environment's value into it, once per instance. The test database's row starts empty and each test's changes are
    rolled back, so without this the first request of every test makes that one-time write, and a test asserting that
    a GET writes nothing would see it.
    """

    def _callSetUp(self):
        from dojo.models import System_Settings  # noqa: PLC0415 -- the app registry is ready only once tests run
        from dojo.system_settings.behaviour import seed_from_environment  # noqa: PLC0415 -- same

        seed_from_environment(System_Settings.objects.get(no_cache=True))
        super()._callSetUp()
