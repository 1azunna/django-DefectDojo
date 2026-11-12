"""
What every downstream integrator client shares: its errors, the per-connector lock and the content-creation budget.

GitHub's limits are per token and shared with every other use of it, so one connector runs at most one call stream
at a time (``connector_lock``), spaces its mutations at least ``MUTATION_SPACING_SECONDS`` apart and creates at most
``CREATES_PER_MINUTE`` / ``CREATES_PER_HOUR`` tickets (``reserve_create``). Every failure is raised as one of:

- ``VendorError``: the push cannot succeed as configured; services records a ``DownstreamError`` row.
- ``RetryLater``: try again after ``countdown`` seconds (None: the caller's exponential backoff). ``record`` False
  means waiting is expected (the budget, the lock) and running out of retries records nothing either.
- ``StaleVendorIdsError``: the vendor no longer knows a cached id; services re-resolves the mapping once.
"""
from __future__ import annotations

import time

from django.core.cache import cache

from dojo.pro.connectors.constants import DOWNSTREAM_ERROR_MESSAGE_MAX
from dojo.pro.diagnostics.services import redact_text

MUTATION_SPACING_SECONDS = 1.0
CREATES_PER_MINUTE = 80
CREATES_PER_HOUR = 500
LOCK_SECONDS = 15 * 60
MAX_COUNTDOWN_SECONDS = 3600


class VendorError(Exception):
    def __init__(self, *, code: str, message: str, original: str = "", error_type: str = "vendor"):
        super().__init__(message)
        self.code = code
        self.message = message
        self.original = original
        self.error_type = error_type


class MappingInvalidError(VendorError):
    def __init__(self, messages: list[str]):
        super().__init__(code="mapping_invalid", message=" ".join(messages))
        self.messages = messages


class StaleVendorIdsError(VendorError):
    def __init__(self, message: str, *, original: str = ""):
        super().__init__(code="not_found", message=message, original=original)


class RetryLater(Exception):  # noqa: N818 -- not an error: the caller waits and tries again
    def __init__(self, *, code: str, message: str, countdown: int | None = None, record: bool = True):
        super().__init__(message)
        self.code = code
        self.message = message
        self.countdown = None if countdown is None else max(1, min(int(countdown), MAX_COUNTDOWN_SECONDS))
        self.record = record


def redacted(text) -> str:
    """A vendor's message as stored: secrets redacted, capped at DOWNSTREAM_ERROR_MESSAGE_MAX characters."""
    return redact_text(str(text or ""))[0][:DOWNSTREAM_ERROR_MESSAGE_MAX]


class connector_lock:  # used as a context manager, like a function

    """At most one call stream per connector; RetryLater (not recorded) when another worker holds it."""

    def __init__(self, connector_id: int):
        self.key = f"pro-downstream:{connector_id}"

    def __enter__(self):
        if not cache.add(self.key, 1, LOCK_SECONDS):
            msg = "Another push to this connector is running."
            raise RetryLater(code="locked", message=msg, countdown=30, record=False)
        return self

    def __exit__(self, *exc):
        cache.delete(self.key)
        return False


def _incr(key: str, ttl: int) -> int:
    cache.add(key, 0, ttl)
    try:
        return cache.incr(key)
    except ValueError:  # expired between add and incr
        cache.set(key, 1, ttl)
        return 1


def reserve_create(connector_id: int, *, now: float | None = None) -> None:
    """Count one ticket creation against the connector's budget, or raise RetryLater until the window ends."""
    now = time.time() if now is None else now
    minute, hour = int(now // 60), int(now // 3600)
    minute_key = f"pro-downstream-budget:{connector_id}:m:{minute}"
    hour_key = f"pro-downstream-budget:{connector_id}:h:{hour}"
    if (cache.get(minute_key) or 0) >= CREATES_PER_MINUTE:
        raise RetryLater(code="budget", message="The connector's ticket creation budget for this minute is used up.",
                         countdown=int((minute + 1) * 60 - now) + 1, record=False)
    if (cache.get(hour_key) or 0) >= CREATES_PER_HOUR:
        raise RetryLater(code="budget", message="The connector's ticket creation budget for this hour is used up.",
                         countdown=int((hour + 1) * 3600 - now) + 1, record=False)
    _incr(minute_key, 120)
    _incr(hour_key, 7200)


class MutationSpacer:

    """Sleeps so that two mutations of one client are at least MUTATION_SPACING_SECONDS apart."""

    def __init__(self):
        self.last = None

    def wait(self):
        if self.last is not None:
            remaining = MUTATION_SPACING_SECONDS - (time.monotonic() - self.last)
            if remaining > 0:
                time.sleep(remaining)
        self.last = time.monotonic()
