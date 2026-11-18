"""
Calendar Feeds & Exports (P2 2.6, owner answer Q12).

* **Export** (Pro's ``/ui/calendar-exports``): a one-off ``.ics`` of the signed-in user's engagements and tests between
  two dates, narrowed by Pro's calendar filters.
* **Feeds** (the fork's, Q12): a per-user iCal subscription URL. The token is ``ddcal_<lookup>_<secret>``: ``lookup``
  (12 letters and digits) is stored in clear to find the row, and only the SHA-256 of the whole token is kept, compared
  in constant time. A secret of 256 random bits needs no slow hash. The token is shown once, when it is issued or
  rotated. A feed answers only while its user is active and the calendar is enabled, and it lists what that user may
  view when the client fetches it (``get_authorized_engagements`` / ``get_authorized_tests`` as that user).

Both render RFC 5545 text here (``render_ics``): CRLF line ends, TEXT values escaped, lines folded at 75 octets without
splitting a UTF-8 character, engagements as all-day events (exclusive DTEND) and tests as UTC date-times.
"""
import hashlib
import hmac
import logging
import re
import secrets
import string
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from urllib.parse import urlsplit

from crum import impersonate
from django.conf import settings
from django.db import DatabaseError, transaction
from django.db.models import Q
from django.urls import reverse
from django.utils import timezone

from dojo.authorization.roles_permissions import Permissions
from dojo.engagement.queries import get_authorized_engagements
from dojo.pro.archived import live
from dojo.pro.reporting.constants import (
    CALENDAR_FEED_PREFIX,
    CALENDAR_LOOKUP_LENGTH,
    CALENDAR_SECRET_BYTES,
    LAST_USED_RESOLUTION_SECONDS,
    MAX_CALENDAR_EVENTS,
    UNASSIGNED_LEAD,
)
from dojo.pro.reporting.models import CalendarFeed
from dojo.pro.safe_logging import log_error
from dojo.test.queries import get_authorized_tests
from dojo.utils import get_system_setting

logger = logging.getLogger(__name__)

LOOKUP_ALPHABET = string.ascii_letters + string.digits
# token_urlsafe(32) is 43 characters of the URL-safe base64 alphabet
TOKEN_RE = re.compile(rf"^{CALENDAR_FEED_PREFIX}_([A-Za-z0-9]{{{CALENDAR_LOOKUP_LENGTH}}})_([A-Za-z0-9_-]{{43}})$")
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
FOLD_OCTETS = 75


# ---------- tokens ----------

def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _new_token() -> tuple[str, str]:
    lookup = "".join(secrets.choice(LOOKUP_ALPHABET) for _ in range(CALENDAR_LOOKUP_LENGTH))
    return lookup, f"{CALENDAR_FEED_PREFIX}_{lookup}_{secrets.token_urlsafe(CALENDAR_SECRET_BYTES)}"


def _assign_token(feed: CalendarFeed) -> str:
    lookup, token = _new_token()
    while CalendarFeed.objects.filter(lookup=lookup).exists():  # 62^12 lookups: a repeat is practically impossible
        lookup, token = _new_token()
    feed.lookup, feed.token_hash = lookup, token_hash(token)
    return token


def lookup_of(token: str) -> str | None:
    """The lookup part of a well-formed token, or None (a malformed token never reaches the database)."""
    match = TOKEN_RE.match(token or "")
    return match[1] if match else None


def issue_feed(user, **fields) -> tuple[CalendarFeed, str]:
    """A new feed for ``user``, and its token (shown once, never stored)."""
    feed = CalendarFeed(user=user, **fields)
    token = _assign_token(feed)
    feed.save()
    return feed, token


def rotate_feed(feed: CalendarFeed) -> str:
    """Replace the feed's token: the old URL stops working at once. Returns the new token (shown once)."""
    token = _assign_token(feed)
    feed.rotated, feed.last_used = timezone.now(), None
    feed.save(update_fields=["lookup", "token_hash", "rotated", "last_used"])
    return token


def resolve_feed(token: str) -> CalendarFeed | None:
    """The feed a presented token opens, or None for a malformed, unknown, rotated or revoked token or an inactive user."""
    lookup = lookup_of(token)
    if lookup is None:
        return None
    feed = CalendarFeed.objects.select_related("user").filter(lookup=lookup).first()
    if feed is None or not hmac.compare_digest(feed.token_hash, token_hash(token)):
        return None
    if not feed.user.is_active:
        return None
    return feed


def record_use(feed: CalendarFeed) -> None:
    """
    Set Last Used, at most once per 5 minutes: no write when the loaded value is recent, else one conditional UPDATE
    (two clients racing write once). Skipped in read-only mode; a failed write is logged (without the token) and never
    fails the feed.
    """
    now = timezone.now()
    cutoff = now - timedelta(seconds=LAST_USED_RESOLUTION_SECONDS)
    if (feed.last_used and feed.last_used >= cutoff) or get_system_setting("read_only_mode"):
        return
    stale = Q(last_used__isnull=True) | Q(last_used__lt=cutoff)
    try:
        with transaction.atomic():
            CalendarFeed.objects.filter(stale, pk=feed.pk).update(last_used=now)
    except DatabaseError:
        log_error(logger, "Calendar feed %s: Last Used was not recorded", feed.pk)


def feed_url(token: str) -> str:
    """The subscription URL: SITE_URL (never the request's Host header) and the feed path, token in the query."""
    return f"{settings.SITE_URL.rstrip('/')}{reverse('pro_calendar_feed')}?token={token}"


# ---------- events ----------

@dataclass(frozen=True)
class CalendarFilter:

    """Pro's calendar filters. Statuses and types narrow engagements only; leads narrow both; test types tests."""

    include_engagements: bool = True
    include_tests: bool = True
    engagement_statuses: tuple = ()
    engagement_types: tuple = ()
    test_types: tuple = ()
    leads: tuple = ()

    @classmethod
    def of_feed(cls, feed: CalendarFeed) -> "CalendarFilter":
        return cls(include_engagements=feed.include_engagements, include_tests=feed.include_tests,
                   engagement_statuses=tuple(feed.engagement_statuses or ()),
                   engagement_types=tuple(feed.engagement_types or ()),
                   test_types=tuple(feed.test_types or ()), leads=tuple(feed.leads or ()))


@dataclass(frozen=True)
class Event:
    uid: str
    summary: str
    description: str
    url: str
    start: date | datetime
    end: date | datetime


def _lead_q(leads) -> Q | None:
    if not leads:
        return None
    ids = [int(lead) for lead in leads if str(lead).isdigit()]
    query = Q(lead_id__in=ids) if ids else Q(pk__in=[])
    if UNASSIGNED_LEAD in leads:
        query |= Q(lead__isnull=True)
    return query


def _lead_text(username, first, last):
    if not username:
        return ""
    names = ", ".join(n for n in (last, first) if n)
    return f"{username} ({names})" if names else username


def _uid_host():
    return urlsplit(settings.SITE_URL).hostname or "defectdojo"


def _link(name, object_id):
    return f"{settings.SITE_URL.rstrip('/')}{reverse(name, args=[object_id])}"


def _engagement_events(user, filters, start, end, limit):
    with impersonate(user):  # the OSS authorization query reads the current user
        queryset = live(get_authorized_engagements(Permissions.Engagement_View))
    queryset = queryset.filter(target_start__lte=end, target_end__gte=start)
    if filters.engagement_statuses:
        queryset = queryset.filter(status__in=filters.engagement_statuses)
    if filters.engagement_types:
        queryset = queryset.filter(engagement_type__in=filters.engagement_types)
    if (lead_q := _lead_q(filters.leads)) is not None:
        queryset = queryset.filter(lead_q)
    rows = queryset.order_by("target_start", "id").values(
        "id", "name", "target_start", "target_end", "engagement_type", "product_id", "product__name",
        "lead__username", "lead__first_name", "lead__last_name")[:limit]
    host = _uid_host()
    for row in rows:
        lines = [f"Product: {row['product__name']} (ID: {row['product_id']})",
                 f"Engagement Type: {row['engagement_type']}"]
        if lead := _lead_text(row["lead__username"], row["lead__first_name"], row["lead__last_name"]):
            lines.append(f"Lead: {lead}")
        last_day = max(row["target_end"], row["target_start"])
        yield Event(uid=f"engagement-{row['id']}@{host}",
                    summary=f"DefectDojo Engagement - {row['name'] or ''} (ID: {row['id']})",
                    description="\n".join(lines), url=_link("view_engagement", row["id"]),
                    start=row["target_start"], end=last_day + timedelta(days=1))


def _test_events(user, filters, start, end, limit):
    with impersonate(user):
        queryset = live(get_authorized_tests(Permissions.Test_View))
    window_start = datetime.combine(start, time.min, tzinfo=UTC)
    window_end = datetime.combine(end + timedelta(days=1), time.min, tzinfo=UTC)
    queryset = queryset.filter(target_start__lt=window_end, target_end__gte=window_start)
    if filters.test_types:
        queryset = queryset.filter(test_type_id__in=[int(t) for t in filters.test_types if str(t).isdigit()])
    if (lead_q := _lead_q(filters.leads)) is not None:
        queryset = queryset.filter(lead_q)
    rows = queryset.order_by("target_start", "id").values(
        "id", "title", "target_start", "target_end", "test_type__name", "engagement_id", "engagement__name",
        "engagement__product_id", "engagement__product__name",
        "lead__username", "lead__first_name", "lead__last_name")[:limit]
    host = _uid_host()
    for row in rows:
        lines = [f"Product: {row['engagement__product__name']} (ID: {row['engagement__product_id']})",
                 f"Engagement: {row['engagement__name'] or ''} (ID: {row['engagement_id']})"]
        if lead := _lead_text(row["lead__username"], row["lead__first_name"], row["lead__last_name"]):
            lines.append(f"Lead: {lead}")
        begins = row["target_start"].astimezone(UTC)
        yield Event(uid=f"test-{row['id']}@{host}",
                    summary=f"DefectDojo Test - {row['title'] or row['test_type__name']} (ID: {row['id']})",
                    description="\n".join(lines), url=_link("view_test", row["id"]),
                    start=begins, end=max(row["target_end"].astimezone(UTC), begins))


def _sort_key(event):
    start = event.start if isinstance(event.start, datetime) else datetime.combine(event.start, time.min, tzinfo=UTC)
    return start, event.uid


def collect_events(user, filters: CalendarFilter, start: date, end: date, *, limit=MAX_CALENDAR_EVENTS):
    """
    The events between ``start`` and ``end`` (inclusive days) that ``user`` may view, earliest first, at most ``limit``.
    Returns (events, truncated). Run it under a statement timeout.
    """
    events = []
    if filters.include_engagements:
        events.extend(_engagement_events(user, filters, start, end, limit + 1))
    if filters.include_tests:
        events.extend(_test_events(user, filters, start, end, limit + 1))
    events.sort(key=_sort_key)
    return events[:limit], len(events) > limit


def feed_window(feed: CalendarFeed, today: date | None = None) -> tuple[date, date]:
    today = today or timezone.localdate()
    return today - timedelta(days=feed.days_before), today + timedelta(days=feed.days_after)


# ---------- RFC 5545 ----------

def escape_text(value) -> str:
    """A TEXT property value (RFC 5545 3.3.11): backslash, semicolon, comma and line breaks escaped, controls dropped."""
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    text = CONTROL_CHARS.sub("", text)
    return text.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\n", "\\n")


def fold(line: str) -> str:
    """Fold a content line (RFC 5545 3.1): at most 75 octets per line, never inside a UTF-8 character."""
    parts, current, size = [], "", 0
    for char in line:
        octets = len(char.encode("utf-8"))
        if size + octets > FOLD_OCTETS:
            parts.append(current)
            current, size = " ", 1
        current += char
        size += octets
    parts.append(current)
    return "\r\n".join(parts)


def _when(name, value):
    if isinstance(value, datetime):
        return f"{name}:{value.astimezone(UTC):%Y%m%dT%H%M%SZ}"
    return f"{name};VALUE=DATE:{value:%Y%m%d}"


def render_ics(events, *, name: str, refresh_hours: int | None = None, stamp: datetime | None = None) -> str:
    stamp = (stamp or timezone.now()).astimezone(UTC)
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//DefectDojo//Calendar Feeds//EN", "CALSCALE:GREGORIAN",
             "METHOD:PUBLISH", f"X-WR-CALNAME:{escape_text(name)}"]
    if refresh_hours:
        lines += [f"REFRESH-INTERVAL;VALUE=DURATION:PT{refresh_hours}H", f"X-PUBLISHED-TTL:PT{refresh_hours}H"]
    for event in events:
        lines += ["BEGIN:VEVENT", f"UID:{escape_text(event.uid)}", f"DTSTAMP:{stamp:%Y%m%dT%H%M%SZ}",
                  _when("DTSTART", event.start), _when("DTEND", event.end), f"SUMMARY:{escape_text(event.summary)}",
                  f"DESCRIPTION:{escape_text(event.description)}", f"URL:{event.url}", "END:VEVENT"]
    lines.append("END:VCALENDAR")
    return "".join(fold(line) + "\r\n" for line in lines)
