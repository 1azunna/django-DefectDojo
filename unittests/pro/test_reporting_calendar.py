"""Calendar Feeds & Exports (P2 2.6, owner answer Q12): the iCal token, the login-exempt feed, the export and the page."""
import hashlib
import logging
import re
from datetime import UTC, date, datetime, timedelta
from unittest.mock import patch
from urllib.parse import urlsplit

import vobject
from django.conf import settings
from django.core.cache import cache
from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, Engagement, System_Settings, Test, Test_Type
from dojo.pro.reporting import calendar_feeds
from dojo.pro.reporting.constants import MAX_CALENDAR_FEEDS_PER_USER
from dojo.pro.reporting.models import CalendarFeed
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

FEED = reverse("pro_calendar_feed")
WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)\b", re.IGNORECASE)
TOKEN_IN_PAGE = re.compile(r"ddcal_[A-Za-z0-9]{12}_[A-Za-z0-9_-]{43}")
HOST = urlsplit(settings.SITE_URL).hostname
BASE = settings.SITE_URL.rstrip("/")
REAL_TOKEN_URLSAFE = calendar_feeds.secrets.token_urlsafe


def underscored_secret(nbytes):
    """A real token_urlsafe secret whose second character is "_" (the URL-safe alphabet includes it)."""
    return "e_" + REAL_TOKEN_URLSAFE(nbytes)[2:]


def secret_of(token):
    """The whole secret: ``<prefix>_<lookup>_<secret>``, where only the secret may contain "_"."""
    return token.split("_", 2)[2]


def parse(body):
    """The calendar as vobject (an independent RFC 5545 parser) reads it."""
    return vobject.readOne(body.decode("utf-8") if isinstance(body, bytes) else body)


class CalendarWorldMixin(ProWorldMixin):

    """ProWorldMixin (the reader may view asset A only) plus dated engagements and tests on both assets."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        today = timezone.localdate()
        cls.scan_type, _ = Test_Type.objects.get_or_create(name="Cal Unit Scan")
        cls.eng_a = Engagement.objects.create(
            name="A Pen Test, phase 1; scope\nnotes", product=cls.asset_a, target_start=today,
            target_end=today + timedelta(days=2), engagement_type="Interactive", status="In Progress", lead=cls.admin)
        cls.eng_a_ci = Engagement.objects.create(name="A Pipeline", product=cls.asset_a, target_start=today,
                                                 target_end=today, engagement_type="CI/CD")
        cls.eng_b = Engagement.objects.create(name="B Secret Engagement", product=cls.asset_b, target_start=today,
                                              target_end=today, engagement_type="Interactive")
        cls.eng_a_old = Engagement.objects.create(name="A Old Engagement", product=cls.asset_a,
                                                  target_start=today - timedelta(days=30),
                                                  target_end=today - timedelta(days=20), engagement_type="Interactive")
        begins = timezone.now().replace(microsecond=0)
        cls.cal_test_a = Test.objects.create(engagement=cls.eng_a_ci, test_type=cls.scan_type, scan_type="Cal Unit Scan",
                                             title="A Timed Test", target_start=begins,
                                             target_end=begins + timedelta(hours=3), lead=cls.reader)
        cls.cal_test_b = Test.objects.create(engagement=cls.eng_b, test_type=cls.scan_type, scan_type="Cal Unit Scan",
                                             title="B Secret Test", target_start=begins,
                                             target_end=begins + timedelta(hours=1))

    def setUp(self):
        super().setUp()
        System_Settings.objects.update(enable_calendar=True, read_only_mode=False)
        cache.clear()
        reset_l1_cache()

    def feed_for(self, user, **fields):
        return calendar_feeds.issue_feed(user, name=fields.pop("name", f"{user.username} feed"), **fields)

    def fetch(self, token, client=None):
        return (client or Client()).get(FEED, {"token": token})


class CalendarIcsTest(CalendarWorldMixin, DojoTestCase):

    def test_text_escaping_of_commas_semicolons_backslashes_and_newlines(self):
        self.assertEqual(calendar_feeds.escape_text("a,b;c\\d\ne\r\nf\rg\x00\x07h"), "a\\,b\\;c\\\\d\\ne\\nf\\ngh")
        body = self.fetch(self.feed_for(self.admin)[1]).content
        self.assertIn(b"SUMMARY:DefectDojo Engagement - A Pen Test\\, phase 1\\; scope\\nnotes (ID: ", body)
        summaries = {str(e.summary.value) for e in parse(body).vevent_list}
        self.assertIn(f"DefectDojo Engagement - A Pen Test, phase 1; scope\nnotes (ID: {self.eng_a.id})", summaries)

    def test_lines_folded_at_75_octets_without_splitting_utf8(self):
        long_name = "Ünïcödé 🙂 " * 20
        Engagement.objects.filter(pk=self.eng_a.pk).update(name=long_name)
        body = self.fetch(self.feed_for(self.admin, name="Café " * 19)[1]).content
        self.assertTrue(body.endswith(b"\r\n"))
        self.assertNotIn(b"\n", body.replace(b"\r\n", b""))  # every line ends CRLF, no bare LF or CR
        lines = body.split(b"\r\n")[:-1]
        folded = [line for line in lines if line.startswith(b" ")]
        self.assertTrue(folded)
        for line in lines:
            self.assertLessEqual(len(line), 75, line)
            line.decode("utf-8")  # a fold never splits a UTF-8 character
        calendar = parse(body)
        self.assertEqual(calendar.contents["x-wr-calname"][0].value, "Café " * 19)
        self.assertIn(f"DefectDojo Engagement - {long_name} (ID: {self.eng_a.id})",
                      {str(e.summary.value) for e in calendar.vevent_list})

    def test_engagements_are_all_day_and_tests_are_timed(self):
        body = self.fetch(self.feed_for(self.admin)[1]).content.decode()
        start, end = self.eng_a.target_start, self.eng_a.target_end + timedelta(days=1)
        self.assertIn(f"UID:engagement-{self.eng_a.id}@{HOST}\r\n", body)
        self.assertIn(f"DTSTART;VALUE=DATE:{start:%Y%m%d}\r\nDTEND;VALUE=DATE:{end:%Y%m%d}\r\n", body)
        events = {e.uid.value: e for e in parse(body).vevent_list}
        engagement = events[f"engagement-{self.eng_a.id}@{HOST}"]
        self.assertIsInstance(engagement.dtstart.value, date)
        self.assertNotIsInstance(engagement.dtstart.value, datetime)
        self.assertEqual(engagement.dtend.value, end)  # exclusive end: the day after target_end
        single = events[f"engagement-{self.eng_a_ci.id}@{HOST}"]
        self.assertEqual(single.dtend.value - single.dtstart.value, timedelta(days=1))  # a one-day engagement
        test = events[f"test-{self.cal_test_a.id}@{HOST}"]
        self.assertEqual(test.dtstart.value, self.cal_test_a.target_start.astimezone(UTC))
        self.assertEqual(test.dtend.value, self.cal_test_a.target_end.astimezone(UTC))
        self.assertEqual(test.dtstart.value.utcoffset(), timedelta(0))
        self.assertEqual(test.url.value, f"{BASE}/test/{self.cal_test_a.id}")
        for event in events.values():
            self.assertTrue(event.dtstamp.value.tzinfo)

    def test_uid_is_stable_across_fetches_and_rotation(self):
        feed, token = self.feed_for(self.admin)
        first = sorted(e.uid.value for e in parse(self.fetch(token).content).vevent_list)
        cache.clear()
        token = calendar_feeds.rotate_feed(feed)
        second = sorted(e.uid.value for e in parse(self.fetch(token).content).vevent_list)
        self.assertEqual(first, second)
        self.assertEqual(len(first), len(set(first)))


class CalendarFeedTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, CalendarWorldMixin, DojoTestCase):

    @patch.object(calendar_feeds.secrets, "token_urlsafe", underscored_secret)
    def test_token_is_stored_hashed_and_never_shown_again(self):
        self.client.force_login(self.reader)
        response = self.client.post(reverse("pro_calendar_feed_add"), {"name": "Mine", "include_engagements": "on",
                                                                       "include_tests": "on", "days_before": 30,
                                                                       "days_after": 60})
        self.assertEqual(response.status_code, 200)
        tokens = TOKEN_IN_PAGE.findall(response.content.decode())
        self.assertEqual(len(set(tokens)), 1)
        token = tokens[0]
        self.assertIn("no-store", response["Cache-Control"])
        feed = CalendarFeed.objects.get(user=self.reader)
        self.assertEqual(feed.token_hash, hashlib.sha256(token.encode()).hexdigest())
        self.assertEqual(token.split("_", 2)[1], feed.lookup)
        stored = [str(v) for v in CalendarFeed.objects.filter(pk=feed.pk).values().get().values()]
        self.assertFalse([value for value in stored if token in value or secret_of(token) in value])
        page = self.client.get(reverse("pro_calendar_exports")).content.decode()
        self.assertIn("Mine", page)
        self.assertEqual(TOKEN_IN_PAGE.findall(page), [])
        self.assertNotIn(secret_of(token), page)

    def test_feed_lists_only_what_the_token_user_can_see(self):
        body = self.fetch(self.feed_for(self.reader)[1]).content.decode()
        uids = {e.uid.value for e in parse(body).vevent_list}
        self.assertEqual(uids, {f"engagement-{self.eng_a.id}@{HOST}", f"engagement-{self.eng_a_ci.id}@{HOST}",
                                f"engagement-{self.eng_a_old.id}@{HOST}",
                                f"engagement-{self.test_a.engagement_id}@{HOST}",
                                f"test-{self.cal_test_a.id}@{HOST}", f"test-{self.test_a.id}@{HOST}"})
        for hidden in ("B Secret", "Pro Asset B", f"engagement-{self.eng_b.id}@", f"test-{self.cal_test_b.id}@"):
            self.assertNotIn(hidden, body)
        admin_body = self.fetch(self.feed_for(self.admin)[1]).content.decode()
        self.assertIn("B Secret Engagement", admin_body)
        self.assertIn("B Secret Test", admin_body)

    def test_access_is_checked_when_the_feed_is_fetched(self):
        _, token = self.feed_for(self.outsider)
        self.assertEqual(parse(self.fetch(token).content).contents.get("vevent", []), [])
        self.asset_b.authorized_users.add(self.outsider)
        body = self.fetch(token).content.decode()  # the next fetch, with nothing cleared
        self.assertIn("B Secret Engagement", body)
        self.assertNotIn("A Pen Test", body)

    def test_unknown_rotated_revoked_and_malformed_tokens_get_the_same_404(self):
        live_feed, live = self.feed_for(self.reader)
        rotated_feed, old = self.feed_for(self.reader, name="rotated")
        calendar_feeds.rotate_feed(rotated_feed)
        revoked_feed, revoked = self.feed_for(self.reader, name="revoked")
        revoked_feed.delete()
        _, inactive = self.feed_for(self.staff)
        Dojo_User.objects.filter(pk=self.staff.pk).update(is_active=False)
        lookup = live.split("_")[1]
        cases = {
            "no token": {}, "empty": {"token": ""}, "malformed": {"token": "abc"},
            "unknown": {"token": f"ddcal_{'Z' * 12}_{'a' * 43}"},
            "known lookup, wrong secret": {"token": f"ddcal_{lookup}_{'b' * 43}"},
            "rotated": {"token": old}, "revoked": {"token": revoked}, "deactivated user": {"token": inactive},
            "token in a second parameter": {"token": "x", "t": live},
        }
        answers = {}
        for label, params in cases.items():
            cache.clear()
            response = Client().get(FEED, params)
            answers[label] = (response.status_code, response.content, response["Content-Type"],
                              response["Cache-Control"])
        self.assertEqual(set(answers.values()), {(404, b"Not found.", "text/plain; charset=utf-8",
                                                  "private, no-store, max-age=0")}, answers)
        System_Settings.objects.update(enable_calendar=False)
        reset_l1_cache()
        cache.clear()
        response = self.fetch(live)
        self.assertEqual((response.status_code, response.content), (404, b"Not found."))
        System_Settings.objects.update(enable_calendar=True)
        reset_l1_cache()
        cache.clear()
        self.assertEqual(self.fetch(live).status_code, 200)
        self.assertEqual(live_feed.user, self.reader)

    def test_feed_needs_no_session_or_csrf_and_is_never_cached(self):
        _, token = self.feed_for(self.reader)
        client = Client(enforce_csrf_checks=True)
        response = client.get(FEED, {"token": token})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "text/calendar; charset=utf-8")
        self.assertEqual(response["Cache-Control"], "private, no-store, max-age=0")
        self.assertEqual(response["Referrer-Policy"], "no-referrer")
        self.assertNotIn("sessionid", response.cookies)
        self.assertNotIn("csrftoken", response.cookies)
        self.assertEqual(client.head(FEED, {"token": token}).status_code, 200)
        self.assertEqual(client.post(f"{FEED}?token={token}").status_code, 403)  # CSRF refuses a POST first
        self.assertEqual(Client().post(f"{FEED}?token={token}").status_code, 405)
        # a signed-in browser opening the URL still gets the token user's calendar, not its own
        self.client.force_login(self.admin)
        self.assertNotIn(b"B Secret", self.client.get(FEED, {"token": token}).content)

    @override_settings(PRO_CALENDAR_FEED_RATE="2/m")
    def test_feed_is_rate_limited_per_token(self):
        _, first = self.feed_for(self.reader)
        _, second = self.feed_for(self.reader, name="second")
        self.assertEqual([self.fetch(first).status_code for _ in range(3)], [200, 200, 429])
        limited = self.fetch(first)
        self.assertEqual((limited.status_code, limited["Retry-After"]), (429, "3600"))
        self.assertNotIn(b"BEGIN:VCALENDAR", limited.content)
        self.assertEqual(self.fetch(second).status_code, 200)  # another token has its own budget
        unknown = f"ddcal_{'Q' * 12}_{'c' * 43}"
        self.assertEqual([self.fetch(unknown).status_code for _ in range(3)], [404, 404, 429])
        cache.clear()
        self.assertEqual(self.fetch(first).status_code, 200)

    def test_last_used_is_written_at_most_every_five_minutes_and_not_in_read_only_mode(self):
        feed, token = self.feed_for(self.reader)
        self.assertEqual(self.fetch(token).status_code, 200)
        feed.refresh_from_db()
        first = feed.last_used
        self.assertIsNotNone(first)
        with CaptureQueriesContext(connection) as queries:
            self.assertEqual(self.fetch(token).status_code, 200)
        self.assertEqual([q["sql"] for q in queries.captured_queries if WRITES.search(q["sql"])], [])
        CalendarFeed.objects.filter(pk=feed.pk).update(last_used=first - timedelta(minutes=6))
        self.fetch(token)
        feed.refresh_from_db()
        self.assertGreater(feed.last_used, first - timedelta(minutes=1))
        System_Settings.objects.update(read_only_mode=True)
        reset_l1_cache()
        CalendarFeed.objects.filter(pk=feed.pk).update(last_used=None)
        with CaptureQueriesContext(connection) as queries:
            response = self.fetch(token)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"A Pen Test", response.content)
        self.assertEqual([q["sql"] for q in queries.captured_queries if WRITES.search(q["sql"])], [])
        feed.refresh_from_db()
        self.assertIsNone(feed.last_used)

    def test_filters_follow_pro(self):
        def uids(**filters):
            return {e.uid.value.split("@")[0] for e in
                    parse(self.fetch(self.feed_for(self.admin, **filters)[1]).content).contents.get("vevent", [])}

        ci_only = uids(engagement_types=["CI/CD"])
        self.assertIn(f"engagement-{self.eng_a_ci.id}", ci_only)
        self.assertNotIn(f"engagement-{self.eng_a.id}", ci_only)
        self.assertIn(f"test-{self.cal_test_b.id}", ci_only)  # engagement filters never narrow tests (as in Pro)
        unassigned = uids(leads=["null"])
        self.assertNotIn(f"engagement-{self.eng_a.id}", unassigned)  # lead admin
        self.assertNotIn(f"test-{self.cal_test_a.id}", unassigned)  # lead reader
        self.assertIn(f"engagement-{self.eng_b.id}", unassigned)
        self.assertIn(f"test-{self.cal_test_b.id}", unassigned)
        led = uids(leads=[str(self.reader.id)], include_engagements=False)
        self.assertEqual(led, {f"test-{self.cal_test_a.id}"})
        statuses = uids(engagement_statuses=["In Progress"], include_tests=False)
        self.assertEqual(statuses, {f"engagement-{self.eng_a.id}"})
        typed = uids(test_types=[str(self.test_type.id)], include_engagements=False)
        self.assertEqual(typed, {f"test-{self.test_a.id}", f"test-{self.test_b.id}"})

    def test_window_and_event_cap_bound_the_feed(self):
        recent = {e.uid.value.split("@")[0] for e in parse(self.fetch(
            self.feed_for(self.admin, days_before=10, days_after=1)[1]).content).vevent_list}
        self.assertNotIn(f"engagement-{self.eng_a_old.id}", recent)
        self.assertIn(f"engagement-{self.eng_a.id}", recent)
        wide = {e.uid.value.split("@")[0] for e in parse(self.fetch(
            self.feed_for(self.admin, days_before=25, days_after=1)[1]).content).vevent_list}
        self.assertIn(f"engagement-{self.eng_a_old.id}", wide)
        today = timezone.localdate()
        events, truncated = calendar_feeds.collect_events(self.admin, calendar_feeds.CalendarFilter(),
                                                          today - timedelta(days=60), today, limit=2)
        self.assertEqual(len(events), 2)
        self.assertTrue(truncated)
        self.assertEqual(events[0].uid.split("@")[0], f"engagement-{self.eng_a_old.id}")  # earliest first
        _, truncated = calendar_feeds.collect_events(self.admin, calendar_feeds.CalendarFilter(),
                                                     today - timedelta(days=60), today, limit=50)
        self.assertFalse(truncated)

    @patch.object(calendar_feeds.secrets, "token_urlsafe", underscored_secret)
    def test_token_is_never_logged(self):
        records = []

        class Collect(logging.Handler):
            def emit(self, record):
                records.append(self.format(record))

        handler = Collect(level=logging.DEBUG)
        loggers = [logging.getLogger(), logging.getLogger("django.request"), logging.getLogger("django.security"),
                   logging.getLogger("dojo"), logging.getLogger("dojo.pro")]
        levels = [lg.level for lg in loggers]
        for lg in loggers:
            lg.addHandler(handler)
            lg.setLevel(logging.DEBUG)
        try:
            feed, token = self.feed_for(self.reader)
            self.fetch(token)
            calendar_feeds.rotate_feed(feed)
            self.fetch(token)  # rotated: 404, logged by django.request with the path only
            self.fetch(token[:-1] + "!")  # malformed
        finally:
            for lg, level in zip(loggers, levels, strict=True):
                lg.removeHandler(handler)
                lg.setLevel(level)
        self.assertTrue(any("Not Found" in r for r in records), records)
        self.assertIn("_", secret_of(token))
        self.assertEqual([r for r in records if secret_of(token) in r or token.split("_", 2)[1] in r], [])


class CalendarPagesTest(CalendarWorldMixin, DojoTestCase):

    def test_create_rotate_revoke(self):
        self.client.force_login(self.reader)
        page = self.client.get(reverse("pro_calendar_exports"))
        self.assertContains(page, "No calendar feeds yet.")
        created = self.client.post(reverse("pro_calendar_feed_add"), {
            "name": "Team calendar", "include_engagements": "on", "engagement_types": ["CI/CD"],
            "days_before": 7, "days_after": 14})
        first = TOKEN_IN_PAGE.search(created.content.decode())[0]
        self.assertContains(created, f"{BASE}/calendar/feed.ics?token={first}")
        feed = CalendarFeed.objects.get(user=self.reader)
        self.assertEqual((feed.name, feed.include_tests, feed.engagement_types, feed.days_before, feed.days_after),
                         ("Team calendar", False, ["CI/CD"], 7, 14))
        self.assertEqual(self.fetch(first).status_code, 200)
        rotated = self.client.post(reverse("pro_calendar_feed_rotate", args=[feed.id]))
        second = TOKEN_IN_PAGE.search(rotated.content.decode())[0]
        self.assertNotEqual(first, second)
        self.assertContains(rotated, "The previous URL no longer works.")
        cache.clear()
        self.assertEqual(self.fetch(first).status_code, 404)
        self.assertEqual(self.fetch(second).status_code, 200)
        revoked = self.client.post(reverse("pro_calendar_feed_revoke", args=[feed.id]))
        self.assertRedirects(revoked, reverse("pro_calendar_exports"), fetch_redirect_response=False)
        self.assertFalse(CalendarFeed.objects.filter(pk=feed.pk).exists())
        cache.clear()
        self.assertEqual(self.fetch(second).status_code, 404)

    def test_another_users_feed_is_404_like_a_missing_one(self):
        feed, token = self.feed_for(self.admin)
        self.client.force_login(self.reader)
        for name in ("pro_calendar_feed_rotate", "pro_calendar_feed_revoke"):
            other = self.client.post(reverse(name, args=[feed.id]))
            missing = self.client.post(reverse(name, args=[feed.id + 1000]))
            self.assertEqual((other.status_code, missing.status_code), (404, 404), name)
        page = self.client.get(reverse("pro_calendar_exports")).content.decode()
        self.assertNotIn(feed.name, page)
        feed.refresh_from_db()
        self.assertEqual(feed.token_hash, hashlib.sha256(token.encode()).hexdigest())
        self.assertEqual(self.fetch(token).status_code, 200)

    def test_feeds_per_user_are_capped(self):
        for n in range(MAX_CALENDAR_FEEDS_PER_USER):
            self.feed_for(self.reader, name=f"feed {n}")
        self.client.force_login(self.reader)
        response = self.client.post(reverse("pro_calendar_feed_add"), {"name": "one more", "include_tests": "on",
                                                                       "days_before": 1, "days_after": 1})
        self.assertContains(response, "the most one user may have")
        self.assertEqual(TOKEN_IN_PAGE.findall(response.content.decode()), [])
        self.assertEqual(CalendarFeed.objects.filter(user=self.reader).count(), MAX_CALENDAR_FEEDS_PER_USER)
        self.feed_for(self.admin)  # another user's feeds do not count
        self.assertEqual(CalendarFeed.objects.filter(user=self.admin).count(), 1)

    def test_export_downloads_only_visible_events_and_requires_dates(self):
        self.client.force_login(self.reader)
        today = timezone.localdate()
        response = self.client.get(reverse("pro_calendar_export_download"), {
            "include_engagements": "on", "include_tests": "on",
            "start_date": f"{today - timedelta(days=1):%Y-%m-%d}", "end_date": f"{today + timedelta(days=1):%Y-%m-%d}"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Disposition"], f'attachment; filename="ics-export-{today:%Y-%m-%d}.ics"')
        self.assertEqual(response["Cache-Control"], "private, no-store, max-age=0")
        uids = {e.uid.value.split("@")[0] for e in parse(response.content).vevent_list}
        self.assertIn(f"engagement-{self.eng_a.id}", uids)
        self.assertIn(f"test-{self.cal_test_a.id}", uids)
        self.assertNotIn(f"engagement-{self.eng_a_old.id}", uids)  # outside the dates
        self.assertNotIn(b"B Secret", response.content)
        missing = self.client.get(reverse("pro_calendar_export_download"), {"include_engagements": "on"})
        self.assertEqual(missing.status_code, 400)
        self.assertContains(missing, "This field is required.", count=2, status_code=400)
        backwards = self.client.get(reverse("pro_calendar_export_download"), {
            "include_tests": "on", "start_date": "2026-05-02", "end_date": "2026-05-01"})
        self.assertContains(backwards, "End Date must be on or after Start Date.", status_code=400)
        too_long = self.client.get(reverse("pro_calendar_export_download"), {
            "include_tests": "on", "start_date": "2024-01-01", "end_date": "2026-05-01"})
        self.assertContains(too_long, "Export at most 731 days at a time.", status_code=400)

    def test_pages_with_forms_keep_a_referrer_policy_that_sends_an_origin(self):
        """Under Referrer-Policy: no-referrer, Chromium posts these forms with "Origin: null" and CSRF refuses them."""
        feed, _ = self.feed_for(self.reader)
        self.client.force_login(self.reader)
        pages = {"page": self.client.get(reverse("pro_calendar_exports")),
                 "form": self.client.get(reverse("pro_calendar_feed_add")),
                 "token": self.client.post(reverse("pro_calendar_feed_rotate", args=[feed.id]))}
        for name, page in pages.items():
            self.assertEqual(page.status_code, 200, name)
            self.assertNotEqual(page.get("Referrer-Policy"), "no-referrer", name)
            self.assertEqual(page["Cache-Control"], "private, no-store, max-age=0", name)
        self.assertEqual(self.fetch(TOKEN_IN_PAGE.search(pages["token"].content.decode())[0])["Referrer-Policy"],
                         "no-referrer")

    def test_calendar_disabled_hides_the_pages(self):
        System_Settings.objects.update(enable_calendar=False)
        reset_l1_cache()
        self.client.force_login(self.admin)
        for name in ("pro_calendar_exports", "pro_calendar_export_download", "pro_calendar_feed_add"):
            self.assertEqual(self.client.get(reverse(name)).status_code, 404, name)

    def test_calendar_disabled_refuses_rotate_and_revoke(self):
        feed, _token = self.feed_for(self.reader)
        System_Settings.objects.update(enable_calendar=False)
        reset_l1_cache()
        self.client.force_login(self.reader)
        for name in ("pro_calendar_feed_rotate", "pro_calendar_feed_revoke"):
            self.assertEqual(self.client.post(reverse(name, args=[feed.id])).status_code, 404, name)
        self.assertEqual(CalendarFeed.objects.get(pk=feed.pk).token_hash, feed.token_hash)

    def test_lead_choices_are_users_the_editor_can_see(self):
        self.client.force_login(self.outsider)
        page = self.client.get(reverse("pro_calendar_feed_add")).content.decode()
        self.assertNotIn(f'value="{self.reader.id}">pro-reader<', page)
        self.assertIn('value="null">Unassigned<', page)
        self.client.force_login(self.reader)
        page = self.client.get(reverse("pro_calendar_feed_add")).content.decode()
        self.assertIn(f'value="{self.reader.id}">pro-reader<', page)
