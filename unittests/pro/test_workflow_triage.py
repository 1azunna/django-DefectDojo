"""Keyboard Triage (pro_workflow): the queue built from an OSS findings list, the detail, the note path and the button."""
import json
import re
from contextlib import contextmanager
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding, JIRA_Issue, NoteHistory
from dojo.pro.hierarchy.queries import ReadTimeoutError
from dojo.pro.workflow import triage
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)


def queue_url(source, offset=0):
    return reverse("pro_finding_triage_queue") + "?" + urlencode({"from": source, "offset": offset})


class KeyboardTriageTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.a_critical = cls.make_finding(cls.test_a, "Critical", title="Bravo critical on A")
        cls.a_high = cls.make_finding(cls.test_a, "High", title="Alpha high on A")
        cls.a_low = cls.make_finding(cls.test_a, "Low", title="Charlie low on A")
        cls.a_closed = cls.make_finding(cls.test_a, "High", title="Delta closed on A", active=False,
                                        is_mitigated=True, mitigated=timezone.now())
        cls.b_high = cls.make_finding(cls.test_b, "High", title="Echo high on B")

    def client_for(self, user, **kwargs):
        client = Client(**kwargs)
        client.force_login(user)
        return client

    def queue(self, user, source, offset=0):
        response = self.client_for(user).get(queue_url(source, offset))
        self.assertEqual(200, response.status_code, response.content)
        return response.json()

    def ids(self, page):
        return [row["id"] for row in page["rows"]]

    def test_queue_holds_only_findings_the_user_can_see(self):
        page = self.queue(self.reader, reverse("open_findings"))
        self.assertEqual({self.a_critical.id, self.a_high.id, self.a_low.id}, set(self.ids(page)))
        self.assertEqual(3, page["total"])
        self.assertNotIn(self.b_high.id, self.ids(self.queue(self.reader, reverse("all_findings"))))
        self.assertEqual(4, self.queue(self.admin, reverse("open_findings"))["total"])
        self.assertEqual({"offset": 0, "total": 0, "has_more": False, "rows": []},
                         self.queue(self.outsider, reverse("open_findings")))

    def test_queue_and_its_count_leave_out_archived_findings(self):
        from dojo.pro.hierarchy import archive  # noqa: PLC0415 -- test-only import

        archive.archive(self.admin, "finding", [self.a_high.id], "Noise")
        archive.archive(self.admin, "product", [self.asset_b.id], "Retired asset")
        page = self.queue(self.admin, reverse("open_findings"))
        self.assertEqual(([self.a_critical.id, self.a_low.id], 2), (self.ids(page), page["total"]))
        # The OSS list itself is unchanged (owner answer Q8): it still lists the archived findings.
        self.assertEqual(4, Finding.objects.filter(active=True).count())

    def test_queue_follows_the_lists_view_filters_and_sort(self):
        page = self.queue(self.admin, reverse("open_findings") + "?o=title")
        self.assertEqual([self.a_high.id, self.a_critical.id, self.a_low.id, self.b_high.id], self.ids(page))
        page = self.queue(self.admin, reverse("open_findings") + "?o=-title&severity=High&page=3&page_size=10")
        self.assertEqual([self.b_high.id, self.a_high.id], self.ids(page))
        self.assertEqual([self.a_closed.id], self.ids(self.queue(self.admin, reverse("closed_findings"))))
        product_list = reverse("product_open_findings", args=(self.asset_b.id,))
        self.assertEqual([self.b_high.id], self.ids(self.queue(self.admin, product_list)))
        # The OSS list's default order (numerical severity), then the id.
        self.assertEqual([self.a_critical.id, self.a_high.id, self.b_high.id, self.a_low.id],
                         self.ids(self.queue(self.admin, reverse("open_findings"))))
        row = self.queue(self.admin, reverse("open_findings"))["rows"][0]
        self.assertEqual({"id": self.a_critical.id, "title": self.a_critical.title, "severity": "Critical",
                          "asset": "Pro Asset A"}, row)

    def test_back_url_is_only_ever_a_findings_list_on_this_site(self):
        open_list = reverse("open_findings")
        resolved = triage.resolve_list(open_list + "?o=title&page=2")
        self.assertEqual((open_list + "?o=title&page=2", {"o": ["title"]}),
                         (resolved.back_url, dict(resolved.query.lists())))
        for source in ("https://evil.example/finding/open?o=title", "//evil.example/finding/open?o=title",
                       "https://evil.example/", "/finding/" + str(self.a_high.id), "javascript:alert(1)", "", None,
                       reverse("view_product", args=(self.asset_a.id,))):
            with self.subTest(source=source):
                self.assertIsNone(triage.resolve_list(source))
        admin = self.client_for(self.admin)
        response = admin.get(reverse("pro_finding_triage") + "?" + urlencode({"from": "//evil.example/finding/open"}))
        self.assertEqual(200, response.status_code)
        config = json.loads(re.search(r'<script id="dd-triage-config" type="application/json">(.*?)</script>',
                                      response.content.decode()).group(1))
        self.assertEqual(open_list, config["back_url"])
        self.assertIn(f'href="{open_list}" data-triage-back', response.content.decode())
        self.assertEqual({"from": [open_list]}, parse_qs(urlsplit(config["queue_url"]).query))

    def test_queue_pages_are_bounded_and_cost_the_same_queries_at_any_length(self):
        admin = self.client_for(self.admin)
        url = queue_url(reverse("open_findings"))
        admin.get(url)
        with CaptureQueriesContext(connection) as few:
            self.assertEqual(200, admin.get(url).status_code)
        for n in range(triage.PAGE_SIZE + 10):
            self.make_finding(self.test_a, "Info", title=f"Bulk {n:03d}")
        with CaptureQueriesContext(connection) as many:
            first = admin.get(url).json()
        self.assertEqual(len(few), len(many))
        # The database returns one page and one row more (to tell whether more follow), never the whole queue.
        limit = f"LIMIT {triage.PAGE_SIZE + 1}"
        self.assertEqual(1, sum(limit in q["sql"] for q in many.captured_queries))
        self.assertEqual(triage.PAGE_SIZE, len(first["rows"]))
        self.assertTrue(first["has_more"])
        self.assertEqual(triage.PAGE_SIZE + 14, first["total"])
        second = admin.get(queue_url(reverse("open_findings"), triage.PAGE_SIZE)).json()
        self.assertEqual(14, len(second["rows"]))
        self.assertFalse(second["has_more"])
        self.assertEqual(set(), set(self.ids(first)) & set(self.ids(second)))
        self.assertEqual(triage.MAX_OFFSET, admin.get(queue_url(reverse("open_findings"), 10**9)).json()["offset"])

    @staticmethod
    def timing_out(fail_on):
        """A statement_timeout that raises ReadTimeoutError on its ``fail_on``-th use (1-based), as Postgres would."""
        uses = []

        @contextmanager
        def fake():
            uses.append(1)
            if len(uses) == fail_on:
                raise ReadTimeoutError
            yield

        return patch("dojo.pro.workflow.triage.statement_timeout", fake)

    def test_a_count_past_the_statement_timeout_is_unavailable_and_slow_rows_are_refused(self):
        reader = self.client_for(self.reader)
        with self.timing_out(fail_on=2):
            page = reader.get(queue_url(reverse("open_findings"))).json()
        self.assertIsNone(page["total"])
        self.assertEqual(3, len(page["rows"]))
        with self.timing_out(fail_on=1):
            response = reader.get(queue_url(reverse("open_findings")))
        self.assertEqual(503, response.status_code)
        self.assertEqual({"error": "The queue took too long to load. Narrow the list's filters and try again."},
                         response.json())

    def test_detail_of_a_hidden_finding_is_the_same_404_as_a_missing_one(self):
        reader = self.client_for(self.reader)
        hidden = reader.get(reverse("pro_finding_triage_finding", args=(self.b_high.id,)))
        missing = reader.get(reverse("pro_finding_triage_finding", args=(10**8,)))
        self.assertEqual((404, 404), (hidden.status_code, missing.status_code))
        self.assertEqual(hidden.content, missing.content)
        detail = reader.get(reverse("pro_finding_triage_finding", args=(self.a_high.id,))).json()
        engagement = self.test_a.engagement
        self.assertEqual({
            "id": self.a_high.id, "title": self.a_high.title, "severity": "High", "status": "Active, Verified",
            "organization": {"name": "Pro PT", "url": reverse("view_product_type", args=(self.prod_type.id,))},
            "asset": {"name": "Pro Asset A", "url": reverse("view_product", args=(self.asset_a.id,))},
            "engagement": {"name": str(engagement), "url": reverse("view_engagement", args=(engagement.id,))},
            "test": {"name": str(self.test_a), "url": reverse("view_test", args=(self.test_a.id,))},
            "description": "d", "mitigation": "m", "url": reverse("view_finding", args=(self.a_high.id,)),
            "can_add_note": True, "notes_url": f"/api/v2/findings/{self.a_high.id}/notes/", "note_types": None,
        }, detail)

    def test_a_note_goes_through_the_oss_notes_api_with_csrf_and_its_side_effects(self):
        JIRA_Issue.objects.create(finding_id=self.a_high.id, jira_id="1001", jira_key="DD-1")
        reader = self.client_for(self.reader, enforce_csrf_checks=True)
        reader.get(reverse("pro_finding_triage"))
        token = reader.cookies["csrftoken"].value
        notes_url = reader.get(reverse("pro_finding_triage_finding", args=(self.a_high.id,))).json()["notes_url"]
        body = json.dumps({"entry": "Checked with the owning team.", "private": False})
        refused = reader.post(notes_url, body, content_type="application/json")
        self.assertEqual(403, refused.status_code)
        with patch("dojo.jira.services.add_comment") as add_comment:
            response = reader.post(notes_url, body, content_type="application/json", HTTP_X_CSRFTOKEN=token)
        self.assertEqual(201, response.status_code, response.content)
        finding = Finding.objects.get(id=self.a_high.id)
        note = finding.notes.get()
        self.assertEqual(("Checked with the owning team.", self.reader.id), (note.entry, note.author_id))
        self.assertEqual(self.reader.id, finding.last_reviewed_by_id)
        self.assertEqual(note.date, finding.last_reviewed)
        self.assertEqual(1, NoteHistory.objects.filter(notes=note).count())
        self.assertEqual(1, add_comment.call_count)
        self.assertEqual((finding.id, note.id), (add_comment.call_args.args[0].id, add_comment.call_args.args[1].id))
        hidden = reader.post(reverse("finding-notes", args=(self.b_high.id,)), body,
                             content_type="application/json", HTTP_X_CSRFTOKEN=token)
        self.assertEqual(404, hidden.status_code)
        self.assertFalse(Finding.objects.get(id=self.b_high.id).notes.exists())

    def test_triage_button_opens_this_list_on_the_findings_lists_only(self):
        admin = self.client_for(self.admin)
        for path in (reverse("open_findings") + "?o=title&severity=High", reverse("closed_findings"),
                     reverse("product_open_findings", args=(self.asset_a.id,)),
                     reverse("engagement_all_findings", args=(self.test_a.engagement.id,))):
            with self.subTest(path=path):
                html = admin.get(path).content.decode()
                links = re.findall(r'<a class="btn btn-primary dd-triage-link" href="([^"]+)" data-pro-triage-link', html)
                self.assertEqual(1, len(links))
                target = urlsplit(links[0].replace("&amp;", "&"))
                self.assertEqual(reverse("pro_finding_triage"), target.path)
                self.assertEqual({"from": [path]}, parse_qs(target.query))
        group_page = admin.get(reverse("simple_search") + "?query=Alpha").content.decode()
        self.assertNotIn("data-pro-triage-link", group_page)

    def test_triage_reads_change_nothing(self):
        admin = self.client_for(self.admin)
        urls = [reverse("pro_finding_triage") + "?" + urlencode({"from": reverse("open_findings")}),
                queue_url(reverse("open_findings")),
                reverse("pro_finding_triage_finding", args=(self.a_high.id,))]
        before = list(Finding.objects.order_by("id").values())
        with CaptureQueriesContext(connection) as ctx:
            for url in urls:
                self.assertEqual(200, admin.get(url).status_code, url)
        writes = [q["sql"] for q in ctx.captured_queries
                  if WRITE.search(q["sql"]) and "django_session" not in q["sql"]]
        self.assertEqual([], writes)
        self.assertEqual(before, list(Finding.objects.order_by("id").values()))
