"""Diagnostics: record_event redaction, authorization scoping, the page, import events and retention."""
from datetime import timedelta
from unittest import TestCase
from unittest.mock import patch

from django.urls import reverse
from django.utils import timezone

from dojo.pro.diagnostics import queries, services, signals, tasks
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.hooks import ImportEvent
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_prioritization_fixtures import ProWorldMixin


class RedactionTest(TestCase):
    def test_credential_keys_are_dropped(self):
        clean, applied = services.redact({
            "username": "alice", "password": "hunter2", "api_key": "abc", "X-Api-Key": "abc", "accessToken": "t",
            "nested": {"client_secret": "s", "author": "bob", "footprint": 3}, "list": [{"Authorization": "Bearer x"}],
        })
        self.assertTrue(applied)
        self.assertEqual({"username": "alice", "nested": {"author": "bob", "footprint": 3}, "list": [{}]}, clean)

    def test_credential_values_are_masked(self):
        text = ("GET https://bob:s3cret@jira.example.com/x with Authorization: Bearer abc.def-123 "
                "token=deadbeef and AKIAABCDEFGHIJKLMNOP and eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2QT4fw")
        clean, applied = services.redact_text(text)
        self.assertTrue(applied)
        for secret in ("s3cret", "abc.def-123", "deadbeef", "AKIAABCDEFGHIJKLMNOP", "eyJhbGciOiJIUzI1"):
            self.assertNotIn(secret, clean)
        self.assertIn("jira.example.com", clean)

    def test_plain_values_are_untouched(self):
        self.assertEqual(({"counts": {"created": 3}, "scan_type": "ZAP Scan"}, False),
                         services.redact({"counts": {"created": 3}, "scan_type": "ZAP Scan"}))

    def test_sensitive_key_detection(self):
        for key in ("password", "api_key", "X-Api-Key", "clientSecret", "session_id", "private_key", "Cookie"):
            self.assertTrue(services.is_sensitive_key(key), key)
        for key in ("author", "footprint", "key", "monkey", "status", "issue_key"):
            self.assertFalse(services.is_sensitive_key(key), key)


class RecordEventTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_record_event_stores_redacted_event_with_duration(self):
        started = timezone.now() - timedelta(seconds=2)
        event = services.record_event(
            source="connector", operation="sync", status="failed", summary="token=abc123 rejected",
            provider="GitHub", detail={"token": "abc", "repo": "x"}, actor=self.admin, product=self.asset_a,
            related_object=self.test_a, started_at=started, detail_message="Authorization: Bearer zzz",
        )
        self.assertIsNotNone(event)
        self.assertEqual(("error", True), (event.severity, event.redaction_applied))
        self.assertEqual({"repo": "x"}, event.detail)
        self.assertNotIn("abc123", event.summary)
        self.assertNotIn("zzz", event.detail_message)
        self.assertGreaterEqual(event.duration_ms, 2000)
        self.assertEqual(("dojo.Test", self.test_a.id), (event.object_model, event.object_id))
        self.assertTrue(event.is_failure)

    def test_record_event_never_raises(self):
        self.assertIsNone(services.record_event(source="bogus", operation="x", status="success", summary="s"))
        self.assertFalse(DiagnosticEvent.objects.exists())

    def test_import_hook_dispatches_counts(self):
        event = ImportEvent(test_id=self.test_a.id, product_id=self.asset_a.id, test_import_id=None, reimport=False,
                            user_id=self.admin.id, new_finding_ids=(1, 2, 3), closed_finding_ids=(4,))
        with patch("dojo.pro.diagnostics.signals.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            signals.on_import(event)
        dispatch.assert_called_once()
        kwargs = dispatch.call_args.kwargs
        self.assertEqual({"created": 3, "closed": 1, "reactivated": 0, "untouched": 0}, kwargs["counts"])
        self.assertEqual("system", kwargs["trigger"])
        self.assertFalse(DiagnosticEvent.objects.exists())

    def test_import_event_task_writes_pro_summary(self):
        tasks.record_import_event(test_id=self.test_a.id, product_id=self.asset_a.id, reimport=True,
                                  user_id=self.admin.id, trigger="api",
                                  counts={"created": 245, "closed": 0, "reactivated": 1, "untouched": 2})
        event = DiagnosticEvent.objects.get()
        self.assertEqual("Reimport completed: 245 created, 0 closed, 1 reactivated, 2 untouched", event.summary)
        self.assertEqual(("import", "reimport", "success", "api"), (event.source, event.operation, event.status,
                                                                   event.trigger))
        self.assertEqual(self.asset_a.id, event.product_id)
        self.assertEqual("Pro Unit Scan", event.provider)
        self.assertEqual(248, event.detail["counts"]["total"])

    def test_purge_keeps_recent_events(self):
        old = services.record_event(source="system", operation="sync", status="success", summary="old")
        services.record_event(source="system", operation="sync", status="success", summary="new")
        DiagnosticEvent.objects.filter(id=old.id).update(created_at=timezone.now() - timedelta(days=91))
        self.assertEqual(1, tasks.purge_diagnostic_events())
        self.assertEqual(["new"], list(DiagnosticEvent.objects.values_list("summary", flat=True)))


class DiagnosticsPageTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        record = services.record_event
        cls.a_ok = record(source="import", operation="import", status="success", summary="Import A", product=cls.asset_a,
                          detail={"counts": {"created": 1}})
        cls.a_fail = record(source="jira", operation="push", status="failed", summary="Jira A failed",
                            product=cls.asset_a, detail_message="stack trace here")
        cls.b_ok = record(source="import", operation="import", status="success", summary="Import B",
                          product=cls.asset_b)
        cls.instance = record(source="system", provider="EPSS", operation="sync", status="failed",
                              summary="EPSS sync failed: HTTP 503")
        cls.stuck = record(source="connector", operation="sync", status="running", summary="Stuck sync")
        DiagnosticEvent.objects.filter(id=cls.stuck.id).update(created_at=timezone.now() - timedelta(hours=3))
        cls.ancient = record(source="import", operation="import", status="success", summary="Ancient")
        DiagnosticEvent.objects.filter(id=cls.ancient.id).update(created_at=timezone.now() - timedelta(days=40))

    def summaries(self, response):
        return {e.summary for e in response.context["page"]}

    def test_superuser_sees_everything_in_window(self):
        self.client.force_login(self.admin)
        before = DiagnosticEvent.objects.count()
        response = self.client.get(reverse("pro_diagnostics"), {"view": "all"})
        self.assertEqual(200, response.status_code)
        self.assertEqual({"Import A", "Jira A failed", "Import B", "EPSS sync failed: HTTP 503", "Stuck sync"},
                         self.summaries(response))
        summary = response.context["summary"]
        self.assertEqual((5, 2, 1, 4), (summary["total"], summary["failures"], summary["never_completed"],
                                        summary["sources"]))
        self.assertContains(response, "stack trace here")  # technical detail for administrators
        self.assertEqual(before, DiagnosticEvent.objects.count())

    def test_default_tab_is_errors_and_windows_filter(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_diagnostics"))
        self.assertEqual({"Jira A failed", "EPSS sync failed: HTTP 503"}, self.summaries(response))
        wide = self.client.get(reverse("pro_diagnostics"), {"view": "successes", "window": 90})
        self.assertEqual({"Import A", "Import B", "Ancient"}, self.summaries(wide))
        never = self.client.get(reverse("pro_diagnostics"), {"view": "never"})
        self.assertEqual({"Stuck sync"}, self.summaries(never))

    def test_search_and_source_filter(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_diagnostics"), {"view": "all", "q": "jira"})
        self.assertEqual({"Jira A failed"}, self.summaries(response))
        response = self.client.get(reverse("pro_diagnostics"), {"view": "all", "source": "import"})
        self.assertEqual({"Import A", "Import B"}, self.summaries(response))

    def test_reader_sees_only_authorized_asset_events_without_technical_detail(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_diagnostics"), {"view": "all"})
        self.assertEqual(200, response.status_code)
        self.assertEqual({"Import A", "Jira A failed"}, self.summaries(response))
        self.assertEqual(2, response.context["summary"]["total"])
        self.assertNotContains(response, "stack trace here")
        self.assertNotContains(response, "EPSS sync failed")
        self.assertContains(response, "Technical detail is only shown to administrators.")

    def test_outsider_and_staff_see_no_instance_events(self):
        for user in (self.outsider, self.staff):
            events = queries.get_authorized_events(user)
            self.assertFalse(events.filter(product__isnull=True).exists(), user.username)
        self.client.force_login(self.outsider)
        response = self.client.get(reverse("pro_diagnostics"), {"view": "all"})
        self.assertEqual(set(), self.summaries(response))
        self.assertEqual(0, response.context["summary"]["total"])
