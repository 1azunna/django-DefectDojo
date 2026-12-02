"""Adversarial review regressions: credential redaction gaps and the technical-detail search oracle."""
from unittest import TestCase

from django.urls import reverse

from dojo.pro.diagnostics import services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin


class PrefixedCredentialRedactionTest(TestCase):
    def test_prefixed_secret_parameters_are_masked(self):
        samples = {
            "https://feeds.example.com/kev.json?access_token=abcd1234secret": "abcd1234secret",
            "retry with auth_token=zzz999yyy": "zzz999yyy",
            "refresh_token: rt-123456789": "rt-123456789",
            "aws_secret_access_key=wJalrXUtnFEMI": "wJalrXUtnFEMI",
            "PRIVATE-TOKEN: glsecretvalue": "glsecretvalue",
            "X-Api-Key: k3y-value-here": "k3y-value-here",
        }
        for text, secret in samples.items():
            clean, applied = services.redact_text(text)
            self.assertTrue(applied, text)
            self.assertNotIn(secret, clean, text)

    def test_ordinary_text_is_kept(self):
        for text in ("Import completed: 3 created, 0 closed", "EPSS sync failed: HTTP 503",
                     "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"):
            self.assertEqual((text, False), services.redact_text(text))


class TechnicalDetailSearchTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        services.record_event(source="jira", operation="push", status="failed", summary="Jira push failed",
                              product=cls.asset_a, detail_message="upstream said zq-internal-host-17 refused")

    def test_reader_cannot_search_hidden_technical_detail(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_diagnostics"), {"view": "all", "q": "zq-internal-host-17"})
        self.assertEqual(0, response.context["total"])
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_diagnostics"), {"view": "all", "q": "zq-internal-host-17"})
        self.assertEqual(1, response.context["total"])


class DiagnosticsQueryBoundTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def page_queries(self):
        from django.db import connection  # noqa: PLC0415
        from django.test.utils import CaptureQueriesContext  # noqa: PLC0415

        self.client.get(reverse("pro_diagnostics"), {"view": "all", "page_size": 25})  # warm caches
        with CaptureQueriesContext(connection) as ctx:
            response = self.client.get(reverse("pro_diagnostics"), {"view": "all", "page_size": 25})
        self.assertEqual(200, response.status_code)
        return len(ctx.captured_queries)

    def test_page_queries_do_not_grow_with_events(self):
        self.client.force_login(self.reader)
        for i in range(2):
            services.record_event(source="import", operation="import", status="success", summary=f"s{i}",
                                  product=self.asset_a, actor=self.admin)
        few = self.page_queries()
        for i in range(12):
            services.record_event(source="jira", operation="push", status="failed", summary=f"m{i}",
                                  product=self.asset_a, actor=self.reader)
        self.assertEqual(few, self.page_queries())
