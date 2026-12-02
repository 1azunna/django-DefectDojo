"""Risk Acceptances list (/risk-acceptance/all): scoping, hosts, expiry, OSS expire/reinstate, GET only, query bound."""
import datetime
from unittest import mock

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.location.models import LocationFindingReference
from dojo.models import Engagement, Notes, Risk_Acceptance
from dojo.pro.shell import services as shell_services
from dojo.url.models import URL
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_explorer_vulnerabilities import writes
from unittests.pro.test_prioritization_fixtures import ProWorldMixin


def _row_ids(response):
    return [row["ra"].id for row in response.context["rows"]]


def _rows(response):
    return {row["ra"].id: row for row in response.context["rows"]}


class RiskAcceptancesListTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.eng_a = cls.test_a.engagement
        cls.eng_b = cls.test_b.engagement
        # app.example.com is on two different findings: it must still be listed once.
        cls.ra_live = cls.make_ra(cls.eng_a, "Live A", findings=3, notes=1,
                                  expiration=timezone.now() + datetime.timedelta(days=30),
                                  hosts=("app.example.com", "api.example.com", "app.example.com"))
        cls.ra_never = cls.make_ra(cls.eng_a, "Never A", findings=1, notes=0, expiration=None, hosts=())
        cls.ra_past = cls.make_ra(cls.eng_a, "Past A", findings=1, notes=2,
                                  expiration=timezone.now() - datetime.timedelta(days=3), hosts=("other.test",))
        cls.ra_b = cls.make_ra(cls.eng_b, "Secret B", findings=1, notes=0, expiration=None,
                               hosts=("b.example.com",))

    @classmethod
    def make_ra(cls, engagement, name, *, findings, notes, expiration, hosts, decision="A", recommendation="F"):
        test = cls.test_a if engagement.product_id == cls.asset_a.id else cls.test_b
        ra = Risk_Acceptance.objects.create(name=name, owner=cls.admin, expiration_date=expiration,
                                            decision=decision, recommendation=recommendation)
        accepted = [cls.make_finding(test, "High", title=f"{name} {i}", active=False, risk_accepted=True)
                    for i in range(findings)]
        ra.accepted_findings.add(*accepted)
        for i in range(notes):
            ra.notes.add(Notes.objects.create(entry=f"{name} note {i}", author=cls.admin))
        engagement.risk_acceptance.add(ra)
        for index, host in enumerate(hosts):
            location = URL.get_or_create_from_values(protocol="https", host=host, path="p").location
            LocationFindingReference.objects.get_or_create(location=location, finding=accepted[index % len(accepted)])
        return ra

    def test_reader_sees_only_authorized_records(self):
        url = reverse("pro_risk_acceptances")
        self.assertTrue(self.client.get(url)["Location"].startswith(reverse("login")))

        self.client.force_login(self.admin)
        response = self.client.get(url, {"page_size": 100})
        self.assertEqual(200, response.status_code)
        rows = _rows(response)
        self.assertTrue({self.ra_live.id, self.ra_never.id, self.ra_past.id, self.ra_b.id} <= set(rows))
        for ra_id, row in rows.items():
            ra = Risk_Acceptance.objects.get(pk=ra_id)
            self.assertEqual(ra.accepted_findings.count(), row["ra"].accepted_count, ra.name)
            self.assertEqual(ra.notes.count(), row["ra"].notes_count, ra.name)
        self.assertEqual((3, 1), (rows[self.ra_live.id]["ra"].accepted_count, rows[self.ra_live.id]["ra"].notes_count))

        self.client.force_login(self.reader)
        response = self.client.get(url)
        self.assertEqual(200, response.status_code)
        # Chronological, newest first.
        self.assertEqual([self.ra_past.id, self.ra_never.id, self.ra_live.id], _row_ids(response))
        self.assertEqual(3, response.context["total"])
        self.assertNotContains(response, "Secret B")
        self.assertNotContains(response, "b.example.com")
        self.assertNotContains(response, f'data-risk-acceptance-id="{self.ra_b.id}"')

        # Not a member of either asset: no records, no counts.
        self.client.force_login(self.outsider)
        response = self.client.get(url)
        self.assertEqual([], _row_ids(response))
        self.assertEqual(0, response.context["total"])
        self.assertContains(response, "No risk acceptances found.")
        self.assertNotContains(response, "Live A")
        self.assertNotContains(response, "data-pro-picker-open")

        for user in (self.reader, self.outsider):
            keys = {node["key"] for section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))
                    if section["key"] == "act"}
            self.assertIn("risk_acceptances", keys, user.username)

    def test_hosts_listed_once_and_filter_matches_subdomains(self):
        self.client.force_login(self.reader)
        url = reverse("pro_risk_acceptances")
        rows = _rows(self.client.get(url))
        self.assertEqual(["api.example.com", "app.example.com"], rows[self.ra_live.id]["hosts"])
        self.assertEqual([], rows[self.ra_never.id]["hosts"])
        self.assertEqual([self.ra_live.id], _row_ids(self.client.get(url, {"host": "example.com"})))
        self.assertEqual([self.ra_live.id], _row_ids(self.client.get(url, {"host": "API.example"})))
        self.assertEqual([self.ra_past.id], _row_ids(self.client.get(url, {"host": "other"})))
        response = self.client.get(url, {"host": "b.example.com"})  # asset B's host never leaks through the filter
        self.assertEqual([], _row_ids(response))
        self.assertContains(response, "No risk acceptances match these filters.")
        self.client.force_login(self.admin)
        self.assertEqual({self.ra_live.id, self.ra_b.id},
                         set(_row_ids(self.client.get(url, {"host": "example.com", "page_size": 100}))))

    def test_expired_flag_and_never(self):
        self.client.force_login(self.reader)
        url = reverse("pro_risk_acceptances")
        response = self.client.get(url)
        rows = _rows(response)
        self.assertTrue(rows[self.ra_past.id]["ra"].pro_expired)
        self.assertFalse(rows[self.ra_live.id]["ra"].pro_expired)
        self.assertFalse(rows[self.ra_never.id]["ra"].pro_expired)
        html = response.content.decode()
        past_row = html.split(f'data-risk-acceptance-id="{self.ra_past.id}"')[1].split("</tr>")[0]
        never_row = html.split(f'data-risk-acceptance-id="{self.ra_never.id}"')[1].split("</tr>")[0]
        live_row = html.split(f'data-risk-acceptance-id="{self.ra_live.id}"')[1].split("</tr>")[0]
        self.assertIn("data-pro-expired", past_row)
        self.assertNotIn("data-pro-expired", live_row)
        self.assertIn("Never", never_row)
        self.assertNotIn("data-pro-expired", never_row)
        self.assertIn("Fix (The risk is eradicated)", live_row)  # the choice label, not the code
        self.assertEqual([self.ra_past.id], _row_ids(self.client.get(url, {"expired": "true"})))
        self.assertEqual([self.ra_never.id, self.ra_live.id], _row_ids(self.client.get(url, {"expired": "false"})))
        self.assertEqual([], _row_ids(self.client.get(url, {"expiration_handled": "true"})))
        Risk_Acceptance.objects.filter(pk=self.ra_live.pk).update(expiration_date_handled=timezone.now())
        response = self.client.get(url, {"expiration_handled": "true"})
        self.assertEqual([self.ra_live.id], _row_ids(response))
        self.assertContains(response, 'data-pro-drill="expiration_handled"')
        # Expiration ascending, "Never" last.
        self.assertEqual([self.ra_past.id, self.ra_live.id, self.ra_never.id],
                         _row_ids(self.client.get(url, {"o": "expiration"})))
        self.assertEqual([], _row_ids(self.client.get(url, {"decision": "V"})))
        self.assertEqual(3, len(_row_ids(self.client.get(url, {"decision": "A"}))))

    def test_expire_and_reinstate_go_through_oss_routes(self):
        list_url = reverse("pro_risk_acceptances") + "?decision=A"
        expire = reverse("expire_risk_acceptance", args=[self.eng_a.id, self.ra_live.id])
        reinstate = reverse("reinstate_risk_acceptance", args=[self.eng_a.id, self.ra_live.id])
        findings = list(self.ra_live.accepted_findings.order_by("id"))

        # No access to the engagement: denied, nothing changes.
        self.client.force_login(self.outsider)
        response = self.client.post(expire, {"return_url": list_url})
        self.assertIn(response.status_code, {400, 403})
        self.assertIn("403.html", {t.name for t in response.templates})
        self.ra_live.refresh_from_db()
        self.assertIsNone(self.ra_live.expiration_date_handled)
        self.assertFalse(any(f.active for f in self.ra_live.accepted_findings.all()))

        self.client.force_login(self.reader)
        response = self.client.get(list_url)
        self.assertContains(response, f'action="{expire}"')
        self.assertContains(response, f'name="return_url" value="{reverse("pro_risk_acceptances")}?decision=A"')
        response = self.client.post(expire, {"return_url": list_url})
        self.assertRedirects(response, list_url, fetch_redirect_response=False)
        self.ra_live.refresh_from_db()
        self.assertIsNotNone(self.ra_live.expiration_date_handled)
        for finding in findings:
            finding.refresh_from_db()
            self.assertEqual((True, False), (finding.active, finding.risk_accepted))

        response = self.client.get(list_url)
        self.assertContains(response, f'action="{reinstate}"')
        self.assertNotContains(response, f'action="{expire}"')
        response = self.client.post(reinstate, {"return_url": list_url})
        self.assertRedirects(response, list_url, fetch_redirect_response=False)
        self.ra_live.refresh_from_db()
        self.assertIsNone(self.ra_live.expiration_date_handled)
        for finding in findings:
            finding.refresh_from_db()
            self.assertEqual((False, True), (finding.active, finding.risk_accepted))

    def test_actions_hidden_without_edit(self):
        url = reverse("pro_risk_acceptances")
        expire = reverse("expire_risk_acceptance", args=[self.eng_a.id, self.ra_live.id])
        self.client.force_login(self.reader)
        self.assertContains(self.client.get(url), f'action="{expire}"')
        # In this fork every member of an asset may edit its engagements, so the user without edit is faked at the
        # OSS helper the page asks: get_authorized_engagements returns nothing for Engagement_Edit.
        real = Engagement.objects.all

        def no_edit(permission):
            from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415 -- test-only import
            return real().none() if permission == Permissions.Engagement_Edit else real()

        with mock.patch("dojo.pro.explorer.queries.get_authorized_engagements", side_effect=no_edit):
            response = self.client.get(url)
        self.assertEqual(3, len(_row_ids(response)))
        self.assertNotContains(response, "/expire")
        self.assertNotContains(response, "/reinstate")
        self.assertNotContains(response, "data-pro-picker-open")
        # Reinstate needs full risk acceptance on the asset, as the OSS route does.
        Risk_Acceptance.objects.filter(pk=self.ra_live.pk).update(expiration_date_handled=timezone.now())
        reinstate = reverse("reinstate_risk_acceptance", args=[self.eng_a.id, self.ra_live.id])
        self.assertContains(self.client.get(url), f'action="{reinstate}"')
        self.asset_a.enable_full_risk_acceptance = False
        self.asset_a.save()
        response = self.client.get(url)
        self.assertNotContains(response, f'action="{reinstate}"')
        self.assertNotContains(response, "data-pro-picker-open")

    def test_engagement_options_are_scoped(self):
        url = reverse("pro_risk_acceptances_engagement_options")
        self.client.force_login(self.reader)
        results = self.client.get(url).json()["results"]
        self.assertEqual([{"id": self.eng_a.id, "name": self.eng_a.name, "asset": "Pro Asset A",
                           "url": reverse("add_risk_acceptance", args=[self.eng_a.id])}], results)
        self.asset_a.enable_full_risk_acceptance = False
        self.asset_a.save()
        self.assertEqual([], self.client.get(url).json()["results"])
        self.client.force_login(self.outsider)
        self.assertEqual([], self.client.get(url).json()["results"])

    def test_get_only(self):
        self.client.force_login(self.admin)
        for name in ("pro_risk_acceptances", "pro_risk_acceptances_engagement_options"):
            with CaptureQueriesContext(connection) as captured:
                self.assertEqual(405, self.client.post(reverse(name)).status_code)
                self.assertEqual(200, self.client.get(reverse(name)).status_code)
            self.assertEqual([], writes(captured), name)

    def test_query_count_is_bounded(self):
        def add(count, start):
            for index in range(start, start + count):
                self.make_ra(self.eng_a, f"Bulk {index}", findings=2, notes=1, expiration=None,
                             hosts=(f"h{index}.example.com", f"g{index}.example.com"))

        url = reverse("pro_risk_acceptances")
        self.client.force_login(self.reader)
        add(2, 0)  # N = 5 records on the reader's asset (3 from setUpTestData)
        self.client.get(url, {"page_size": 25})  # warm per-process caches
        with CaptureQueriesContext(connection) as captured:
            response = self.client.get(url, {"page_size": 25})
        self.assertEqual(5, len(response.context["rows"]))
        add(10, 2)  # 3N = 15
        with self.assertNumQueries(len(captured.captured_queries)):
            response = self.client.get(url, {"page_size": 25})
        self.assertEqual(15, len(response.context["rows"]))
        self.assertTrue(all(row["hosts"] for row in response.context["rows"] if row["ra"].name.startswith("Bulk")))
