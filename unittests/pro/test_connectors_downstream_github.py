"""
Downstream GitHub ticketing integrator: issues + ProjectsV2 fields, status sync, idempotence, rate limits, egress,
the global switch, triggers, permissions and the write-only token.

GitHub is faked only at the transport (``requests.Session.request``, unittests/pro/github_ticketing_fakes.py), with
expected-request tables that include the GraphQL bodies; sockets are refused and recorded (``ConnectRecorder``), so
nothing reaches the network. Mutation spacing sleeps are recorded instead of slept.
"""
from __future__ import annotations

import html
import logging
import re
import time
from datetime import timedelta
from unittest.mock import patch

import requests
from celery.exceptions import Retry
from django.conf import settings as django_settings
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from dojo.models import Finding, Notes
from dojo.pro.connectors import services_downstream, signals, tasks
from dojo.pro.connectors.constants import AssignmentConfig, DownstreamErrorType
from dojo.pro.connectors.integrators import base as integrator_base
from dojo.pro.connectors.integrators.base import RetryLater, VendorError
from dojo.pro.connectors.integrators.github import GitHubIssuesClient
from dojo.pro.connectors.models import (
    DownstreamConnector,
    DownstreamError,
    DownstreamSettings,
    DownstreamTicket,
    IssueTrackerAssignment,
    IssueTrackerMapping,
)
from dojo.pro.hooks import ImportEvent
from dojo.templatetags.display_tags import static_v
from dojo.utils import dojo_crypto_encrypt, prepare_for_view
from unittests.dojo_test_case import DojoTestCase
from unittests.pro import github_ticketing_fakes as gh
from unittests.pro.sensei_fakes import ConnectRecorder, fake_dns
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

SEVERITY = {"field_name": "Priority", "info": "P0", "low": "P1", "medium": "P2", "high": "P3", "critical": "P4"}
STATUS = {"field_name": "Status", "active": "In Progress", "closed": "Done", "false_positive": "Done",
          "risk_accepted": "Done"}


class GitHubTicketingWorld(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.connector = DownstreamConnector.objects.create(
            integration_type="GitHub", label="Acme GitHub", location=f"https://github.com/{gh.OWNER}",
            secret=dojo_crypto_encrypt(gh.TOKEN), created_by=cls.admin)
        cls.mapping = IssueTrackerMapping.objects.create(
            connector=cls.connector, label="App board",
            identifiers={"project_number": str(gh.PROJECT_NUMBER), "repository_name": gh.REPO},
            severity_mapping=SEVERITY, status_mapping=STATUS)
        cls.assignment = IssueTrackerAssignment.objects.create(
            mapping=cls.mapping, product=cls.asset_a, config=AssignmentConfig.AUTO_ADD_AND_EDIT_LINK)

    def setUp(self):
        super().setUp()
        cache.clear()
        self.sleeps = []
        sleeper = patch.object(integrator_base.time, "sleep", side_effect=self.sleeps.append)
        sleeper.start()
        self.addCleanup(sleeper.stop)
        self.sockets = ConnectRecorder()
        self.enterContext(self.sockets.installed())

    def tearDown(self):
        # OSS fetches its open-source message (storage.googleapis.com) when a page renders; the guard refused it
        opened = [address for address in self.sockets.addresses if address != "storage.googleapis.com"]
        self.assertEqual([], opened, "a socket was opened")
        super().tearDown()

    def finding(self, severity="Critical", **fields):
        return self.make_finding(self.test_a, severity, title=f"{severity} SQL injection", **fields)

    def marker(self, finding):
        """The hidden marker of the finding's claim, read when called (the claim holds the nonce)."""
        return services_downstream.marker(DownstreamTicket.objects.get(mapping=self.mapping, finding=finding))

    def push(self, finding, expected, **kwargs):
        transport = gh.GitHubTransport(expected)
        with transport.installed():
            result = services_downstream.push(Finding.objects.get(pk=finding.id), self.mapping, **kwargs)
        transport.assert_complete(self)
        return result, transport

    def create_table(self, finding, *, severity_option=None, status_option="OPT_IP", resolve=True):
        finding = Finding.objects.get(pk=finding.id)
        severity_option = severity_option or gh.PRIORITY_OPTIONS[SEVERITY[finding.severity.lower()]]
        return [*([gh.resolve()] if resolve else []),
                gh.create_issue(title=services_downstream.title_text(finding.title), labels=["defectdojo", f"security / {finding.severity}"],
                                marker=lambda: self.marker(finding)),
                gh.add_item(),
                gh.set_option("F_PRIORITY", severity_option),
                gh.set_option("F_STATUS", status_option)]

    def created(self, finding):
        result, _transport = self.push(finding, self.create_table(finding))
        self.assertEqual("created", result["operation"])
        return DownstreamTicket.objects.get(mapping=self.mapping, finding=finding)


class GitHubPushTest(GitHubTicketingWorld):
    def test_create_adds_issue_project_item_and_sets_both_fields(self):
        finding = self.finding("Critical")
        _result, transport = self.push(finding, self.create_table(finding))
        self.assertEqual([("POST", gh.GQL), ("POST", gh.ISSUES), ("POST", gh.GQL), ("POST", gh.GQL),
                          ("POST", gh.GQL)], transport.methods())
        ticket = DownstreamTicket.objects.get(mapping=self.mapping, finding=finding)
        self.assertEqual(("12", "I_12", "PVTI_1", "open", "P4", "In Progress", None),
                         (ticket.external_id, ticket.external_node_id, ticket.item_id, ticket.state,
                          ticket.last_severity_option, ticket.last_status_option, ticket.pending_since))
        self.assertEqual(f"https://github.com/{gh.OWNER}/{gh.REPO}/issues/12", ticket.url)
        # Four mutations, each at least a second after the previous one
        self.assertEqual(3, len(self.sleeps))
        self.assertTrue(all(0 < s <= integrator_base.MUTATION_SPACING_SECONDS for s in self.sleeps))
        # Every request carries the token as a Bearer header, never follows redirects, has the (10, 30) timeout
        self.assertTrue(all(r["kwargs"]["allow_redirects"] is False for r in transport.requests))

    def test_label_set_is_defectdojo_and_the_severity(self):
        finding = self.finding("High")
        _result, transport = self.push(finding, self.create_table(finding, severity_option="OPT_P3"))
        create = next(r for r in transport.requests if r["url"] == gh.ISSUES)
        self.assertEqual(["defectdojo", "security / High"], create["json"]["labels"])
        self.assertEqual(Finding.objects.get(pk=finding.id).title, create["json"]["title"])
        self.assertIn(self.marker(finding), create["json"]["body"])

    def test_default_severity_and_status_mapping(self):
        for severity, option in (("Info", "OPT_P0"), ("Low", "OPT_P1"), ("Medium", "OPT_P2")):
            with self.subTest(severity=severity):
                finding = self.finding(severity)
                self.push(finding, self.create_table(finding, severity_option=option,
                                                     resolve=not self.mapping.vendor_cache))
                self.mapping.refresh_from_db()

    def test_update_on_finding_change_patches_content_only(self):
        finding = self.finding("Critical")
        self.created(finding)
        Finding.objects.filter(pk=finding.id).update(title="Renamed injection")
        result, transport = self.push(finding, [gh.patch_content()])
        self.assertEqual("updated", result["operation"])
        self.assertEqual("Renamed injection", transport.requests[0]["json"]["title"])

    def test_unchanged_fields_send_no_mutation(self):
        finding = self.finding("Critical")
        self.created(finding)
        _result, transport = self.push(finding, [])
        self.assertEqual([], transport.requests)

    def test_severity_change_sets_only_the_priority_option_and_labels(self):
        finding = self.finding("Critical")
        self.created(finding)
        Finding.objects.filter(pk=finding.id).update(severity="Low")
        _result, transport = self.push(finding, [gh.patch_content(), gh.set_option("F_PRIORITY", "OPT_P1")])
        self.assertEqual(["defectdojo", "security / Low"], transport.requests[0]["json"]["labels"])

    def test_close_sets_state_reason_and_done(self):
        finding = self.finding("Critical")
        self.created(finding)
        Finding.objects.filter(pk=finding.id).update(active=False, is_mitigated=True, mitigated=timezone.now())
        self.push(finding, [gh.patch_issue({"state": "closed", "state_reason": "completed"}, state="closed"),
                            gh.set_option("F_STATUS", "OPT_DONE")])
        ticket = DownstreamTicket.objects.get(finding=finding)
        self.assertEqual(("closed", "Done"), (ticket.state, ticket.last_status_option))

    def test_false_positive_closes_not_planned(self):
        finding = self.finding("Critical")
        self.created(finding)
        Finding.objects.filter(pk=finding.id).update(active=False, false_p=True)
        self.push(finding, [gh.patch_issue({"state": "closed", "state_reason": "not_planned"}, state="closed"),
                            gh.set_option("F_STATUS", "OPT_DONE")])

    def test_risk_accepted_closes_not_planned(self):
        finding = self.finding("Critical")
        self.created(finding)
        Finding.objects.filter(pk=finding.id).update(active=False, risk_accepted=True)
        self.push(finding, [gh.patch_issue({"state": "closed", "state_reason": "not_planned"}, state="closed"),
                            gh.set_option("F_STATUS", "OPT_DONE")])

    def test_reactivation_reopens_and_sets_active_option(self):
        finding = self.finding("Critical")
        self.created(finding)
        Finding.objects.filter(pk=finding.id).update(active=False, is_mitigated=True)
        self.push(finding, [gh.patch_issue({"state": "closed", "state_reason": "completed"}, state="closed"),
                            gh.set_option("F_STATUS", "OPT_DONE")])
        Finding.objects.filter(pk=finding.id).update(active=True, is_mitigated=False)
        self.push(finding, [gh.patch_issue({"state": "open", "state_reason": "reopened"}),
                            gh.set_option("F_STATUS", "OPT_IP")])
        self.assertEqual("open", DownstreamTicket.objects.get(finding=finding).state)

    def test_finding_closed_before_its_first_push_is_created_then_closed(self):
        finding = self.finding("Critical", is_mitigated=True)
        Finding.objects.filter(pk=finding.id).update(active=False)
        self.push(finding, [gh.resolve(), gh.create_issue(), gh.add_item(),
                            gh.patch_issue({"state": "closed", "state_reason": "completed"}, state="closed"),
                            gh.set_option("F_PRIORITY", "OPT_P4"), gh.set_option("F_STATUS", "OPT_DONE")])

    def test_second_worker_updates_instead_of_creating(self):
        finding = self.finding("Critical")
        self.created(finding)
        _result, transport = self.push(finding, [])
        self.assertNotIn(("POST", gh.ISSUES), transport.methods())
        self.assertEqual(1, DownstreamTicket.objects.filter(finding=finding).count())

    def lose_create(self, finding, *, resolve=True):
        """The first push: GitHub created the issue, but the answer never arrived. Returns the claim."""
        transport = gh.GitHubTransport([*([gh.resolve()] if resolve else []),
                                        gh.create_issue(raise_=requests.ConnectionError("reset"))])
        with transport.installed(), self.assertRaises(RetryLater):
            services_downstream.push(finding, self.mapping)
        transport.assert_complete(self)
        claim = DownstreamTicket.objects.get(finding=finding)
        self.assertEqual("", claim.external_id)
        self.assertIsNotNone(claim.pending_since)
        return claim

    def listing(self, claim, issues):
        since = (claim.pending_since - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return [{"method": "GET", "url": f"{gh.API}/user", "body": {"login": "dojo-bot"}},
                {"method": "GET", "url": gh.ISSUES, "body": issues,
                 "params": {"state": "all", "creator": "dojo-bot", "since": since, "sort": "created",
                            "direction": "asc", "per_page": 100}}]

    @staticmethod
    def listed(number, body, *, login="dojo-bot", created=None):
        created = created or timezone.now() + timedelta(seconds=1)
        return {"number": number, "node_id": f"I_{number}", "state": "open", "body": body,
                "user": {"login": login}, "created_at": created.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "html_url": f"https://github.com/{gh.OWNER}/{gh.REPO}/issues/{number}"}

    def test_crash_after_issue_create_adopts_marked_issue(self):
        finding = self.finding("Critical")
        claim = self.lose_create(finding)
        listed = [self.listed(11, "another issue"), self.listed(12, f"text\n{self.marker(finding)}")]
        _result, retry = self.push(finding, [
            *self.listing(claim, listed),
            gh.add_item(), gh.patch_content(), gh.set_option("F_PRIORITY", "OPT_P4"), gh.set_option("F_STATUS", "OPT_IP")])
        self.assertNotIn(("POST", gh.ISSUES), retry.methods())
        self.assertEqual("12", DownstreamTicket.objects.get(finding=finding).external_id)

    def test_planted_predictable_marker_is_not_adopted(self):
        from urllib.parse import urlsplit  # noqa: PLC0415

        from django.conf import settings  # noqa: PLC0415

        finding = self.finding("Critical")
        claim = self.lose_create(finding)
        # Built from public facts only (site host, mapping id, finding id), as the first build's marker was
        host = urlsplit(settings.SITE_URL).hostname or "defectdojo"
        planted = f"<!-- defectdojo:{host}:mapping:{self.mapping.id}:finding:{finding.id} -->"
        listed = [self.listed(66, f"planted\n{planted}")]
        self.push(finding, [*self.listing(claim, listed), gh.create_issue(), gh.add_item(),
                            gh.set_option("F_PRIORITY", "OPT_P4"), gh.set_option("F_STATUS", "OPT_IP")])
        self.assertEqual("12", DownstreamTicket.objects.get(finding=finding).external_id)

    def test_marked_issue_by_another_author_or_from_before_the_claim_is_not_adopted(self):
        finding = self.finding("Critical")
        claim = self.lose_create(finding)
        marker = self.marker(finding)
        listed = [self.listed(70, marker, login="someone-else"),
                  self.listed(71, marker, created=claim.pending_since - timedelta(minutes=2))]
        self.push(finding, [*self.listing(claim, listed), gh.create_issue(), gh.add_item(),
                            gh.set_option("F_PRIORITY", "OPT_P4"), gh.set_option("F_STATUS", "OPT_IP")])
        self.assertEqual("12", DownstreamTicket.objects.get(finding=finding).external_id)

    def test_several_marked_issues_adopt_none_and_record_an_error(self):
        finding = self.finding("Critical")
        claim = self.lose_create(finding)
        marker = self.marker(finding)
        transport = gh.GitHubTransport(self.listing(claim, [self.listed(12, marker), self.listed(13, marker)]))
        with transport.installed(), self.assertRaises(VendorError):
            services_downstream.push(finding, self.mapping)
        transport.assert_complete(self)
        self.assertEqual("", DownstreamTicket.objects.get(finding=finding).external_id)
        self.assertEqual("adopt_ambiguous", DownstreamError.objects.get().code)

    def claim_in_mid_second(self, claim):
        """Move the claim to half a second into its second; return that second (GitHub's created_at precision)."""
        second = claim.pending_since.replace(microsecond=0)
        DownstreamTicket.objects.filter(pk=claim.pk).update(pending_since=second + timedelta(milliseconds=500))
        claim.refresh_from_db()
        return second

    def test_issue_in_the_claims_second_without_the_nonce_is_not_adopted(self):
        finding = self.finding("Critical")
        claim = self.lose_create(finding)
        second = self.claim_in_mid_second(claim)
        other_nonce = services_downstream.new_nonce()
        listed = [self.listed(80, f"<!-- defectdojo:{other_nonce} -->", created=second)]
        self.push(finding, [*self.listing(claim, listed), gh.create_issue(), gh.add_item(),
                            gh.set_option("F_PRIORITY", "OPT_P4"), gh.set_option("F_STATUS", "OPT_IP")])
        self.assertEqual("12", DownstreamTicket.objects.get(finding=finding).external_id)

    def test_issue_with_the_nonce_created_in_the_claims_second_is_adopted(self):
        finding = self.finding("Critical")
        claim = self.lose_create(finding)
        # GitHub stamps whole seconds: the issue reads as created before the claim's 500 ms, in the same second
        second = self.claim_in_mid_second(claim)
        listed = [self.listed(81, f"text\n{self.marker(finding)}", created=second)]
        _result, retry = self.push(finding, [
            *self.listing(claim, listed), gh.add_item(content="I_81"), gh.patch_content(number=81),
            gh.set_option("F_PRIORITY", "OPT_P4"), gh.set_option("F_STATUS", "OPT_IP")])
        self.assertNotIn(("POST", gh.ISSUES), retry.methods())
        self.assertEqual("81", DownstreamTicket.objects.get(finding=finding).external_id)

    def test_claim_stores_an_unguessable_nonce_before_the_create(self):
        finding = self.finding("Critical")
        claim = self.lose_create(finding)
        self.assertGreaterEqual(len(claim.marker_nonce), 22)  # token_urlsafe: >= 128 bits
        self.assertIn(claim.marker_nonce, self.marker(finding))
        other = self.lose_create(self.finding("High"), resolve=False)
        self.assertNotEqual(claim.marker_nonce, other.marker_nonce)

    def test_grouped_finding_pushes_its_group_ticket(self):
        from dojo.models import Finding_Group  # noqa: PLC0415

        finding = self.finding("Critical")
        group = Finding_Group.objects.create(name="SQLi group", test=self.test_a, creator=self.admin)
        group.findings.add(finding)
        group_marker = lambda: services_downstream.marker(DownstreamTicket.objects.get(finding_group=group))  # noqa: E731
        self.push(finding, [gh.resolve(), gh.create_issue(title="SQLi group", marker=group_marker),
                            gh.add_item(), gh.set_option("F_PRIORITY", "OPT_P4"), gh.set_option("F_STATUS", "OPT_IP")])
        self.assertTrue(DownstreamTicket.objects.filter(finding_group=group, finding=None).exists())


class GitHubMappingValidationTest(GitHubTicketingWorld):
    def test_missing_priority_field_records_vendor_error_and_creates_nothing(self):
        finding = self.finding("Critical")
        transport = gh.GitHubTransport([gh.resolve(fields=gh.project_fields(priority_name="Severity"))])
        with transport.installed(), self.assertRaises(VendorError):
            services_downstream.push(finding, self.mapping)
        transport.assert_complete(self)
        self.assertNotIn(("POST", gh.ISSUES), transport.methods())
        error = DownstreamError.objects.get(mapping=self.mapping)
        self.assertEqual((DownstreamErrorType.VENDOR, "mapping_invalid", finding.id),
                         (error.error_type, error.code, error.finding_id))
        self.assertIn('The project has no single-select field "Priority".', error.user_message)
        self.assertFalse(DownstreamTicket.objects.exists())

    def test_option_missing_names_field_and_option(self):
        finding = self.finding("Critical")
        options = {k: v for k, v in gh.PRIORITY_OPTIONS.items() if k != "P4"}
        transport = gh.GitHubTransport([gh.resolve(fields=gh.project_fields(priority=options))])
        with transport.installed(), self.assertRaises(VendorError):
            services_downstream.push(finding, self.mapping)
        self.assertIn('Field "Priority" has no option "P4".', DownstreamError.objects.get().user_message)

    def test_stale_option_id_re_resolves_once(self):
        finding = self.finding("Critical")
        self.created(finding)
        Finding.objects.filter(pk=finding.id).update(severity="High")
        not_found = {"errors": [{"type": "NOT_FOUND", "message": "Could not resolve to a node"}]}
        renamed = dict(gh.PRIORITY_OPTIONS, P3="OPT_P3_NEW")
        self.push(finding, [gh.patch_content(), gh.set_option("F_PRIORITY", "OPT_P3", body=not_found),
                            gh.resolve(fields=gh.project_fields(priority=renamed)),
                            gh.set_option("F_PRIORITY", "OPT_P3_NEW")])
        self.assertEqual("P3", DownstreamTicket.objects.get(finding=finding).last_severity_option)


class GitHubRateLimitTest(GitHubTicketingWorld):
    def run_task(self, finding, retries=0):
        """Run tasks.push_downstream as a worker would; Celery's retry is recorded instead of re-queued."""
        calls = []

        def retry(*args, **kwargs):
            calls.append(kwargs)
            raise Retry

        task = tasks.push_downstream
        task.push_request(retries=retries)
        try:
            with patch.object(task, "retry", side_effect=retry):
                try:
                    result = task.run(finding.id, mapping_id=self.mapping.id, manual=True)
                except Retry:
                    result = None
        finally:
            task.pop_request()
        return result, calls

    def test_secondary_rate_limit_retries_after_retry_after(self):
        finding = self.finding("Critical")
        transport = gh.GitHubTransport([gh.resolve(), gh.create_issue() | {
            "status": 403, "headers": {"Retry-After": "120"}, "body": {"message": "secondary rate limit"}}])
        with transport.installed():
            _result, calls = self.run_task(finding)
        transport.assert_complete(self)
        self.assertEqual(120, calls[0]["countdown"])
        self.assertFalse(DownstreamError.objects.exists())

    def test_primary_limit_waits_until_reset(self):
        finding = self.finding("Critical")
        reset = int(time.time()) + 300
        transport = gh.GitHubTransport([gh.resolve(body={"message": "API rate limit exceeded"}) | {
            "status": 403, "headers": {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(reset)}}])
        with transport.installed():
            _result, calls = self.run_task(finding)
        self.assertTrue(295 <= calls[0]["countdown"] <= 302, calls)

    def test_unspecified_secondary_limit_backs_off_exponentially(self):
        finding = self.finding("Critical")
        transport = gh.GitHubTransport([gh.resolve(body={"message": "too many"}) | {"status": 429}])
        with transport.installed():
            _result, calls = self.run_task(finding, retries=2)
        self.assertEqual(240, calls[0]["countdown"])

    def test_retries_exhausted_records_rate_limited_error(self):
        finding = self.finding("Critical")
        transport = gh.GitHubTransport([gh.resolve(body={"message": "too many"}) | {"status": 429}])
        with transport.installed():
            result, calls = self.run_task(finding, retries=tasks.DOWNSTREAM_MAX_RETRIES)
        self.assertEqual([], calls)
        self.assertEqual("error:rate_limited", result["result"])
        self.assertEqual("rate_limited", DownstreamError.objects.get().code)

    def test_rate_limit_budget_defers_without_error(self):
        finding = self.finding("Critical")
        now = time.time()
        cache.set(f"pro-downstream-budget:{self.connector.id}:m:{int(now // 60)}", integrator_base.CREATES_PER_MINUTE,
                  120)
        transport = gh.GitHubTransport([gh.resolve()])
        with transport.installed():
            _result, calls = self.run_task(finding)
        transport.assert_complete(self)
        self.assertNotIn(("POST", gh.ISSUES), transport.methods())
        self.assertTrue(1 <= calls[0]["countdown"] <= 61)
        self.assertEqual(tasks.DOWNSTREAM_MAX_WAITS, calls[0]["max_retries"])
        self.assertFalse(DownstreamError.objects.exists())

    def test_graphql_rate_limited_error_retries(self):
        finding = self.finding("Critical")
        transport = gh.GitHubTransport([gh.resolve(body={"errors": [{"type": "RATE_LIMITED", "message": "limit"}]})])
        with transport.installed():
            _result, calls = self.run_task(finding, retries=1)
        self.assertEqual(120, calls[0]["countdown"])

    def test_another_push_holding_the_connector_waits(self):
        finding = self.finding("Critical")
        cache.add(f"pro-downstream:{self.connector.id}", 1, 60)
        transport = gh.GitHubTransport([])
        with transport.installed():
            _result, calls = self.run_task(finding)
        self.assertEqual([], transport.requests)
        self.assertEqual(30, calls[0]["countdown"])


class GitHubEgressTest(GitHubTicketingWorld):
    def test_ghes_location_uses_api_v3_and_api_graphql(self):
        DownstreamConnector.objects.filter(pk=self.connector.pk).update(location=f"https://ghe.acme.example/{gh.OWNER}")
        self.mapping.refresh_from_db()
        base, graphql = "https://ghe.acme.example/api/v3", "https://ghe.acme.example/api/graphql"
        finding = self.finding("Critical")
        issues = f"{base}/repos/{gh.OWNER}/{gh.REPO}/issues"
        self.push(finding, [gh.resolve(graphql=graphql), gh.create_issue(url=issues, html_host="https://ghe.acme.example"),
                            gh.add_item(graphql=graphql), gh.set_option("F_PRIORITY", "OPT_P4", graphql=graphql),
                            gh.set_option("F_STATUS", "OPT_IP", graphql=graphql)])
        self.assertEqual(f"https://ghe.acme.example/{gh.OWNER}/{gh.REPO}/issues/12",
                         DownstreamTicket.objects.get(finding=finding).url)

    def test_issue_link_on_another_host_is_not_stored(self):
        finding = self.finding("Critical")
        table = self.create_table(finding)
        table[1]["body"]["html_url"] = "https://evil.example/acme/app/issues/12"
        self.push(finding, table)
        self.assertEqual("", DownstreamTicket.objects.get(finding=finding).url)

    def test_cross_origin_url_never_receives_token(self):
        client = GitHubIssuesClient(location=f"https://github.com/{gh.OWNER}", token=gh.TOKEN)
        transport = gh.GitHubTransport([{"method": "GET", "url": gh.ISSUES, "body": [],
                                         "headers": {"Link": '<https://evil.example/repos/acme/app/issues?page=2>; '
                                                             'rel="next"'}}])
        with transport.installed(), self.assertRaises(VendorError) as caught:
            client.find_marked_issues(gh.REPO, "<!-- m -->", since=timezone.now(), creator="dojo-bot",
                                      created_after=timezone.now())
        transport.assert_complete(self)
        self.assertEqual("cross_origin", caught.exception.code)
        self.assertEqual([gh.ISSUES], [r["url"] for r in transport.requests])

    def test_location_must_be_https_owner_url(self):
        from dojo.pro.connectors.integrators.github import parse_location  # noqa: PLC0415

        for bad in ("http://github.com/acme", "https://github.com/", "https://github.com/acme/app",
                    "https://user:pw@github.com/acme", "https://github.com/acme?x=1", "https://github.com/acme#f"):
            with self.subTest(location=bad), self.assertRaises(VendorError):
                parse_location(bad)
        self.assertEqual("https://api.github.com", parse_location("https://github.com/acme").api_base)

    def test_private_host_location_refused_unless_allowlisted(self):
        location = f"https://ghe.corp.example/{gh.OWNER}"
        client = GitHubIssuesClient(location=location, token=gh.TOKEN)
        with fake_dns({"ghe.corp.example": "10.20.30.40"}), self.assertRaises(VendorError) as caught:
            client.token_login()
        self.assertEqual("egress_refused", caught.exception.code)
        self.assertEqual([], self.sockets.addresses)
        self.client.force_login(self.admin)
        data = {"label": "Corp GHES", "location": location, "token": gh.TOKEN}
        with fake_dns({"ghe.corp.example": "10.20.30.40"}):
            response = self.client.post(reverse("pro_connectors_downstream_new", args=["github"]), data)
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "The Location is not allowed")
        self.assertFalse(DownstreamConnector.objects.filter(label="Corp GHES").exists())
        with override_settings(PRO_CONNECTORS_ALLOWED_PRIVATE_HOSTS=["ghe.corp.example"]):
            allowed = GitHubIssuesClient(location=location, token=gh.TOKEN)
            with fake_dns({"ghe.corp.example": "10.20.30.40"}), self.assertRaises(RetryLater):
                allowed.token_login()  # reaches the (refused) socket of the allowlisted address
            self.assertIn("10.20.30.40", self.sockets.addresses)
            self.sockets.addresses.clear()
            with fake_dns({"ghe.corp.example": "10.20.30.40"}):
                response = self.client.post(reverse("pro_connectors_downstream_new", args=["github"]), data)
            self.assertEqual(302, response.status_code)


class GitHubTriggerTest(GitHubTicketingWorld):
    def test_global_switch_off_sends_nothing(self):
        finding = self.finding("Critical")
        DownstreamSettings.objects.create(enabled=False)
        transport = gh.GitHubTransport([])
        with transport.installed(), patch.object(signals, "dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            self.assertEqual("disabled", services_downstream.auto_push(finding))
            self.assertEqual("disabled", services_downstream.request_push(self.admin, [finding])["reason"])
            self.assertEqual({"finding": finding.id, "result": "disabled"},
                             tasks.push_downstream.run(finding.id, mapping_id=self.mapping.id, manual=True))
            finding.title = "changed"
            finding.save()
        self.assertEqual([], transport.requests)
        dispatch.assert_not_called()

    def test_finding_save_queues_one_push_after_commit(self):
        finding = self.finding("Critical")
        with patch.object(signals, "dojo_dispatch_task") as dispatch:
            with self.captureOnCommitCallbacks(execute=True):
                finding.title = "changed"
                finding.save()
            dispatch.assert_called_once_with(tasks.push_downstream, finding.id, reason="change", force_async=True)

    def test_finding_without_assignment_queues_nothing(self):
        finding = self.make_finding(self.test_b, "Critical")
        with patch.object(signals, "dojo_dispatch_task") as dispatch, self.captureOnCommitCallbacks(execute=True):
            finding.title = "changed"
            finding.save()
        dispatch.assert_not_called()

    def test_import_batches_one_task_per_test(self):
        findings = [self.finding("Critical") for _ in range(3)]
        event = ImportEvent(test_id=self.test_a.id, product_id=self.asset_a.id, test_import_id=None, reimport=False,
                            user_id=self.admin.id, new_finding_ids=tuple(f.id for f in findings[:2]),
                            closed_finding_ids=(findings[2].id,))
        with patch.object(signals, "dojo_dispatch_task") as dispatch, self.captureOnCommitCallbacks(execute=True):
            signals.on_import(event)
        dispatch.assert_called_once_with(tasks.push_downstream_test, self.test_a.id, sorted(f.id for f in findings),
                                         force_async=True)

    def test_minimum_severity_and_active_only_filter_creation_not_updates(self):
        IssueTrackerAssignment.objects.filter(pk=self.assignment.pk).update(minimum_severity="High", active_only=True)
        low = self.finding("Low")
        inactive = self.finding("Critical", active=False)
        transport = gh.GitHubTransport([])
        with transport.installed():
            self.assertEqual("filtered", services_downstream.auto_push(low))
            self.assertEqual("filtered", services_downstream.auto_push(inactive))
        self.assertEqual([], transport.requests)
        # A ticket that exists is updated whatever the filters say
        IssueTrackerAssignment.objects.filter(pk=self.assignment.pk).update(minimum_severity="", active_only=False)
        self.created(low)
        IssueTrackerAssignment.objects.filter(pk=self.assignment.pk).update(minimum_severity="High", active_only=True)
        Finding.objects.filter(pk=low.id).update(active=False, is_mitigated=True)
        transport = gh.GitHubTransport([gh.patch_issue({"state": "closed", "state_reason": "completed"},
                                                       state="closed"), gh.set_option("F_STATUS", "OPT_DONE")])
        with transport.installed():
            self.assertEqual("updated", services_downstream.auto_push(Finding.objects.get(pk=low.id)))
        transport.assert_complete(self)

    def test_config_no_auto_feature_never_auto_pushes(self):
        IssueTrackerAssignment.objects.filter(pk=self.assignment.pk).update(config=AssignmentConfig.NO_AUTO_FEATURE)
        finding = self.finding("Critical")
        transport = gh.GitHubTransport([])
        with transport.installed():
            self.assertEqual("not_configured", services_downstream.auto_push(finding))
        self.assertEqual([], transport.requests)

    def test_auto_add_link_creates_but_never_updates(self):
        IssueTrackerAssignment.objects.filter(pk=self.assignment.pk).update(config=AssignmentConfig.AUTO_ADD_LINK)
        finding = self.finding("Critical")
        self.created(finding)
        Finding.objects.filter(pk=finding.id).update(title="changed")
        transport = gh.GitHubTransport([])
        with transport.installed():
            self.assertEqual("not_configured", services_downstream.auto_push(Finding.objects.get(pk=finding.id)))
        self.assertEqual([], transport.requests)

    def test_engagement_assignment_wins_over_the_assets(self):
        other = IssueTrackerMapping.objects.create(connector=self.connector, label="Engagement board",
                                                   identifiers=self.mapping.identifiers,
                                                   severity_mapping=SEVERITY, status_mapping=STATUS)
        IssueTrackerAssignment.objects.create(mapping=other, engagement=self.test_a.engagement)
        self.assertEqual(other.id, services_downstream.assignment_for(self.finding()).mapping_id)

    def test_private_notes_are_never_posted(self):
        IssueTrackerMapping.objects.filter(pk=self.mapping.pk).update(push_notes=True)
        self.mapping.refresh_from_db()
        finding = self.finding("Critical")
        self.created(finding)
        public = Notes.objects.create(entry="public remark", author=self.admin)
        private = Notes.objects.create(entry="private remark", author=self.admin, private=True)
        finding.notes.add(public, private)
        comments = f"{gh.ISSUES}/12/comments"
        _result, transport = self.push(finding, [{"method": "POST", "url": comments, "status": 201, "body": {"id": 1},
                                                  "json": {"body": f"**` {self.admin.username} `:**\n\n```text\npublic remark\n```"}}])
        self.assertEqual([("POST", comments)], transport.methods())
        self.assertEqual([public.id], DownstreamTicket.objects.get(finding=finding).posted_note_ids)
        self.push(finding, [])  # posted once


class GitHubPermissionAndSecretTest(GitHubTicketingWorld):
    def test_user_without_finding_edit_cannot_push(self):
        finding = self.finding("Critical")
        url = reverse("pro_connectors_downstream_push")
        with patch("dojo.celery_dispatch.dojo_dispatch_task") as dispatch, self.captureOnCommitCallbacks(execute=True):
            self.client.force_login(self.outsider)
            response = self.client.post(url, {"finding_ids": [finding.id]})
            self.assertEqual(403, response.status_code)  # a JSON answer, not the permission-denied page
            api = APIClient()
            api.force_authenticate(self.outsider)
            response = api.post("/api/v2/pro_downstream_push/", {"finding_ids": [finding.id]}, format="json")
            self.assertEqual(403, response.status_code)
            dispatch.assert_not_called()
            api.force_authenticate(self.reader)  # an authorized user of asset A may edit its findings
            response = api.post("/api/v2/pro_downstream_push/", {"finding_ids": [finding.id]}, format="json")
        self.assertEqual(200, response.status_code)
        self.assertEqual(("sent", "Finding Sent to Connector"), (response.data["reason"], response.data["title"]))
        dispatch.assert_called_once_with(tasks.push_downstream, finding.id, mapping_id=self.mapping.id, manual=True,
                                         force_async=True)

    def test_push_reports_no_assignment(self):
        finding = self.make_finding(self.test_b, "Critical")
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_connectors_downstream_push"), {"finding_ids": [finding.id]})
        self.assertEqual("no_assignment", response.json()["reason"])
        self.assertEqual("No connector is assigned to this asset or its engagement, so nothing was sent.",
                         response.json()["message"])

    def test_configuration_pages_need_the_configuration_permission(self):
        self.client.force_login(self.reader)
        for url in (reverse("pro_connectors_downstream_instances", args=["github"]),
                    reverse("pro_connectors_downstream_mappings", args=["github", self.connector.id]),
                    reverse("pro_connectors_downstream_new", args=["github"])):
            with self.subTest(url=url):
                self.assertIn(self.client.get(url).status_code, (400, 403))
        response = self.client.post(reverse("pro_connectors_downstream_settings"), {"enabled": "false"})
        self.assertIn(response.status_code, (400, 403))
        self.assertTrue(DownstreamSettings.load().enabled)

    def test_assignment_edit_requires_edit_on_target(self):
        from django.contrib.auth.models import Permission  # noqa: PLC0415

        self.reader.user_permissions.add(*Permission.objects.filter(
            content_type__app_label="pro_connectors", codename__endswith="_downstreamconnector"))
        self.client.force_login(self.reader)
        url = reverse("pro_connectors_downstream_assignment_new", args=["github", self.connector.id])
        response = self.client.post(url, {"mapping": self.mapping.id, "config": "AUTO_ADD_LINK",
                                          "product": self.asset_b.id})
        self.assertEqual(200, response.status_code)  # asset B is not one of the reader's choices
        self.assertFalse(IssueTrackerAssignment.objects.filter(product=self.asset_b).exists())
        other = IssueTrackerAssignment.objects.create(mapping=self.mapping, product=self.asset_b)
        for name in ("pro_connectors_downstream_assignment_edit", "pro_connectors_downstream_assignment_delete"):
            with self.subTest(view=name):
                response = self.client.post(reverse(name, args=["github", self.connector.id, other.id]),
                                            {"mapping": self.mapping.id, "config": "AUTO_ADD_LINK",
                                             "product": self.asset_a.id})
                self.assertIn(response.status_code, (400, 403))
        self.assertTrue(IssueTrackerAssignment.objects.filter(pk=other.pk, product=self.asset_b).exists())
        engagement = self.test_a.engagement
        response = self.client.post(url, {"mapping": self.mapping.id, "config": "AUTO_ADD_LINK",
                                          "engagement": engagement.id})
        self.assertEqual(302, response.status_code)
        self.assertTrue(IssueTrackerAssignment.objects.filter(engagement=engagement).exists())

    def test_token_is_encrypted_write_only_and_never_rendered(self):
        self.client.force_login(self.admin)
        new_token = "ghp_anotherdownstreamtokenneverrender02"
        with fake_dns({"api.github.com": "140.82.112.6"}):
            response = self.client.post(reverse("pro_connectors_downstream_new", args=["github"]), {
                "label": "Second", "location": "https://github.com/other", "token": new_token})
        self.assertEqual(302, response.status_code)
        connector = DownstreamConnector.objects.get(label="Second")
        self.assertNotIn(new_token, connector.secret)
        self.assertEqual(new_token, prepare_for_view(connector.secret))
        pages = [reverse("pro_connectors_downstream_edit", args=["github", connector.id]),
                 reverse("pro_connectors_downstream_instances", args=["github"]),
                 reverse("pro_connectors_downstream_mappings", args=["github", connector.id]),
                 reverse("pro_connectors_downstream")]
        for url in pages:
            with self.subTest(url=url):
                content = self.client.get(url).content.decode()
                self.assertNotIn(new_token, content)
                self.assertNotIn(connector.secret, content)
        # A blank token keeps the stored one
        with fake_dns({"api.github.com": "140.82.112.6"}):
            self.client.post(reverse("pro_connectors_downstream_edit", args=["github", connector.id]),
                             {"label": "Second", "location": "https://github.com/other", "token": ""})
        connector.refresh_from_db()
        self.assertEqual(new_token, prepare_for_view(connector.secret))

    def test_token_never_logged_or_stored_in_errors(self):
        finding = self.finding("Critical")
        records = []

        class Collect(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage() + " " + str(record.args or ""))

        handler = Collect(level=logging.DEBUG)
        root = logging.getLogger()
        root.addHandler(handler)
        previous = root.level
        root.setLevel(logging.DEBUG)
        try:
            body = {"message": f"Bad credentials for {gh.TOKEN}"}
            transport = gh.GitHubTransport([gh.resolve(body=body) | {"status": 401}])
            with transport.installed(), self.assertRaises(VendorError):
                services_downstream.push(finding, self.mapping)
        finally:
            root.removeHandler(handler)
            root.setLevel(previous)
        error = DownstreamError.objects.get()
        self.assertEqual("unauthorized", error.code)
        for text in [*records, error.user_message, error.original_message, repr(transport.requests[0]["kwargs"])]:
            self.assertNotIn(gh.TOKEN, text)

    def test_default_mapping_matches_pro(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_connectors_downstream_mapping_new", args=["github", self.connector.id]))
        self.assertEqual(200, response.status_code)
        form = response.context["form"]
        values = {name: form[name].value() for name in form.fields}
        self.assertEqual({"severity_field_name": "Priority", "severity_info": "P0", "severity_low": "P1",
                          "severity_medium": "P2", "severity_high": "P3", "severity_critical": "P4",
                          "status_field_name": "Status", "status_active": "In Progress", "status_closed": "Done",
                          "status_false_positive": "Done", "status_risk_accepted": "Done"},
                         {k: v for k, v in values.items() if k.startswith(("severity_", "status_"))})
        for label in ("Issue Tracker Mapping Details", "Project Number", "Repository Name", "Push Notes as Comments",
                      "Severity Mapping Details", "Status Mapping Details", "Critical Mapping",
                      "Risk Accepted Mapping"):
            self.assertContains(response, label)

    def test_pages_render_for_admin(self):
        self.client.force_login(self.admin)
        DownstreamError.objects.create(mapping=self.mapping, error_type="vendor", code="mapping_invalid",
                                       user_message="Field missing")
        for url in (reverse("pro_connectors_downstream"),
                    reverse("pro_connectors_downstream_instances", args=["github"]),
                    reverse("pro_connectors_downstream_new", args=["github"]),
                    reverse("pro_connectors_downstream_edit", args=["github", self.connector.id]),
                    reverse("pro_connectors_downstream_mappings", args=["github", self.connector.id]),
                    reverse("pro_connectors_downstream_mapping_edit", args=["github", self.connector.id,
                                                                            self.mapping.id]),
                    reverse("pro_connectors_downstream_assignment_new", args=["github", self.connector.id]),
                    reverse("pro_connectors_downstream_assignment_edit", args=["github", self.connector.id,
                                                                               self.assignment.id])):
            with self.subTest(url=url):
                self.assertEqual(200, self.client.get(url).status_code)
        response = self.client.get(reverse("pro_connectors_downstream_mappings", args=["github", self.connector.id]))
        self.assertContains(response, "Ticket Routing: All Mappings & Assignments")
        self.assertContains(response, "Field missing")
        response = self.client.get(reverse("view_finding", args=[self.finding().id]))
        self.assertContains(response, "Push to Connector")


class GitHubMarkdownSafetyTest(GitHubTicketingWorld):

    """
    Finding text reaches GitHub as inert text. Oracle: Python-Markdown (fenced code) then bleach.linkify stands in for
    GitHub-flavoured Markdown with its autolinker; outside code spans and blocks nothing a finding author wrote may
    become a mention (@user), an issue reference (#1, GH-1), a link, an image, HTML or a heading. The DefectDojo
    finding URL is the only link.
    """

    HOSTILE = ("@octocat fixes #1 GH-2 ![pixel](https://evil.example/p.png) [click](https://evil.example) "
               "<img src=https://evil.example/i.png> https://evil.example <b>bold</b>")
    BREAKOUT = ("ends here\n```\n</details>\n# Heading\n@team see #3\n````\n<!-- defectdojo:forged -->\n"
                "> quote\n- item\n[x]: https://evil.example\n![img][x]")

    @staticmethod
    def render(text):
        import bleach  # noqa: PLC0415
        import markdown  # noqa: PLC0415

        md = markdown.Markdown(extensions=["fenced_code"])
        md.ESCAPED_CHARS.append("<")
        return bleach.linkify(md.convert(text), skip_tags=["pre", "code"])

    def assert_inert(self, text, *, links):
        rendered = self.render(text)
        self.assertEqual(sorted(set(re.findall(r'href="([^"]*)"', rendered))), sorted(links), rendered)
        self.assertNotIn("<img", rendered)
        outside = re.sub(r"<pre>.*?</pre>|<code>.*?</code>", "", rendered, flags=re.DOTALL)
        # This build's own section headings are the only ones
        self.assertLessEqual(set(re.findall(r"<h3>(.*?)</h3>", outside)),
                             {"Description", "Mitigation", "Impact", "References", "Findings"}, outside)
        self.assertIsNone(re.search(r"<(h[124-6]|blockquote|ol|img|b|details|em)\b", outside), outside)
        literal = html.unescape(re.sub(r"<[^>]+>", "", outside))
        for forbidden in ("@octocat", "@team", "#1", "#3", "GH-2", "![", "](", "evil.example", "Heading"):
            self.assertNotIn(forbidden, literal, outside)
        # Every hostile character survived as text inside code (nothing was silently dropped)
        self.assertIn("@octocat", html.unescape(rendered))

    def test_body_and_notes_cannot_mention_link_embed_or_break_out(self):
        IssueTrackerMapping.objects.filter(pk=self.mapping.pk).update(push_notes=True)
        self.mapping.refresh_from_db()
        finding = self.make_finding(self.test_a, "Critical", title=self.HOSTILE, component_name=self.HOSTILE,
                                    component_version="`1.0`", file_path="src/@octocat/#1.py")
        Finding.objects.filter(pk=finding.id).update(
            description=f"{self.HOSTILE}\n{self.BREAKOUT}", mitigation="````\n" + self.HOSTILE,
            impact=self.BREAKOUT, references=self.HOSTILE)
        _result, transport = self.push(finding, self.create_table(finding))
        body = next(r for r in transport.requests if r["url"] == gh.ISSUES)["json"]["body"]
        url = django_settings.SITE_URL.rstrip("/") + reverse("view_finding", args=(finding.id,))
        self.assert_inert(body, links=[url])
        # The claim's own marker is the only HTML comment; a forged one in finding text stays inside a code block
        self.assertEqual(1, body.count(self.marker(finding)))
        self.assertNotIn("<!--", re.sub(r"<pre>.*?</pre>", "", self.render(body), flags=re.DOTALL).replace(
            self.marker(finding), ""))
        note = Notes.objects.create(entry=f"{self.HOSTILE}\n{self.BREAKOUT}", author=self.admin)
        finding.notes.add(note)
        comments = f"{gh.ISSUES}/12/comments"
        _result, transport = self.push(finding, [{"method": "POST", "url": comments, "status": 201, "body": {"id": 1}}])
        self.assert_inert(transport.requests[0]["json"]["body"], links=[])

    def test_group_body_lists_members_as_text(self):
        from dojo.models import Finding_Group  # noqa: PLC0415

        finding = self.finding("Critical")
        Finding.objects.filter(pk=finding.id).update(title=self.HOSTILE)
        group = Finding_Group.objects.create(name="group", test=self.test_a, creator=self.admin)
        group.findings.add(finding)
        _result, transport = self.push(finding, [gh.resolve(), gh.create_issue(), gh.add_item(),
                                                 gh.set_option("F_PRIORITY", "OPT_P4"),
                                                 gh.set_option("F_STATUS", "OPT_IP")])
        body = next(r for r in transport.requests if r["url"] == gh.ISSUES)["json"]["body"]
        site = django_settings.SITE_URL.rstrip("/")
        self.assert_inert(body, links=[site + reverse("view_finding", args=(finding.id,)),
                                       site + reverse("view_finding_group", args=(group.id,))])


class CountingRaw:

    """A streamed body of ``total`` bytes that counts what was read and whether it was closed."""

    def __init__(self, total):
        self.total = total
        self.sent = 0
        self.reads = 0
        self.closed = False

    def read(self, amount=-1, *args, **kwargs):
        self.reads += 1
        amount = self.total - self.sent if amount is None or amount < 0 else min(amount, self.total - self.sent)
        self.sent += amount
        return b" " * amount

    def close(self):
        self.closed = True


class GitHubResponseCapTest(GitHubTicketingWorld):
    def streamed(self, raw, headers=None):
        def handle(session, method, url, **kwargs):
            self.request_kwargs = kwargs
            response = requests.Response()
            response.status_code = 200
            response.headers.update({"Content-Type": "application/json", **(headers or {})})
            response.raw = raw
            response.url = url
            return response
        return patch("requests.Session.request", autospec=True, side_effect=handle)

    def github(self):
        return GitHubIssuesClient(location=f"https://github.com/{gh.OWNER}", token=gh.TOKEN)

    def test_oversized_stream_is_refused_before_it_is_read_to_the_end(self):
        from dojo.pro.sensei.scm import MAX_RESPONSE_BYTES  # noqa: PLC0415

        raw = CountingRaw(8 * MAX_RESPONSE_BYTES)
        with self.streamed(raw), self.assertRaises(VendorError) as caught:
            self.github().token_login()
        self.assertEqual("response_too_large", caught.exception.code)
        self.assertTrue(self.request_kwargs.get("stream"))
        self.assertLess(raw.sent, MAX_RESPONSE_BYTES + 1024 * 1024, "the body was read past the cap")
        self.assertTrue(raw.closed)

    def test_oversized_content_length_is_refused_without_reading(self):
        from dojo.pro.sensei.scm import MAX_RESPONSE_BYTES  # noqa: PLC0415

        raw = CountingRaw(8 * MAX_RESPONSE_BYTES)
        with self.streamed(raw, {"Content-Length": str(8 * MAX_RESPONSE_BYTES)}), \
                self.assertRaises(VendorError) as caught:
            self.github().token_login()
        self.assertEqual("response_too_large", caught.exception.code)
        self.assertEqual(0, raw.sent)
        self.assertTrue(raw.closed)


APP_ID, INSTALLATION_ID, APP_SLUG = "424242", "77", "dojo-app"
INSTALLATION_TOKEN = "ghs_installationtokenmintedforonerepo00001"
TICKETING_PERMISSIONS = {"issues": "write", "metadata": "read", "organization_projects": "write"}


class GitHubAppCredentialTest(GitHubTicketingWorld):

    """A connector authenticated as a GitHub App: JWT -> repository-scoped installation token -> the same calls."""

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
        from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: PLC0415

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.private_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()).decode()
        cls.public_key = key.public_key()
        cls.connector.auth_type, cls.connector.app_id, cls.connector.installation_id = "app", APP_ID, INSTALLATION_ID
        cls.connector.secret = dojo_crypto_encrypt(cls.private_pem)
        cls.connector.save()

    def jwt_check(self, header):
        import jwt  # noqa: PLC0415

        if not header.startswith("Bearer "):
            return "no Bearer JWT"
        try:
            claims = jwt.decode(header[len("Bearer "):], self.public_key, algorithms=["RS256"])
        except jwt.PyJWTError as exc:
            return f"JWT rejected: {exc}"
        now = time.time()
        if claims.get("iss") != APP_ID or not (claims["iat"] <= now - 55) or not (0 < claims["exp"] - now <= 600):
            return f"JWT claims {claims!r}"
        return None

    def mint(self, *, status=201, body=None):
        # Every installation token names the mapping's repository and only the permissions ticketing needs
        return {"method": "POST", "url": f"{gh.API}/app/installations/{INSTALLATION_ID}/access_tokens",
                "auth": self.jwt_check, "json": {"repositories": [gh.REPO], "permissions": TICKETING_PERMISSIONS},
                "status": status, "body": body or ({"token": INSTALLATION_TOKEN, "expires_at": "2099-01-01T00:00:00Z"}
                                                   if status == 201 else {"message": "Not Found"})}

    def app(self):
        return {"method": "GET", "url": f"{gh.API}/app", "auth": self.jwt_check, "body": {"slug": APP_SLUG}}

    def installation(self, permissions, *, account_type="Organization"):
        return {"method": "GET", "url": f"{gh.API}/app/installations/{INSTALLATION_ID}", "auth": self.jwt_check,
                "body": {"id": int(INSTALLATION_ID), "app_slug": APP_SLUG, "permissions": permissions,
                         "account": {"login": gh.OWNER, "type": account_type}}}

    def connection_test(self, entries):
        transport = gh.GitHubTransport(entries)
        with transport.installed():
            result = tasks.test_downstream_connection.run(self.connector.id)
        transport.assert_complete(self)
        mints = [r for r in transport.requests if r["url"].endswith("/access_tokens")]
        self.assertTrue(all(r["json"] and r["json"].get("repositories") == [gh.REPO] for r in mints),
                        f"an installation token was minted without the repository: {mints!r}")
        return result, mints

    @staticmethod
    def as_installation(entries):
        return [{**entry, "auth": f"Bearer {INSTALLATION_TOKEN}"} for entry in entries]

    def test_app_mints_a_repository_scoped_installation_token_and_pushes(self):
        finding = self.finding("Critical")
        _result, transport = self.push(finding, [self.mint(), *self.as_installation(self.create_table(finding))])
        self.assertEqual(f"{gh.API}/app/installations/{INSTALLATION_ID}/access_tokens", transport.requests[0]["url"])
        self.assertEqual("12", DownstreamTicket.objects.get(finding=finding).external_id)
        # The private key and the JWT never go anywhere but the mint request's header
        for request in transport.requests:
            self.assertNotIn("PRIVATE KEY", repr(request))
        self.assertTrue(all(r["headers"]["Authorization"] == f"Bearer {INSTALLATION_TOKEN}"
                            for r in transport.requests[1:]))

    def test_app_lost_create_adopts_only_the_apps_bot_issue(self):
        finding = self.finding("Critical")
        transport = gh.GitHubTransport([self.mint(), *self.as_installation(
            [gh.resolve(), gh.create_issue(raise_=requests.ConnectionError("reset"))])])
        with transport.installed(), self.assertRaises(RetryLater):
            services_downstream.push(finding, self.mapping)
        transport.assert_complete(self)
        claim = DownstreamTicket.objects.get(finding=finding)
        bot = f"{APP_SLUG}[bot]"
        since = (claim.pending_since - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        marker = self.marker(finding)
        listed = [GitHubPushTest.listed(40, marker, login="a-human"), GitHubPushTest.listed(41, marker, login=bot)]
        self.push(finding, [
            {"method": "GET", "url": f"{gh.API}/app", "auth": self.jwt_check, "body": {"slug": APP_SLUG}},
            self.mint(),
            *self.as_installation([
                {"method": "GET", "url": gh.ISSUES, "body": listed,
                 "params": {"state": "all", "creator": bot, "since": since}},
                gh.add_item(content="I_41"), gh.patch_content(number=41),
                gh.set_option("F_PRIORITY", "OPT_P4"), gh.set_option("F_STATUS", "OPT_IP")])])
        self.assertEqual("41", DownstreamTicket.objects.get(finding=finding).external_id)

    def test_installation_not_found_records_an_error_and_sends_nothing_else(self):
        finding = self.finding("Critical")
        transport = gh.GitHubTransport([self.mint(status=404)])
        with transport.installed(), self.assertRaises(VendorError):
            services_downstream.push(finding, self.mapping)
        transport.assert_complete(self)
        error = DownstreamError.objects.get()
        self.assertEqual("installation_not_found", error.code)
        self.assertNotIn("PRIVATE KEY", error.user_message + error.original_message)
        self.assertFalse(DownstreamTicket.objects.exists())

    def test_installation_token_carries_only_the_ticketing_permissions(self):
        finding = self.finding("Critical")
        _result, transport = self.push(finding, [self.mint(), *self.as_installation(self.create_table(finding))])
        self.assertEqual({"repositories": [gh.REPO],
                          "permissions": {"issues": "write", "metadata": "read", "organization_projects": "write"}},
                         transport.requests[0]["json"])

    def test_installation_lacking_a_permission_records_an_error_and_sends_nothing_else(self):
        finding = self.finding("Critical")
        transport = gh.GitHubTransport([self.mint(status=422, body={
            "message": "The permissions requested are not granted to this installation.",
            "documentation_url": "https://docs.github.com/rest/apps/apps#create-an-installation-access-token-for-an-app"})])
        with transport.installed(), self.assertRaises(VendorError):
            services_downstream.push(finding, self.mapping)
        transport.assert_complete(self)
        error = DownstreamError.objects.get()
        self.assertEqual("app_permission_missing", error.code)
        for permission in ("Issues (write)", "Metadata (read)", "Organization projects (write)"):
            self.assertIn(permission, error.user_message)
        self.assertFalse(DownstreamTicket.objects.exists())

    def test_installation_token_is_never_minted_without_a_repository(self):
        client = services_downstream.client_for(self.connector)
        transport = gh.GitHubTransport([])
        with transport.installed(), self.assertRaises(VendorError) as raised:
            client.graphql("query { viewer { login } }", {})
        self.assertEqual("app_unscoped", raised.exception.code)
        self.assertEqual([], transport.requests)

    def test_test_connection_names_the_apps_bot_with_the_app_jwt_and_a_scoped_token(self):
        granted = {"issues": "write", "metadata": "read", "organization_projects": "admin", "contents": "read"}
        result, mints = self.connection_test([self.app(), self.installation(granted), self.mint()])
        self.assertEqual((True, f"{APP_SLUG}[bot]"), (result["ok"], result["login"]))
        self.assertEqual(1, len(mints))

    def test_test_connection_without_a_mapping_mints_no_token(self):
        IssueTrackerMapping.objects.filter(connector=self.connector).delete()
        granted = {"issues": "write", "metadata": "read", "organization_projects": "write"}
        result, mints = self.connection_test([self.app(), self.installation(granted)])
        self.assertEqual((True, f"{APP_SLUG}[bot]", []), (result["ok"], result["login"], mints))

    def test_test_connection_reports_the_missing_permissions(self):
        result, mints = self.connection_test([self.app(), self.installation({"issues": "read", "metadata": "read"})])
        self.assertEqual((False, "app_permission_missing", f"{APP_SLUG}[bot]", []),
                         (result["ok"], result["code"], result["login"], mints))
        self.assertIn("Issues (write)", result["message"])
        self.assertIn("Organization projects (write)", result["message"])
        self.assertNotIn("Metadata", result["message"])

    def test_test_connection_on_a_user_account_says_apps_cannot_reach_its_projects(self):
        result, mints = self.connection_test([self.app(), self.installation(
            {"issues": "write", "metadata": "read"}, account_type="User")])
        self.assertEqual((False, "app_permission_missing", []), (result["ok"], result["code"], mints))
        self.assertIn("user account", result["message"])

    def test_form_stores_the_app_key_encrypted_and_never_renders_it(self):
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_downstream_new", args=["github"])
        data = {"label": "App connector", "location": "https://github.com/other", "auth_type": "app",
                "app_id": "99", "installation_id": "123", "private_key": self.private_pem}
        with fake_dns({"api.github.com": "140.82.112.6"}):
            response = self.client.post(url, data)
        self.assertEqual(302, response.status_code)
        connector = DownstreamConnector.objects.get(label="App connector")
        self.assertEqual(("app", "99", "123"), (connector.auth_type, connector.app_id, connector.installation_id))
        self.assertNotIn("PRIVATE KEY", connector.secret)
        self.assertEqual(self.private_pem.strip(), prepare_for_view(connector.secret))
        edit = reverse("pro_connectors_downstream_edit", args=["github", connector.id])
        for page in (edit, reverse("pro_connectors_downstream_mappings", args=["github", connector.id]),
                     reverse("pro_connectors_downstream")):
            content = self.client.get(page).content.decode()
            self.assertNotIn("PRIVATE KEY", content)
            self.assertNotIn(self.private_pem.splitlines()[1], content)
        # A blank key on edit keeps the stored one
        with fake_dns({"api.github.com": "140.82.112.6"}):
            self.client.post(edit, {**data, "private_key": ""})
        connector.refresh_from_db()
        self.assertEqual(self.private_pem.strip(), prepare_for_view(connector.secret))

    def test_form_renders_the_app_fields_and_a_fresh_script_and_saves_an_app_connector(self):
        # The fields are toggled by connectors.js; a copy cached from before the App fields existed never shows them,
        # so the page must name the script by its current version
        self.client.force_login(self.admin)
        script = f'connectors.js?v={static_v("dojo/js/pro/connectors.js")}"'
        new = reverse("pro_connectors_downstream_new", args=["github"])
        edit = reverse("pro_connectors_downstream_edit", args=["github", self.connector.id])
        for url, app_panel in ((new, '<div class="flex flex-col gap-4" data-pro-auth-panel="app" hidden>'),
                               (edit, '<div class="flex flex-col gap-4" data-pro-auth-panel="app">')):
            with self.subTest(url=url):
                content = self.client.get(url).content.decode()
                for name in ("auth_type", "app_id", "installation_id", "private_key"):
                    self.assertIn(f'name="{name}"', content)
                self.assertIn('<option value="app"', content)
                self.assertIn(app_panel, content)
                self.assertIn(script, content)
        data = {"label": "Rendered app", "location": "https://github.com/other", "auth_type": "app",
                "app_id": "41", "installation_id": "42", "private_key": self.private_pem}
        with fake_dns({"api.github.com": "140.82.112.6"}):
            self.assertEqual(302, self.client.post(new, data).status_code)
        saved = DownstreamConnector.objects.get(label="Rendered app")
        self.assertEqual(("app", "41", "42"), (saved.auth_type, saved.app_id, saved.installation_id))

    def test_form_validates_the_app_fields_without_contacting_github(self):
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_downstream_new", args=["github"])
        base = {"label": "Bad app", "location": "https://github.com/other", "auth_type": "app"}
        cases = [({"app_id": "x1", "installation_id": "1", "private_key": self.private_pem}, "app_id"),
                 ({"app_id": "1", "installation_id": "", "private_key": self.private_pem}, "installation_id"),
                 ({"app_id": "1", "installation_id": "1", "private_key": "not a key"}, "private_key"),
                 ({"app_id": "1", "installation_id": "1", "private_key": ""}, "private_key")]
        transport = gh.GitHubTransport([])
        for extra, field in cases:
            with self.subTest(field=field), fake_dns({"api.github.com": "140.82.112.6"}), transport.installed():
                response = self.client.post(url, {**base, **extra})
                self.assertEqual(200, response.status_code)
                self.assertIn(field, response.context["form"].errors)
        # Only OSS's open-source message fetch (refused by the socket guard) may appear; nothing went to GitHub
        self.assertEqual([], [r["url"] for r in transport.requests if "github" in r["url"]])
        self.assertFalse(DownstreamConnector.objects.filter(label="Bad app").exists())

    def test_switching_from_a_token_to_an_app_needs_the_private_key(self):
        token_connector = DownstreamConnector.objects.create(
            integration_type="GitHub", label="Token", location="https://github.com/other",
            secret=dojo_crypto_encrypt(gh.TOKEN))
        self.client.force_login(self.admin)
        edit = reverse("pro_connectors_downstream_edit", args=["github", token_connector.id])
        with fake_dns({"api.github.com": "140.82.112.6"}):
            response = self.client.post(edit, {"label": "Token", "location": "https://github.com/other",
                                               "auth_type": "app", "app_id": "5", "installation_id": "6"})
        self.assertEqual(200, response.status_code, "the form must not be accepted without the App's key")
        self.assertIn("private_key", response.context["form"].errors)
        token_connector.refresh_from_db()
        self.assertEqual(("token", gh.TOKEN), (token_connector.auth_type, prepare_for_view(token_connector.secret)))


class GitHubTitleSafetyTest(GitHubTicketingWorld):

    """
    GitHub issue titles render @mentions and issue references (#1, GH-1, owner/repo#1), not full Markdown: in a title
    sent on create or update, each @ and each reference is broken with a zero-width joiner, and nothing else changes.
    """

    CRAFTED = "@octocat @acme/security fixes #12, GH-34 and other-org/repo#56"
    ZWJ = "‍"

    def assert_neutral(self, sent):
        import re  # noqa: PLC0415

        self.assertIsNone(re.search(r"@[A-Za-z0-9]|#\d|GH-\d|[\w.-]/[\w.-]+#\d", sent, flags=re.IGNORECASE), sent)
        self.assertEqual(self.CRAFTED, sent.replace(self.ZWJ, ""), "only zero-width joiners were added")

    def test_title_is_neutralised_on_create_and_update(self):
        finding = self.finding("Critical")
        Finding.objects.filter(pk=finding.id).update(title=self.CRAFTED)
        _result, transport = self.push(finding, [gh.resolve(), gh.create_issue(), gh.add_item(),
                                                 gh.set_option("F_PRIORITY", "OPT_P4"),
                                                 gh.set_option("F_STATUS", "OPT_IP")])
        self.assert_neutral(next(r for r in transport.requests if r["url"] == gh.ISSUES)["json"]["title"])
        Finding.objects.filter(pk=finding.id).update(title=self.CRAFTED + " gh-7")
        _result, transport = self.push(finding, [gh.patch_content()])
        self.CRAFTED += " gh-7"
        self.assert_neutral(transport.requests[0]["json"]["title"])

    def test_group_title_is_neutralised(self):
        from dojo.models import Finding_Group  # noqa: PLC0415

        finding = self.finding("Critical")
        group = Finding_Group.objects.create(name=self.CRAFTED, test=self.test_a, creator=self.admin)
        group.findings.add(finding)
        _result, transport = self.push(finding, [gh.resolve(), gh.create_issue(), gh.add_item(),
                                                 gh.set_option("F_PRIORITY", "OPT_P4"),
                                                 gh.set_option("F_STATUS", "OPT_IP")])
        self.assert_neutral(next(r for r in transport.requests if r["url"] == gh.ISSUES)["json"]["title"])
