"""
Tests for the native Bugcrowd connector (owner decision 2026-12-08, part 3: rebuilt after upstream 3.6.0 removed the
OSS Bugcrowd API importer it used to pull through).

The API responses are doc-derived (Bugcrowd's readable API pages and the removed OSS importer's fixture), not recorded;
see unittests/scans/pro/bugcrowd/README.md. HTTP is faked only at requests.Session.request, as a table of expected
requests: each request's method, URL, query parameters, its exact headers (Authorization and Accept, nothing else),
body and redirect flag are checked, and a request not in the table is recorded (and answered 599) rather than raised,
because the runner swallows exceptions. Every test lists at page size 2, so the two-page fixtures (total_hits 3) need
the reported total.
"""
from __future__ import annotations

import json
import logging
from datetime import time
from pathlib import Path
from unittest.mock import patch

import requests
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Engagement, Finding, Product, Test, Test_Type
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import OperationStatus, OperationType, RecordState
from dojo.pro.connectors.models import UpstreamConnector, UpstreamOperation, UpstreamRecord, UpstreamRecordTest
from dojo.pro.connectors.registry import catalog, get_spec
from dojo.pro.connectors.ui.forms import UpstreamConnectorForm
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.diagnostics.services import redact_text
from dojo.pro.rbac import shadow
from dojo.utils import dojo_crypto_encrypt
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin, SeededBehaviourSettingsMixin
from unittests.pro.rbac_world import mark_switched_over
from unittests.pro.test_connectors_upstream import SSRF_CHECK, ConnectorWorldMixin, assert_denied

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "scans" / "pro" / "bugcrowd"
API = "https://api.bugcrowd.com"
# A placeholder in Bugcrowd's token shape (<username>:<password>), not a credential
TOKEN = "exampleusr:EXAMPLE0000000000000000000000000000000000000000000000000000000000000000_-pw"
ACCEPT = "application/vnd.bugcrowd+json"
ORGANIZATIONS = f"{API}/organizations"
PROGRAMS = f"{API}/programs"
SUBMISSIONS = f"{API}/submissions"
PROGRAM = "alpha-web"
ALPHA = "fd3d5a81-0000-4000-8000-0000000000a1"
WEB = "7e0f1a2b-0000-4000-8000-0000000000d1"
S1 = "a4201d47-0000-4000-8000-000000000001"  # severity 1, unresolved, target alpha.example.com
S2 = "a4201d47-0000-4000-8000-000000000002"  # severity 3, triaged, target alpha.example.com
S3 = "a4201d47-0000-4000-8000-000000000003"  # severity 5, new, target api.alpha.example.com
ALL_UIDS = {S1, S2, S3}
ALL_STATES = ["new", "triaged", "unresolved", "resolved", "informational", "not_applicable", "not_reproducible",
              "out_of_scope"]
TOKEN_REFUSED = ("Bugcrowd did not accept the API token, or this server's address is not on the token's allowlist. "
                 "Create a new API token, in the form username:password, and save it on the connector.")


def load(name):
    with (FIXTURES_DIR / name).open(encoding="utf-8") as f:
        return json.load(f)


def response(data=None, status=200, headers=None, raw=None):
    resp = requests.Response()
    resp.status_code = status
    resp.headers["Content-Type"] = "application/vnd.api+json" if raw is None else "text/html"
    resp.headers.update(headers or {})
    resp._content = raw if raw is not None else json.dumps(data).encode("utf-8")
    return resp


def _params(params) -> dict:
    return {k: [str(x) for x in v] if isinstance(v, (list, tuple)) else [str(v)] for k, v in (params or {}).items()}


class BugcrowdFake:

    """A table of expected requests, each answered once in order of match."""

    def __init__(self, expected, token=TOKEN):
        self.expected = list(expected)
        self.token = token
        self.made = []
        self.unexpected = []

    def __call__(self, session, method, url, **kwargs):
        headers = dict(kwargs.get("headers") or {})
        call = {"method": method.upper(), "url": url, "params": _params(kwargs.get("params")), "headers": headers,
                "json": kwargs.get("json"), "data": kwargs.get("data"), "allow_redirects": kwargs.get("allow_redirects")}
        used = {i for i, _c in self.made}
        for idx, entry in enumerate(self.expected):
            if idx in used:
                continue
            if ((entry["url"], _params(entry.get("params"))) == (call["url"], call["params"])
                    and call["method"] == "GET"
                    and headers == {"Authorization": f"Token {self.token}", "Accept": ACCEPT}
                    and call["json"] is None and call["data"] is None and call["allow_redirects"] is False):
                self.made.append((idx, call))
                return response(entry.get("response"), entry.get("status", 200), entry.get("headers"),
                                entry.get("raw"))
        self.unexpected.append(call)
        return response({"errors": [{"detail": "unexpected request"}]}, 599)

    def assert_complete(self, test):
        test.assertEqual(self.unexpected, [])
        test.assertEqual(sorted(i for i, _c in self.made), list(range(len(self.expected))))


def get(url, params=None, data=None, status=200, headers=None, raw=None):
    return {"url": url, "params": params, "response": load(data) if isinstance(data, str) else data,
            "status": status, "headers": headers, "raw": raw}


def page(n):
    return {"page[limit]": 2, "page[offset]": (n - 1) * 2}


def organizations(data="organizations.json", status=200):
    return get(ORGANIZATIONS, page(1), data, status)


def programs():
    return [get(PROGRAMS, page(1), "programs_page1.json"), get(PROGRAMS, page(2), "programs_page2.json")]


def lookup():
    """The program lookup: alpha-web is on the first page, so the listing stops there."""
    return [get(PROGRAMS, page(1), "programs_page1.json")]


def submission_params(n=1, **extra):
    return {"filter[program]": PROGRAM, "filter[duplicate]": "false", "include": "target", "sort": "submitted-asc",
            **extra, **page(n)}


def submissions(page1="submissions_page1.json", page2="submissions_page2.json", **extra):
    return [get(SUBMISSIONS, submission_params(1, **extra), page1),
            get(SUBMISSIONS, submission_params(2, **extra), page2)]


def sync_table(**extra):
    """A sync of the alpha-web record: prove the token, find the program, then its submissions."""
    return [organizations(), *lookup(), *submissions(**extra)]


def sub_page(*items, total=None, included=None):
    """One submissions page holding exactly these items (page 1 of 1 unless total says more)."""
    data = load("submissions_page1.json")
    data["data"] = list(items)
    data["meta"]["total_hits"] = len(items) if total is None else total
    if included is not None:
        data["included"] = included
    return data


def first_item(**attributes):
    item = load("submissions_page1.json")["data"][0]
    item["attributes"].update(attributes)
    return item


class BugcrowdWorldMixin(ConnectorWorldMixin):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    real_egress = False  # True: the egress policy checks the location for real

    def setUp(self):
        super().setUp()
        patchers = [patch("dojo.pro.connectors.fetchers.bugcrowd.PAGE_SIZE", 2)]
        if not self.real_egress:
            patchers.append(patch(SSRF_CHECK))
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def make_bugcrowd(self, **options):
        data = {"label": "Bugcrowd", "location": f"{API}/", "secret": TOKEN, "minimum_severity": "Info",
                "enabled": True, "sync_interval_hours": 24, "sync_time": time(0, 15), "discovery_interval_hours": 24,
                "discovery_time": time(0, 0), "auto_map": False, "submission_states": list(ALL_STATES),
                "skip_blocked": False, **options}
        return services.save_connector(get_spec("bugcrowd"), data, user=self.admin)

    def run_operation(self, connector, operation, fake, user=None):
        with patch.object(requests.Session, "request", autospec=True, side_effect=fake):
            op = services.request_operation(connector, operation, user=user or self.admin)
            op = services.execute_operation(op.id)
        fake.assert_complete(self)
        return op

    def mapped(self, connector, name="Alpha Web", vendor_key_2=""):
        record = UpstreamRecord.objects.create(connector=connector, vendor_id=PROGRAM, vendor_key_2=vendor_key_2,
                                               vendor_name=name)
        product = Product.objects.create(name=name, prod_type=self.prod_type, description=name)
        services.map_record(record, product=product)
        return product

    def findings(self, product, **filters):
        return {f.unique_id_from_tool: f for f in Finding.objects.filter(test__engagement__product=product, **filters)}

    def full_sync(self, connector):
        op = self.run_operation(connector, OperationType.SYNC, BugcrowdFake(sync_table()))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        return op

    def sync_page(self, connector, data, **extra):
        return self.run_operation(connector, OperationType.SYNC, BugcrowdFake(
            [organizations(), *lookup(), get(SUBMISSIONS, submission_params(1, **extra), data)]))


class BugcrowdDiscoveryTest(BugcrowdWorldMixin, DojoTestCase):

    def test_discovery_lists_programs_across_pages_with_attributes(self):
        connector = self.make_bugcrowd()
        fake = BugcrowdFake([organizations(), *programs()])
        op = self.run_operation(connector, OperationType.DISCOVER, fake)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.summary["visible"], 3)
        records = {r.vendor_id: r for r in connector.records.all()}
        self.assertEqual(set(records), {"alpha-web", "beta-api", "gamma-mobile"})
        alpha = records["alpha-web"]
        self.assertEqual((alpha.vendor_name, alpha.vendor_key_2, alpha.state), ("Alpha Web", "", RecordState.NEW))
        self.assertEqual(alpha.attributes, {"PROGRAM_ID": ALPHA, "PROGRAM_CODE": "alpha-web",
                                            "PROGRAM_NAME": "Alpha Web"})
        # The token is proven against the organizations it belongs to before anything is listed
        self.assertEqual([c["url"] for _i, c in fake.made], [ORGANIZATIONS, PROGRAMS, PROGRAMS])

    def test_refused_token_fails_discovery_and_writes_no_record(self):
        connector = self.make_bugcrowd()
        for status in (401, 403):
            with self.subTest(status=status):
                op = self.run_operation(connector, OperationType.DISCOVER, BugcrowdFake(
                    [organizations("error_unauthorized.json", status)]))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(op.errors, [TOKEN_REFUSED])
                self.assertTrue(op.summary["auth_refused"])
                self.assertEqual(connector.records.count(), 0)

    def test_an_anonymous_answer_is_not_authentication(self):
        """A server that answers callers it does not know with empty lists never stands in for a real login."""
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        self.full_sync(connector)
        record = connector.records.get()
        UpstreamRecord.objects.filter(pk=record.pk).update(state=RecordState.GOOD,
                                                           last_seen=timezone.now() - timezone.timedelta(days=2))
        not_an_org = load("organizations.json")
        not_an_org["data"][0]["type"] = "identity"
        no_id = load("organizations.json")
        no_id["data"][0]["id"] = None
        for name, answer in (("anonymous", "organizations_anonymous.json"), ("not an organization", not_an_org),
                             ("no id", no_id), ("not a list", {"data": {"id": "x"}, "meta": {"total_hits": 1}})):
            for operation in (OperationType.DISCOVER, OperationType.SYNC):
                with self.subTest(name, operation=operation):
                    # Only the proof is asked: programs and submissions (empty to an anonymous caller) never are
                    fake = BugcrowdFake([organizations(answer)])
                    op = self.run_operation(connector, operation, fake)
                    self.assertEqual(op.status, OperationStatus.FAILED)
                    self.assertTrue(op.errors[-1].endswith(TOKEN_REFUSED), op.errors)
                    self.assertEqual(op.findings_closed, 0)
                    record.refresh_from_db()
                    self.assertEqual(record.state, RecordState.GOOD)  # discover marked nothing missing
                    self.assertEqual(set(self.findings(product, active=True)), ALL_UIDS)

    def test_a_malformed_token_is_never_sent(self):
        connector = self.make_bugcrowd()
        for token in ("no-colon-token", ":password-only", "username-only:", "user name:password", "user:passé",
                      "user:pass\r\nX-Injected: 1", "u:" + "p" * 900):
            with self.subTest(token=token[:20]):
                UpstreamConnector.objects.filter(pk=connector.pk).update(secret=dojo_crypto_encrypt(token))
                connector.refresh_from_db()
                fake = BugcrowdFake([], token=token)
                op = self.run_operation(connector, OperationType.DISCOVER, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(op.errors, [TOKEN_REFUSED])
                self.assertEqual(fake.made, [])
                self.assertEqual(fake.unexpected, [])

    def test_discovery_over_the_program_cap_fails_and_writes_nothing(self):
        connector = self.make_bugcrowd()
        lying = load("programs_page1.json")
        lying["data"] += load("programs_page2.json")["data"]
        lying["meta"]["total_hits"] = 1  # three programs on the page
        for name, first in (("total", "programs_page1.json"), ("lying total", lying)):
            with self.subTest(name), patch("dojo.pro.connectors.fetchers.bugcrowd.MAX_PROGRAMS", 2):
                op = self.run_operation(connector, OperationType.DISCOVER, BugcrowdFake(
                    [organizations(), get(PROGRAMS, page(1), first)]))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertIn("more than 2 programs", op.errors[0])
                self.assertEqual(connector.records.count(), 0)

    def test_discovery_skips_programs_without_a_usable_code(self):
        connector = self.make_bugcrowd()
        page1 = load("programs_page1.json")
        page1["data"][0]["attributes"]["code"] = "alpha\x00-web"
        page1["data"][1]["attributes"]["code"] = 12
        page2 = load("programs_page2.json")
        page2["data"][0]["attributes"]["code"] = "g" * 201  # longer than the record key column: never cut
        extra = load("programs_page2.json")["data"][0]
        extra["id"] = "../../users"
        extra["attributes"]["code"] = "odd-id"
        wrong_type = load("programs_page2.json")["data"][0]
        wrong_type["type"] = "target"
        wrong_type["attributes"] = {"code": "a-target", "name": "Not a program"}
        good = load("programs_page1.json")["data"][0]
        good["attributes"]["name"] = ["not", "text"]
        page2["data"] += [extra, wrong_type, good]
        page1["meta"]["total_hits"] = page2["meta"]["total_hits"] = 6
        op = self.run_operation(connector, OperationType.DISCOVER, BugcrowdFake(
            [organizations(), get(PROGRAMS, page(1), page1), get(PROGRAMS, page(2), page2)]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual({r.vendor_id: (r.vendor_name, r.attributes) for r in connector.records.all()},
                         {"alpha-web": ("alpha-web", {"PROGRAM_ID": ALPHA, "PROGRAM_CODE": "alpha-web",
                                                      "PROGRAM_NAME": "alpha-web"})})

    def test_discovery_keeps_records_pinned_to_a_target(self):
        """A record saved before upstream 3.6.0 may name a target too; it stays while its program is listed."""
        connector = self.make_bugcrowd()
        pinned = UpstreamRecord.objects.create(connector=connector, vendor_id=PROGRAM, vendor_key_2="alpha.example.com",
                                               vendor_name="Alpha Web (site)", state=RecordState.GOOD,
                                               last_seen=timezone.now() - timezone.timedelta(days=2))
        gone = UpstreamRecord.objects.create(connector=connector, vendor_id="closed-program", vendor_key_2="x",
                                             vendor_name="Closed", state=RecordState.GOOD,
                                             last_seen=timezone.now() - timezone.timedelta(days=2))
        op = self.run_operation(connector, OperationType.DISCOVER, BugcrowdFake([organizations(), *programs()]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        pinned.refresh_from_db()
        gone.refresh_from_db()
        self.assertEqual((pinned.state, gone.state), (RecordState.GOOD, RecordState.MISSING))


class BugcrowdSyncTest(BugcrowdWorldMixin, DojoTestCase):

    maxDiff = None

    def test_sync_imports_the_programs_submissions_across_pages(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        op = self.full_sync(connector)

        found = self.findings(product)
        self.assertEqual(set(found), ALL_UIDS)
        self.assertEqual(op.findings_new, 3)
        self.assertEqual({k: f.severity for k, f in found.items()}, {S1: "Critical", S2: "Medium", S3: "Info"})
        jwt = found[S1]
        self.assertEqual(jwt.title.casefold(), "jwt alg none accepted")
        self.assertEqual((jwt.active, jwt.verified, jwt.static_finding, jwt.dynamic_finding), (True, True, False, True))
        self.assertTrue(jwt.description.startswith("The login endpoint accepts JWTs signed with alg none."))
        self.assertIn("**Severity:** P1", jwt.description)
        self.assertIn("**State:** unresolved", jwt.description)
        self.assertIn("**Target:** alpha.example.com", jwt.description)
        self.assertIn("**VRT:** broken_authentication_and_session_management.authentication_bypass", jwt.description)
        self.assertIn("**Bug URL:** https://alpha.example.com/login", jwt.description)
        self.assertEqual(jwt.mitigation, "Reject unsigned JWTs.")
        self.assertEqual(jwt.references, f"https://tracker.bugcrowd.com/alpha-web/submissions/{S1}")
        self.assertEqual(str(jwt.date), "2026-10-01")
        self.assertEqual((found[S3].active, found[S3].verified), (True, False))  # new: not verified yet
        test = Test.objects.get(engagement__product=product)
        self.assertEqual(test.test_type.name, "Bugcrowd - Connectors Import")
        self.assertEqual(test.deduplication_algorithm, "unique_id_from_tool")

    def test_submission_states_map_as_pro_documents(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        items = []
        for n, state in enumerate([*ALL_STATES, "triaging"], start=1):
            item = first_item(state=state, severity=2, title=f"State {state}")
            item["id"] = f"b0000000-0000-4000-8000-{n:012d}"
            items.append(item)
        duplicate = first_item(state="unresolved", duplicate=True, title="Marked duplicate")
        duplicate["id"] = "b0000000-0000-4000-8000-000000000099"
        op = self.sync_page(connector, sub_page(*items, duplicate))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        found = {f.title.casefold().removeprefix("state "): f for f in self.findings(product).values()}
        # Triaging submissions are never imported (Pro); a duplicate the filter let through is dropped too
        self.assertEqual(set(found), set(ALL_STATES))
        flags = {state: (f.active, f.verified, f.is_mitigated, f.false_p, f.out_of_scope, f.severity)
                 for state, f in found.items()}
        self.assertEqual(flags, {
            "new": (True, False, False, False, False, "High"),
            "triaged": (True, True, False, False, False, "High"),
            "unresolved": (True, True, False, False, False, "High"),
            "resolved": (False, True, True, False, False, "High"),
            "informational": (False, True, False, False, False, "High"),
            "not_applicable": (False, True, False, False, False, "Info"),
            # DefectDojo itself closes a false positive or out-of-scope finding (mitigated, not verified)
            "not_reproducible": (False, False, True, True, False, "High"),
            "out_of_scope": (False, False, True, False, True, "High"),
        })

    def test_submission_states_and_skip_blocked_narrow_the_import(self):
        connector = self.make_bugcrowd(submission_states=["unresolved", "new"], skip_blocked=True)
        product = self.mapped(connector)
        op = self.run_operation(connector, OperationType.SYNC, BugcrowdFake(
            [organizations(), *lookup(), *submissions(**{"filter[blocked_by]": "none"})]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(self.findings(product)), {S1, S3})  # S2 is triaged

    def test_a_record_pinned_to_a_target_syncs_that_target_only(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector, vendor_key_2="alpha.example.com")
        page1 = load("submissions_page1.json")
        page1["meta"]["total_hits"] = 2
        op = self.run_operation(connector, OperationType.SYNC, BugcrowdFake(
            [organizations(), *lookup(),
             get(SUBMISSIONS, submission_params(1, **{"filter[target]": "alpha.example.com"}), page1)]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(self.findings(product)), {S1, S2})

    def test_a_vanished_program_marks_the_record_missing_and_closes_nothing(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        self.full_sync(connector)
        record = connector.records.get()
        similar = load("programs_page1.json")
        similar["data"][0]["attributes"]["code"] = "alpha-web-old"  # contains the code; it is not it
        op = self.run_operation(connector, OperationType.SYNC, BugcrowdFake(
            [organizations(), get(PROGRAMS, page(1), similar), get(PROGRAMS, page(2), "programs_page2.json")]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, [f"{record.display_name}: Bugcrowd has no program with the code alpha-web."])
        self.assertEqual(op.findings_closed, 0)
        record.refresh_from_db()
        self.assertEqual(record.state, RecordState.MISSING)
        self.assertEqual(len(self.findings(product, active=True)), 3)

    def test_no_submissions_imports_nothing_and_succeeds(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        op = self.sync_page(connector, "submissions_empty.json")
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(self.findings(product), {})

    def test_rerun_is_idempotent(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        self.full_sync(connector)
        ids = {k: f.id for k, f in self.findings(product).items()}

        op = self.full_sync(connector)

        self.assertEqual((op.findings_new, op.findings_closed, op.findings_untouched), (0, 0, 3))
        self.assertEqual({k: f.id for k, f in self.findings(product).items()}, ids)
        self.assertEqual(Test.objects.filter(engagement__product=product).count(), 1)

    def test_a_submission_resolved_or_gone_is_mitigated_next_sync(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        self.full_sync(connector)

        page1 = load("submissions_page1.json")
        page1["data"][1]["attributes"]["state"] = "resolved"
        page1["meta"]["total_hits"] = 2  # S3 is no longer listed
        op = self.sync_page(connector, page1)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(self.findings(product, active=True)), {S1})
        closed = self.findings(product, active=False)
        self.assertTrue(closed[S2].is_mitigated)
        self.assertTrue(closed[S3].is_mitigated)

    def test_informational_or_not_applicable_after_import_stays_open_until_deselected(self):
        """
        Owner decision 2026-12-10 ("match Pro"). Pro's table maps Informational and Not Applicable to inactive on
        import (test_submission_states_map_as_pro_documents) and documents that "when a submission moves to a state
        outside the selection, the next sync closes its finding"; it documents nothing for a submission imported open
        that later turns Informational or Not Applicable. Closing goes through the reimport only: the OSS reimporter
        closes a matched finding on mitigated, false positive, out of scope or risk accepted, so such a finding stays
        open (and keeps its severity) until the state is left out of Submission States, when the reimport closes it.
        """
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        self.full_sync(connector)
        page1, page2 = load("submissions_page1.json"), load("submissions_page2.json")
        page1["data"][1]["attributes"]["state"] = "informational"
        page2["data"][0]["attributes"]["state"] = "not_applicable"

        def sync():
            return self.run_operation(connector, OperationType.SYNC, BugcrowdFake(
                [organizations(), *lookup(), get(SUBMISSIONS, submission_params(1), page1),
                 get(SUBMISSIONS, submission_params(2), page2)]))

        op = sync()
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.findings_closed, 0)
        self.assertEqual(set(self.findings(product, active=True)), ALL_UIDS)
        self.assertEqual(self.findings(product)[S3].severity, "Info")  # P5 on the fixture: unchanged either way

        connector.options = {**connector.options, "submission_states": [
            s for s in ALL_STATES if s not in {"informational", "not_applicable"}]}
        connector.save()
        op = sync()
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(self.findings(product, active=True)), {S1})
        closed = self.findings(product, active=False)
        self.assertEqual({k: f.is_mitigated for k, f in closed.items()}, {S2: True, S3: True})

    def test_failed_page_fails_the_record_and_changes_nothing(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        self.full_sync(connector)

        op = self.run_operation(connector, OperationType.SYNC, BugcrowdFake(
            [organizations(), *lookup(), get(SUBMISSIONS, submission_params(1), "submissions_page1.json"),
             get(SUBMISSIONS, submission_params(2), {"errors": [{"detail": "boom"}]}, 500)]))

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(len(op.errors), 1)
        self.assertIn("Bugcrowd answered /submissions with HTTP 500.", op.errors[0])
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(len(self.findings(product, active=True)), 3)

    def test_malformed_json_fails_the_record_and_changes_nothing(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        self.full_sync(connector)

        for bad in (get(SUBMISSIONS, submission_params(1), raw=b"<html>proxy error</html>"),
                    get(SUBMISSIONS, submission_params(1), {"meta": {"total_hits": 1}}),
                    get(SUBMISSIONS, submission_params(1), ["not", "an", "object"])):
            with self.subTest(bad=bad["raw"] or bad["response"]):
                op = self.run_operation(connector, OperationType.SYNC, BugcrowdFake(
                    [organizations(), *lookup(), bad]))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(len(op.errors), 1)
                self.assertEqual(op.findings_closed, 0)
                self.assertEqual(len(self.findings(product, active=True)), 3)
        self.assertIn("Bugcrowd returned an unexpected response from /submissions", op.errors[0])

    def test_auth_error_fails_the_sync_and_the_token_is_never_logged(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        self.full_sync(connector)
        records = []

        class Keep(logging.Handler):
            def emit(self, record):
                records.append(record)

        handler = Keep(level=logging.DEBUG)
        # "dojo" does not propagate to the root logger (settings LOGGING), so both get the handler
        loggers = [logging.getLogger(), logging.getLogger("dojo")]
        for logger in loggers:
            logger.addHandler(handler)
        try:
            op = self.run_operation(connector, OperationType.SYNC, BugcrowdFake(
                [organizations(), *lookup(), get(SUBMISSIONS, submission_params(1), "error_unauthorized.json",
                                                   401)]))
        finally:
            for logger in loggers:
                logger.removeHandler(handler)

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, ["Authentication failed (401)."])
        self.assertTrue(op.summary["auth_refused"])
        self.assertEqual(op.findings_closed, 0)
        self.assertEqual(len(self.findings(product, active=True)), 3)
        logged = "\n".join(logging.Formatter().format(r) for r in records)
        self.assertIn("dojo.pro.connectors.services", {r.name for r in records})  # the failed run was logged
        for secret in (TOKEN, TOKEN.split(":")[1]):
            self.assertNotIn(secret, logged)
            self.assertNotIn(secret, json.dumps([op.errors, op.warnings, op.summary]))

    def test_rate_limit_is_retried_after_retry_after(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        limited = get(SUBMISSIONS, submission_params(2), {"errors": [{"detail": "Too many requests"}]}, 429,
                      {"Retry-After": "0"})
        table = sync_table()
        op = self.run_operation(connector, OperationType.SYNC, BugcrowdFake([*table[:-1], limited, table[-1]]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(self.findings(product)), ALL_UIDS)

    def second_record(self, connector):
        second = UpstreamRecord.objects.create(connector=connector, vendor_id="beta-api", vendor_name="Beta API")
        services.map_record(second, product=Product.objects.create(name="Beta", prod_type=self.prod_type,
                                                                   description="b"))
        # Synced before, so alpha-web (never synced) runs first and beta-api is the one deferred
        UpstreamRecord.objects.filter(pk=second.pk).update(last_synced_at=timezone.now())

    def test_persistent_rate_limit_fails_the_record_and_defers_the_rest(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        self.second_record(connector)
        limited = [get(SUBMISSIONS, submission_params(1), {"errors": [{"detail": "Too many requests"}]}, 429,
                       {"Retry-After": "0"}) for _ in range(3)]
        op = self.run_operation(connector, OperationType.SYNC, BugcrowdFake(
            [organizations(), *lookup(), *limited]))

        self.assertNotEqual(op.status, OperationStatus.SUCCESS)
        self.assertEqual(len(op.errors), 1)
        self.assertIn("Rate limit exceeded", op.errors[0])
        self.assertEqual(op.summary["deferred"], 1)
        self.assertEqual(self.findings(product), {})

    def test_unusable_retry_after_defers_without_retrying(self):
        connector = self.make_bugcrowd()
        self.mapped(connector)
        self.second_record(connector)
        for value in ("NaN", "inf", "-1", "61", "Wed, 21 Oct 2026 07:28:00 GMT", None):
            with self.subTest(retry_after=value):
                fake = BugcrowdFake([organizations(), *lookup(),
                                     get(SUBMISSIONS, submission_params(1), {"errors": [{"detail": "slow down"}]}, 429,
                                         {"Retry-After": value} if value else None)])
                op = self.run_operation(connector, OperationType.SYNC, fake)
                self.assertEqual(len(fake.made), len(fake.expected))  # the 429 was not retried
                self.assertEqual(len(op.errors), 1)
                self.assertIn("Rate limit exceeded", op.errors[0])
                self.assertEqual(op.summary["deferred"], 1)

    def test_more_submissions_than_the_cap_fails_with_a_message(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        self.full_sync(connector)
        cases = {"total": sub_page(first_item(), total=10001)}
        with patch("dojo.pro.connectors.fetchers.bugcrowd.MAX_SUBMISSIONS", 1):
            items = load("submissions_page1.json")["data"]
            cases_capped = {"lying total": sub_page(*items, total=1)}
            for name, data in cases_capped.items():
                with self.subTest(name):
                    op = self.sync_page(connector, data)
                    self.assertEqual(op.status, OperationStatus.FAILED)
                    self.assertIn("submissions for Alpha Web; the connector imports at most 1.", op.errors[0])
                    self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        for name, data in cases.items():
            with self.subTest(name):
                op = self.sync_page(connector, data)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertIn("Bugcrowd reports 10001 submissions for Alpha Web; the connector imports at most 10,000",
                              op.errors[0])
                self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(set(self.findings(product, active=True)), ALL_UIDS)

    def test_minimum_severity_drops_lower_findings(self):
        connector = self.make_bugcrowd(minimum_severity="Medium")
        product = self.mapped(connector)
        self.full_sync(connector)
        self.assertEqual(set(self.findings(product)), {S1, S2})


class BugcrowdUntrustedDataTest(BugcrowdWorldMixin, DojoTestCase):

    """The SonarQube and Black Duck reviews' hardening, from the start: vendor JSON never crashes or closes by mistake."""

    def synced(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        self.full_sync(connector)
        return connector, product

    def assert_nothing_changed(self, op, product):
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(set(self.findings(product, active=True)), ALL_UIDS)

    def test_hostile_fields_are_cleaned_and_the_finding_imported(self):
        connector, product = self.synced()
        hostile = first_item(title="evil\x00 " + "t" * 600, description=["not", "text"], severity=True,
                             remediation_advice={"a": 1}, submitted_at="2026-10-01" + "x" * 100,
                             bug_url="https://x.example.com/\x00" + "u" * 3000, vrt_id=7, state="unresolved")
        hostile["id"] = "c0000000-0000-4000-8000-000000000001"
        huge = first_item(severity=10**400, title="Huge severity", submitted_at=12)
        huge["id"] = "c0000000-0000-4000-8000-000000000002"
        rest = load("submissions_page1.json")["data"]
        op = self.sync_page(connector, sub_page(hostile, huge, *rest, load("submissions_page2.json")["data"][0],
                                                included=load("submissions_page1.json")["included"]
                                                + load("submissions_page2.json")["included"]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        found = self.findings(product, active=True)
        self.assertEqual(set(found), {*ALL_UIDS, hostile["id"], huge["id"]})
        finding = found[hostile["id"]]
        self.assertEqual(len(finding.title), 511)
        self.assertNotIn("\x00", finding.title + finding.description + (finding.mitigation or ""))
        self.assertEqual(finding.severity, "Info")  # a bool is not a Bugcrowd priority
        self.assertNotIn("['not', 'text']", finding.description)
        self.assertNotIn("{'a': 1}", finding.mitigation or "")
        self.assertNotIn("**VRT:**", finding.description)
        self.assertLessEqual(len(finding.description), 12_000)
        self.assertEqual(found[huge["id"]].severity, "Info")
        self.assertEqual(found[huge["id"]].date, timezone.now().date())  # no date read from a non-string

    def test_unusable_submission_id_fails_the_record_before_the_import(self):
        connector, product = self.synced()
        cases = {}
        for name, value in (("blank", "  "), ("number", 7), ("missing", None), ("traversal", "../../users"),
                            ("too long", "a" * 65), ("pipe", "a|b")):
            item = first_item()
            item["id"] = value
            cases[name] = item
        not_submission = first_item()
        not_submission["type"] = "comment"
        cases["not a submission"] = not_submission
        no_attributes = first_item()
        no_attributes["attributes"] = ["x"]
        cases["attributes not an object"] = no_attributes
        for name, item in cases.items():
            with self.subTest(name):
                op = self.sync_page(connector, sub_page(item))
                self.assert_nothing_changed(op, product)
                self.assertIn("Bugcrowd returned a submission without a usable ID", op.errors[0])

    def test_unknown_state_fails_the_record_before_the_import(self):
        connector, product = self.synced()
        for state in ("archived", None, ["new"]):
            with self.subTest(state=state):
                op = self.sync_page(connector, sub_page(first_item(state=state)))
                self.assert_nothing_changed(op, product)
                self.assertIn("Bugcrowd returned a submission in a state the connector does not know", op.errors[0])

    def test_untrustworthy_paging_fails_the_record_and_closes_nothing(self):
        connector, product = self.synced()
        cases = {
            "negative total": [get(SUBMISSIONS, submission_params(1), sub_page(total=-1))],
            "boolean total": [get(SUBMISSIONS, submission_params(1), sub_page(total=True))],
            "no total": [get(SUBMISSIONS, submission_params(1), {"data": [first_item()], "meta": {}})],
            "empty page before the total": [get(SUBMISSIONS, submission_params(1), "submissions_page1.json"),
                                            get(SUBMISSIONS, submission_params(2), sub_page(total=3))],
            "non-object item": [get(SUBMISSIONS, submission_params(1), sub_page(first_item(), "x", total=2))],
            "data not a list": [get(SUBMISSIONS, submission_params(1), {"data": {"a": first_item()},
                                                                        "meta": {"total_hits": 1}})],
            "included not a list": [get(SUBMISSIONS, submission_params(1), sub_page(first_item(), included={"a": 1}))],
            "non-object included": [get(SUBMISSIONS, submission_params(1), sub_page(first_item(), included=["x"]))],
        }
        for name, table in cases.items():
            with self.subTest(name):
                op = self.run_operation(connector, OperationType.SYNC, BugcrowdFake(
                    [organizations(), *lookup(), *table]))
                self.assert_nothing_changed(op, product)
                self.assertIn("Bugcrowd returned an unexpected response from /submissions", op.errors[0])

    def test_a_submission_of_another_program_or_target_fails_the_record(self):
        connector, product = self.synced()
        other = first_item()
        other["relationships"]["program"]["data"]["id"] = "fd3d5a81-0000-4000-8000-0000000000b2"
        missing = first_item()
        del missing["relationships"]["program"]
        null = first_item()
        null["relationships"]["program"]["data"] = None
        wrong_type = first_item()
        wrong_type["relationships"]["program"]["data"]["type"] = "target"
        no_relationships = first_item()
        no_relationships["relationships"] = None
        for name, item in (("another program", other), ("missing", missing), ("null", null),
                           ("wrong type", wrong_type), ("no relationships", no_relationships)):
            with self.subTest(name):
                op = self.sync_page(connector, sub_page(item))
                self.assert_nothing_changed(op, product)
                self.assertIn("Bugcrowd returned a submission of another program", op.errors[0])

        # A record pinned to a target: every submission must name that target, resolved through "included"
        pinned = UpstreamRecord.objects.get(connector=connector)
        UpstreamRecord.objects.filter(pk=pinned.pk).update(vendor_key_2="alpha.example.com")
        target = {"filter[target]": "alpha.example.com"}
        other_target = load("submissions_page2.json")["data"][0]  # api.alpha.example.com
        no_target = first_item()
        no_target["relationships"]["target"]["data"] = None
        unresolved = first_item()
        unresolved["relationships"]["target"]["data"]["id"] = "7e0f1a2b-0000-4000-8000-0000000000ff"
        for name, data in (("another target", sub_page(other_target, included=load("submissions_page2.json")[
                "included"])), ("no target", sub_page(no_target)), ("not in included", sub_page(unresolved))):
            with self.subTest(name):
                op = self.sync_page(connector, data, **target)
                self.assert_nothing_changed(op, product)
                self.assertIn("Bugcrowd returned a submission of another target", op.errors[0])

    def test_requests_stay_on_the_server_and_links_are_never_followed(self):
        connector, _product = self.synced()
        page1 = load("submissions_page1.json")
        page1["links"]["next"] = "https://evil.example.net/submissions?page[offset]=2"
        programs1 = load("programs_page1.json")
        programs1["links"]["next"] = "//evil.example.net/programs"
        fake = BugcrowdFake([organizations(), get(PROGRAMS, page(1), programs1),
                             get(SUBMISSIONS, submission_params(1), page1),
                             get(SUBMISSIONS, submission_params(2), "submissions_page2.json")])
        op = self.run_operation(connector, OperationType.SYNC, fake)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertTrue(all(c["url"].startswith(f"{API}/") for _i, c in fake.made))

    def test_an_odd_program_id_fails_the_record(self):
        connector, product = self.synced()
        odd = load("programs_page1.json")
        odd["data"][0]["id"] = "a/b"
        op = self.run_operation(connector, OperationType.SYNC, BugcrowdFake(
            [organizations(), get(PROGRAMS, page(1), odd)]))
        self.assert_nothing_changed(op, product)
        self.assertIn("Bugcrowd returned an unexpected response from /programs", op.errors[0])


class BugcrowdConfigurationTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SeededBehaviourSettingsMixin,
                                BugcrowdWorldMixin, DojoTestCase):

    def form(self, **overrides):
        data = {"secret": TOKEN, "location": f"{API}/", "label": "Bugcrowd", "minimum_severity": "Info",
                "enabled": "on", "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM", "submission_states": list(ALL_STATES), **overrides}
        return {k: v for k, v in data.items() if v is not None}

    def test_catalog_offers_bugcrowd_as_pro_does(self):
        self.client.force_login(self.admin)
        new_url = reverse("pro_connectors_upstream_new", kwargs={"key": "bugcrowd"})
        listing = self.client.get(reverse("pro_connectors_upstream"))
        new = self.client.get(new_url)

        self.assertEqual((listing.status_code, new.status_code), (200, 200))
        entry = next(s for s in catalog() if s.key == "bugcrowd")
        self.assertTrue(entry.available)
        self.assertEqual(entry.display_name, "Bugcrowd")
        self.assertContains(listing, new_url)
        form = new.context["form"]
        # Pro: Location https://api.bugcrowd.com, all Submission States selected, Skip Blocked Submissions off
        self.assertEqual(form["location"].value(), API)
        self.assertEqual(list(form["submission_states"].value()), ALL_STATES)
        self.assertFalse(form["skip_blocked"].value())
        form = UpstreamConnectorForm(self.form(), spec=get_spec("bugcrowd"), user=self.admin)
        self.assertTrue(form.is_valid(), form.errors)
        self.assertFalse(UpstreamConnectorForm(self.form(submission_states=[]), spec=get_spec("bugcrowd"),
                                               user=self.admin).is_valid())

    def test_location_is_normalised_and_must_be_a_plain_https_url(self):
        spec = get_spec("bugcrowd")
        for given, stored in ((f"{API}/", API), (f" {API}// ", API), ("HTTPS://api.bugcrowd.com", API),
                              ("https://bc-proxy.example.com:8443/bugcrowd/", "https://bc-proxy.example.com:8443/bugcrowd")):
            with self.subTest(given=given):
                form = UpstreamConnectorForm(self.form(location=given), spec=spec, user=self.admin)
                self.assertTrue(form.is_valid(), form.errors)
                self.assertEqual(form.cleaned_data["location"], stored)
        for location in ("http://api.bugcrowd.com", "https://api.bugcrowd.com:99999", "https://api.bugcrowd.com:0",
                         "https://api.bug crowd.com", "https://api.bugcrowd.com/a\tb", "https://api.bugcrowd.com/a\x7fb",
                         "https://user:pw@api.bugcrowd.com", "https://api.bugcrowd.com/?x=1",
                         "https://api.bugcrowd.com\\x"):
            with self.subTest(location=location):
                form = UpstreamConnectorForm(self.form(location=location), spec=spec, user=self.admin)
                self.assertFalse(form.is_valid())
                self.assertIn("location", form.errors)

    def test_token_must_be_username_colon_password_in_visible_ascii(self):
        spec = get_spec("bugcrowd")
        for token in ("no-colon-token", ":password-only", "username-only:", "user name:pw", "user:passé"):
            with self.subTest(token=token):
                form = UpstreamConnectorForm(self.form(secret=token), spec=spec, user=self.admin)
                self.assertFalse(form.is_valid())
                self.assertIn("secret", form.errors)

    def test_secret_is_write_only(self):
        connector = self.make_bugcrowd()
        self.assertNotIn(TOKEN, connector.secret)
        self.client.force_login(self.admin)
        edit_url = reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})
        for url in (edit_url, reverse("pro_connectors_upstream"),
                    reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id})):
            page_ = self.client.get(url)
            self.assertEqual(page_.status_code, 200)
            self.assertNotContains(page_, TOKEN.split(":")[1])
            self.assertNotContains(page_, connector.secret)
        stored = connector.secret
        self.client.post(edit_url, self.form(secret="", label="Renamed"))
        connector.refresh_from_db()
        self.assertEqual((connector.label, connector.secret), ("Renamed", stored))

    def test_bugcrowd_tokens_are_redacted(self):
        from dojo.pro.diagnostics.services import redact_text  # noqa: PLC0415 -- local to the test

        password = TOKEN.split(":")[1]
        for text in (f"Bugcrowd said {TOKEN} was refused", f"Authorization: Token {TOKEN}", f"Token {TOKEN}",
                     f"header Token {TOKEN} sent"):
            with self.subTest(text=text[:20]):
                redacted, changed = redact_text(text)
                self.assertTrue(changed)
                self.assertNotIn(password, redacted)
                self.assertNotIn(password[:20], redacted)

    def test_permissions_rbac_off_and_on(self):
        for rbac in (False, True):
            with self.subTest(rbac=rbac), override_settings(PRO_RBAC_ENABLED=rbac):
                if rbac:
                    if not shadow.is_installed():
                        shadow.install()
                        self.addCleanup(shadow.uninstall)
                    mark_switched_over()
                connector = self.make_bugcrowd(label=f"Bugcrowd rbac={rbac}")
                product = self.mapped(connector, name=f"Alpha rbac={rbac}")
                before = (UpstreamConnector.objects.count(), UpstreamOperation.objects.count())
                data = self.form(label=f"sneaky {rbac}")
                for user in (self.reader, self.outsider):
                    self.client.force_login(user)
                    for url in (reverse("pro_connectors_upstream_new", kwargs={"key": "bugcrowd"}),
                                reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})):
                        assert_denied(self, self.client.get(url))
                        assert_denied(self, self.client.post(url, data))
                    for operation in ("sync", "discover"):
                        assert_denied(self, self.client.post(reverse(
                            "pro_connectors_upstream_run", kwargs={"cid": connector.id, "operation": operation})))
                self.assertEqual((UpstreamConnector.objects.count(), UpstreamOperation.objects.count()), before)
                connector.refresh_from_db()
                self.assertEqual(connector.label, f"Bugcrowd rbac={rbac}")
                self.client.force_login(self.admin)
                self.assertEqual(self.client.get(reverse("pro_connectors_upstream_new",
                                                         kwargs={"key": "bugcrowd"})).status_code, 200)
                # A run attributed to a user who may not import into the asset contacts nobody and imports nothing
                fake = BugcrowdFake([])
                op = self.run_operation(connector, OperationType.SYNC, fake, user=self.outsider)
                self.assertEqual(op.errors, [(f"Alpha rbac={rbac}: pro-outsider is not allowed to import findings into "
                                              f"Alpha rbac={rbac}.")])
                self.assertEqual(fake.made, [])
                self.assertEqual(self.findings(product), {})

    def test_page_query_counts_do_not_grow_with_connectors_or_records(self):
        self.client.force_login(self.admin)
        first = self.make_bugcrowd(label="one")
        self.mapped(first)
        UpstreamRecord.objects.create(connector=first, vendor_id="extra", vendor_name="Extra")  # an unmapped one too
        urls = (reverse("pro_connectors_upstream"),
                reverse("pro_connectors_upstream_records", kwargs={"cid": first.id}))

        def count():
            result = []
            for url in urls:
                with CaptureQueriesContext(connection) as ctx:
                    self.assertEqual(self.client.get(url).status_code, 200)
                result.append(len(ctx.captured_queries))
            return result

        count()  # warm the per-process caches
        baseline = count()
        for n in range(3):
            other = self.make_bugcrowd(label=f"more {n}")
            self.mapped(other, name=f"More {n}")
            UpstreamRecord.objects.create(connector=first, vendor_id=f"extra-{n}", vendor_name=f"Extra {n}")
        self.assertEqual(count(), baseline)


class BugcrowdEgressTest(BugcrowdWorldMixin, DojoTestCase):

    real_egress = True

    def test_blocked_host_is_refused_by_the_egress_policy(self):
        connector = self.make_bugcrowd(location="https://10.0.0.5")
        for operation in (OperationType.DISCOVER, OperationType.SYNC):
            with self.subTest(operation=operation):
                if operation == OperationType.SYNC:
                    self.mapped(connector)
                fake = BugcrowdFake([])
                op = self.run_operation(connector, operation, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertTrue(op.errors[0].startswith("The location was refused:"), op.errors)
                self.assertEqual(fake.made, [])


class RetiredBugcrowdConnectorTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SeededBehaviourSettingsMixin,
                                   BugcrowdWorldMixin, DojoTestCase):

    """A Bugcrowd connector saved before upstream 3.6.0, as pro_connectors 0015 left it (no options, OSS scan type)."""

    def setUp(self):
        super().setUp()
        self.connector = UpstreamConnector.objects.create(
            connector_key="bugcrowd", label="Legacy Bugcrowd", location=API, created_by=self.admin,
            secret=dojo_crypto_encrypt(TOKEN), options={})
        self.product = Product.objects.create(name="Alpha Web", prod_type=self.prod_type, description="a")
        self.engagement = Engagement.objects.create(
            name="Bugcrowd Connector - Legacy Bugcrowd", product=self.product, target_start=timezone.now(),
            target_end=timezone.now())
        old_type, _ = Test_Type.objects.get_or_create(name="Bugcrowd API Import")
        self.old_test = Test.objects.create(engagement=self.engagement, test_type=old_type,
                                            scan_type="Bugcrowd API Import", title="alpha-web",
                                            target_start=timezone.now(), target_end=timezone.now())
        self.record = UpstreamRecord.objects.create(
            connector=self.connector, vendor_id=PROGRAM, vendor_name="alpha-web", state=RecordState.GOOD,
            product=self.product, engagement=self.engagement, mapped_at=timezone.now())
        UpstreamRecordTest.objects.create(record=self.record, subtype="default", test=self.old_test,
                                          imported_at=timezone.now())
        # As the removed OSS importer wrote them: unique_id_from_tool was the submission ID, as now. The title has
        # changed on Bugcrowd since, so only the ID can match it
        self.kept = self.old_finding(S1, "JWT alg none (old title)", "Critical")
        self.gone = self.old_finding("a4201d47-0000-4000-8000-0000000000ff", "Old open redirect", "Low")

    def old_finding(self, uid, title, severity):
        finding = Finding(test=self.old_test, title=title, severity=severity, unique_id_from_tool=uid,
                          reporter=self.admin, active=True, verified=True, description="d", dynamic_finding=True,
                          static_finding=False)
        finding.save(dedupe_option=False)
        return finding

    def edit_data(self, **overrides):
        return {"location": API, "label": "Legacy Bugcrowd", "minimum_severity": "Info", "enabled": "on",
                "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM", **overrides}

    def test_sync_is_refused_until_the_submission_states_are_chosen(self):
        fake = BugcrowdFake([])
        op = self.run_operation(self.connector, OperationType.SYNC, fake)
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, [("alpha-web [Bugcrowd]: Choose the Submission States on the connector's edit page "
                                      "before it can sync.")])
        self.assertEqual(fake.made, [])
        self.assertEqual(Finding.objects.filter(test=self.old_test, active=True).count(), 2)

    def test_edit_form_asks_for_the_states_and_saves_without_the_secret(self):
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_edit", kwargs={"cid": self.connector.id})
        page_ = self.client.get(url)

        self.assertEqual(page_.status_code, 200)
        self.assertEqual(page_.context["form"]["location"].value(), API)
        self.assertIn(page_.context["form"]["submission_states"].value(), (None, [], ""))  # asked, never assumed
        self.assertNotContains(page_, TOKEN.split(":")[1])
        stored = self.connector.secret
        refused = self.client.post(url, self.edit_data())
        self.assertEqual(refused.status_code, 200)
        self.assertIn("submission_states", refused.context["form"].errors)
        saved = self.client.post(url, self.edit_data(submission_states=list(ALL_STATES)))
        self.assertEqual(saved.status_code, 302)
        self.connector.refresh_from_db()
        self.assertEqual((self.connector.secret, self.connector.options["submission_states"]), (stored, ALL_STATES))

    def test_first_native_sync_continues_the_existing_test(self):
        self.connector.options = {"submission_states": list(ALL_STATES)}
        self.connector.save()
        op = self.run_operation(self.connector, OperationType.SYNC, BugcrowdFake(sync_table()))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(Test.objects.filter(engagement__product=self.product).count(), 1)
        self.assertEqual(UpstreamRecordTest.objects.get(record=self.record).test_id, self.old_test.id)
        self.kept.refresh_from_db()
        self.gone.refresh_from_db()
        # The old scan type matches by unique_id_from_tool, the submission ID both importers set
        self.assertTrue(self.kept.active)
        self.assertFalse(self.gone.active)
        self.assertTrue(self.gone.is_mitigated)
        self.assertEqual(op.findings_new, 2)
        self.assertEqual(Finding.objects.filter(test=self.old_test, active=True).count(), 3)

    def test_moving_the_location_to_another_host_needs_the_secret_again(self):
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_edit", kwargs={"cid": self.connector.id})
        UpstreamConnector.objects.filter(pk=self.connector.pk).update(location="")  # 0015 copied a blank URL
        data = self.edit_data(location="https://bc-proxy.example.com", submission_states=list(ALL_STATES))
        refused = self.client.post(url, data)
        self.assertEqual(refused.status_code, 200)
        self.assertEqual(refused.context["form"].errors["secret"],
                         ["Enter the secret again to send it to a different location host."])
        self.connector.refresh_from_db()
        self.assertEqual(self.connector.location, "")
        self.client.post(url, {**data, "secret": TOKEN.replace("exampleusr", "otheruser1")})
        self.connector.refresh_from_db()
        self.assertEqual(self.connector.location, "https://bc-proxy.example.com")


class SyncOrderTest(BugcrowdWorldMixin, DojoTestCase):

    """Records never synced (or synced at the same moment) run in a stable order: oldest record first."""

    def test_records_with_the_same_last_sync_run_in_id_order(self):
        connector = self.make_bugcrowd()
        alpha = self.mapped(connector)
        beta_record = UpstreamRecord.objects.create(connector=connector, vendor_id="beta-api", vendor_name="Beta API")
        services.map_record(beta_record, product=Product.objects.create(name="Beta", prod_type=self.prod_type,
                                                                        description="b"))
        alpha_record = UpstreamRecord.objects.get(connector=connector, vendor_id=PROGRAM)
        self.assertLess(alpha_record.id, beta_record.id)
        # Rewriting the older row moves it behind the newer one in the table, so an unordered tie lists beta first
        UpstreamRecord.objects.filter(pk=alpha_record.pk).update(vendor_name="Alpha Web", last_synced_at=None)
        empty = {"data": [], "included": [], "meta": {"total_hits": 0}}
        fake = BugcrowdFake([organizations(), *lookup(), *lookup(),
                             get(SUBMISSIONS, submission_params(1), empty),
                             get(SUBMISSIONS, {**submission_params(1), "filter[program]": "beta-api"}, empty)])
        op = self.run_operation(connector, OperationType.SYNC, fake)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        programs = [c["params"]["filter[program]"][0] for _i, c in fake.made if c["url"] == SUBMISSIONS]
        self.assertEqual(programs, ["alpha-web", "beta-api"])
        self.assertEqual(self.findings(alpha), {})


SYMBOL_TOKEN = "alice:Pw.d+/=!@x:Yq7#Zr$Tm%Kv"  # placeholders: every visible-ASCII kind token_ok accepts, a second ":"
SHORT_TOKEN = "al:Zq9!"
ECHO = "Authorization: Token "


def boundary_body(token):
    """An error body whose 200-character cut falls inside the echoed password."""
    head = ECHO + token.split(":", 1)[0] + ":"
    return ("e" * (200 - len(head) - 6) + head + token.split(":", 1)[1]).encode()


class BugcrowdSecretLeakTest(BugcrowdWorldMixin, DojoTestCase):

    """Review fix (2026-12-09): no part of the token's password leaves the fetcher, whatever the server echoes."""

    def leaked(self, connector, token, table):
        UpstreamConnector.objects.filter(pk=connector.pk).update(secret=dojo_crypto_encrypt(token))
        connector.refresh_from_db()
        records = []

        class Keep(logging.Handler):
            def emit(self, record):
                records.append(record)

        handler = Keep(level=logging.DEBUG)
        loggers = [logging.getLogger(), logging.getLogger("dojo")]
        for logger in loggers:
            logger.addHandler(handler)
        events_before = set(DiagnosticEvent.objects.values_list("id", flat=True))
        try:
            op = self.run_operation(connector, OperationType.SYNC, BugcrowdFake(table, token=token))
        finally:
            for logger in loggers:
                logger.removeHandler(handler)
        self.assertEqual(op.status, OperationStatus.FAILED)
        events = DiagnosticEvent.objects.exclude(id__in=events_before)
        self.assertTrue(events.exists())
        texts = [json.dumps([op.errors, op.warnings, op.summary]), *(logging.Formatter().format(r) for r in records)]
        texts += [json.dumps([e.summary, e.detail_message, e.detail]) for e in events]
        return op, "\n".join(texts)

    def test_error_bodies_never_carry_the_password(self):
        connector = self.make_bugcrowd()
        self.mapped(connector)
        for token in (SYMBOL_TOKEN, SHORT_TOKEN):
            password = token.split(":", 1)[1]
            cases = {
                "400 echo cut at 200": [organizations(), *lookup(),
                                        get(SUBMISSIONS, submission_params(1), status=400, raw=boundary_body(token))],
                "500 full echo": [organizations(), *lookup(),
                                  get(SUBMISSIONS, submission_params(1), status=500,
                                      raw=f"{ECHO}{token} was refused".encode())],
                "500 bare password": [organizations(), *lookup(),
                                      get(SUBMISSIONS, submission_params(1), {"errors": [{"detail": password}]}, 500)],
                "proof 400 echo": [get(ORGANIZATIONS, page(1), status=400, raw=boundary_body(token))],
            }
            for name, table in cases.items():
                with self.subTest(name, token=token[:4]):
                    op, text = self.leaked(connector, token, table)
                    self.assertNotIn(password[:4], text)
                    self.assertNotIn(password[-4:], text)
                    self.assertRegex(op.errors[0], r"Bugcrowd answered /(submissions|organizations) with HTTP (400|500)\.")

    def test_token_after_the_token_keyword_is_redacted_whatever_its_characters(self):
        for token in (SYMBOL_TOKEN, SHORT_TOKEN, "alice:Pw.d+/"):
            password = token.split(":", 1)[1]
            for text in (f"{ECHO}{token}", f"token {token} refused", f'"Authorization": "Token {token}"'):
                with self.subTest(text=text):
                    redacted, changed = redact_text(text)
                    self.assertTrue(changed)
                    self.assertNotIn(password, redacted)

    def test_hashes_and_commit_ids_are_not_redacted(self):
        for text in ("sha256:" + "0123456789abcdef" * 4, "sha512:" + "0123456789abcdef" * 8,
                     "commit:" + "0123456789abcdef0123456789abcdef01234567", "SHA256:" + "0123456789ABCDEF" * 4):
            with self.subTest(text=text[:10]):
                self.assertEqual(redact_text(text), (text, False))


class BugcrowdReviewFollowupsTest(BugcrowdWorldMixin, DojoTestCase):

    """Review (2026-12-09), non-blocking items."""

    def test_a_rate_limited_403_on_the_proof_defers_instead_of_refusing_the_token(self):
        connector = self.make_bugcrowd()
        op = self.run_operation(connector, OperationType.DISCOVER, BugcrowdFake([
            get(ORGANIZATIONS, page(1), {"errors": [{"detail": "slow down"}]}, 403,
                {"X-RateLimit-Remaining": "0", "Retry-After": "120"})]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertNotIn(TOKEN_REFUSED, op.errors)
        self.assertIn("Rate limit exceeded", op.errors[0])
        self.assertFalse(op.summary.get("auth_refused"))

    def test_a_later_page_that_shrinks_the_total_fails_the_record(self):
        connector = self.make_bugcrowd()
        product = self.mapped(connector)
        self.full_sync(connector)
        first = load("submissions_page1.json")
        first["meta"]["total_hits"] = 5  # 2 items read, 3 more announced
        third = load("submissions_page2.json")
        cases = {
            "empty page, total now 0": {"data": [], "included": [], "meta": {"total_hits": 0}},
            "total below what was read": {**third, "meta": {"total_hits": 1}},
            "empty page at the offset reached": {"data": [], "included": [], "meta": {"total_hits": 2}},
        }
        for name, second in cases.items():
            with self.subTest(name):
                op = self.run_operation(connector, OperationType.SYNC, BugcrowdFake(
                    [organizations(), *lookup(), get(SUBMISSIONS, submission_params(1), first),
                     get(SUBMISSIONS, submission_params(2), second)]))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
                self.assertEqual(set(self.findings(product, active=True)), ALL_UIDS)
                self.assertIn("Bugcrowd returned an unexpected response from /submissions", op.errors[0])

    def test_a_record_without_a_program_code_is_gone_without_a_request(self):
        connector = self.make_bugcrowd()
        record = UpstreamRecord.objects.create(connector=connector, vendor_id="   ", vendor_name="Blank",
                                               state=RecordState.GOOD)
        services.map_record(record, product=Product.objects.create(name="Blank", prod_type=self.prod_type,
                                                                   description="b"))
        fake = BugcrowdFake([])
        op = self.run_operation(connector, OperationType.SYNC, fake)
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(fake.made, [])
        self.assertIn("The record has no Bugcrowd program code.", op.errors[0])
        record.refresh_from_db()
        self.assertEqual(record.state, RecordState.MISSING)
