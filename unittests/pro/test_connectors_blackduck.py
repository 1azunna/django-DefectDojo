"""
Tests for the native Black Duck connector (owner decision 2026-12-08, part 2: rebuilt after upstream 3.6.0 removed the
OSS BlackDuck API importer it used to pull through).

The API responses are doc-derived (built from the response shape of the removed OSS importer's fixture and Black Duck's
open-source REST client), not recorded; see unittests/scans/pro/blackduck/README.md. HTTP is faked only at
requests.Session.request, as a table of expected requests: each request's method, URL, query parameters,
Authorization and Accept headers, body and redirect flag are checked, and a request not in the table is recorded (and
answered 599) rather than raised, because the runner swallows exceptions. Every test lists at page size 2, so the
two-page component fixture (totalCount 3) needs the reported total.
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
from dojo.pro.rbac import shadow
from dojo.utils import dojo_crypto_encrypt
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin, SeededBehaviourSettingsMixin
from unittests.pro.rbac_world import mark_switched_over
from unittests.pro.test_connectors_upstream import SSRF_CHECK, ConnectorWorldMixin, assert_denied

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "scans" / "pro" / "blackduck"
SERVER = "https://blackduck.example.com"
API = f"{SERVER}/api"
# Placeholders, not credentials: a Black Duck API token is the base64 of two UUIDs joined by ":"
TOKEN = "MDAwMDAwMDAtMDAwMC0wMDAwLTAwMDAtMDAwMDAwMDAwMDAwOjExMTExMTExLTExMTEtMTExMS0xMTExLTExMTExMTExMTExMQ=="
BEARER = "bd-bearer-mock-0000000000000000000000000000000000000000"
PROJECT = "Alpha Service"
ALPHA = "0f5e5b0c-0000-4000-8000-00000000a001"
RELEASED = "7a1c2d3e-0000-4000-8000-0000000000e2"  # version "1.0", phase RELEASED
MAIN = "7a1c2d3e-0000-4000-8000-0000000000e1"  # version "main", phase DEVELOPMENT, listed first
TOKENS = f"{API}/tokens/authenticate"
PROJECTS = f"{API}/projects"
VERSIONS = f"{PROJECTS}/{ALPHA}/versions"
BOM_TYPE = "application/vnd.blackducksoftware.bill-of-materials-6+json"
CODE_SERVER = ("BDSA-2021-2909|c432e751-ad85-4daa-8f4d-56043d6f8727/f3b270e0-29b2-4923-8e75-83fe4dee30fd|"
               "code-server/3.3.0-rc.27")
LODASH = "CVE-2021-23337|1b7e0c84-0000-4000-8000-000000000101/2c8f1d95-0000-4000-8000-000000000102|lodash/4.17.20"
VSCODE = ("BDSA-2021-2909|3d9a2ea6-0000-4000-8000-000000000201/4eab3fb7-0000-4000-8000-000000000202|"
          "vscode/1.60.0")
ALL_UIDS = {CODE_SERVER, LODASH, VSCODE}


def bom_url(version=RELEASED):
    return f"{VERSIONS}/{version}/vulnerable-bom-components"


def load(name):
    with (FIXTURES_DIR / name).open(encoding="utf-8") as f:
        return json.load(f)


def response(data=None, status=200, headers=None, raw=None):
    resp = requests.Response()
    resp.status_code = status
    resp.headers["Content-Type"] = "application/json" if raw is None else "text/html"
    resp.headers.update(headers or {})
    resp._content = raw if raw is not None else json.dumps(data).encode("utf-8")
    return resp


def _params(params) -> dict:
    return {k: [str(x) for x in v] if isinstance(v, (list, tuple)) else [str(v)] for k, v in (params or {}).items()}


class BlackDuckFake:

    """A table of expected requests, each answered once in order of match."""

    def __init__(self, expected, token=TOKEN, bearer=BEARER):
        self.expected = list(expected)
        self.token = token
        self.bearer = bearer
        self.made = []
        self.unexpected = []

    def __call__(self, session, method, url, **kwargs):
        headers = kwargs.get("headers") or {}
        call = {"method": method.upper(), "url": url, "params": _params(kwargs.get("params")),
                "auth": headers.get("Authorization"), "accept": headers.get("Accept"), "json": kwargs.get("json"),
                "data": kwargs.get("data"), "allow_redirects": kwargs.get("allow_redirects")}
        used = {i for i, _c in self.made}
        for idx, entry in enumerate(self.expected):
            if idx in used:
                continue
            method_ = entry.get("method", "GET")
            auth = f"token {self.token}" if url == TOKENS else f"Bearer {self.bearer}"
            accept = BOM_TYPE if url.endswith("/vulnerable-bom-components") else "application/json"
            if ((entry["url"], _params(entry.get("params"))) == (call["url"], call["params"])
                    and call["method"] == method_ and call["auth"] == auth and call["accept"] == accept
                    and call["json"] is None and call["data"] is None and call["allow_redirects"] is False):
                self.made.append((idx, call))
                return response(entry.get("response"), entry.get("status", 200), entry.get("headers"),
                                entry.get("raw"))
        self.unexpected.append(call)
        return response({"errorMessage": "unexpected request"}, 599)

    def assert_complete(self, test):
        test.assertEqual(self.unexpected, [])
        test.assertEqual(sorted(i for i, _c in self.made), list(range(len(self.expected))))


def get(url, params=None, data=None, status=200, headers=None, raw=None, method="GET"):
    return {"url": url, "params": params, "response": load(data) if isinstance(data, str) else data,
            "status": status, "headers": headers, "raw": raw, "method": method}


def page(n):
    return {"limit": 2, "offset": (n - 1) * 2}


def authenticate(data="tokens_authenticate.json", status=200):
    return get(TOKENS, None, data, status, method="POST")


def projects():
    return [get(PROJECTS, page(1), "projects_page1.json"), get(PROJECTS, page(2), "projects_page2.json")]


def lookup(name=PROJECT, data="projects_search_alpha.json"):
    return get(PROJECTS, {"q": f"name:{name}", **page(1)}, data)


def versions(data="versions.json"):
    data = load(data)
    if len(data["items"]) <= 2:
        return [get(VERSIONS, page(1), data)]
    return [get(VERSIONS, page(1), {**data, "items": data["items"][:2]}),
            get(VERSIONS, page(2), {**data, "items": data["items"][2:]})]


def bom(page1="vulnerable_bom_page1.json", page2="vulnerable_bom_page2.json", version=RELEASED):
    return [get(bom_url(version), page(1), page1), get(bom_url(version), page(2), page2)]


def sync_table(**bom_kwargs):
    """A sync of the Alpha record: exchange the token, find the project, its released version, then the BOM."""
    return [authenticate(), lookup(), *versions(), *bom(**bom_kwargs)]


class BlackDuckWorldMixin(ConnectorWorldMixin):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    real_egress = False  # True: the egress policy checks the location for real

    def setUp(self):
        super().setUp()
        patchers = [patch("dojo.pro.connectors.fetchers.blackduck.PAGE_SIZE", 2)]
        if not self.real_egress:
            patchers.append(patch(SSRF_CHECK))
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def make_blackduck(self, **options):
        data = {"label": "Black Duck", "location": f"{SERVER}/", "secret": TOKEN, "minimum_severity": "Info",
                "enabled": True, "sync_interval_hours": 24, "sync_time": time(0, 15), "discovery_interval_hours": 24,
                "discovery_time": time(0, 0), "auto_map": False, **options}
        return services.save_connector(get_spec("blackduck"), data, user=self.admin)

    def run_operation(self, connector, operation, fake, user=None):
        with patch.object(requests.Session, "request", autospec=True, side_effect=fake):
            op = services.request_operation(connector, operation, user=user or self.admin)
            op = services.execute_operation(op.id)
        fake.assert_complete(self)
        return op

    def mapped(self, connector, name=PROJECT, vendor_key_2=""):
        record = UpstreamRecord.objects.create(connector=connector, vendor_id=PROJECT, vendor_key_2=vendor_key_2,
                                               vendor_name=name)
        product = Product.objects.create(name=name, prod_type=self.prod_type, description=name)
        services.map_record(record, product=product)
        return product

    def findings(self, product, **filters):
        return {f.unique_id_from_tool: f for f in Finding.objects.filter(test__engagement__product=product, **filters)}

    def full_sync(self, connector):
        op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(sync_table()))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        return op


class BlackDuckDiscoveryTest(BlackDuckWorldMixin, DojoTestCase):

    def test_discovery_lists_projects_across_pages_with_attributes(self):
        connector = self.make_blackduck()
        fake = BlackDuckFake([authenticate(), *projects()])
        op = self.run_operation(connector, OperationType.DISCOVER, fake)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.summary["visible"], 3)
        records = {r.vendor_id: r for r in connector.records.all()}
        self.assertEqual(set(records), {"Alpha Service", "Beta Library", "Gamma Portal"})
        alpha = records["Alpha Service"]
        self.assertEqual((alpha.vendor_name, alpha.vendor_key_2, alpha.state), ("Alpha Service", "", RecordState.NEW))
        self.assertEqual(alpha.attributes, {"PROJECT_ID": ALPHA, "PROJECT_NAME": "Alpha Service"})
        # The API token is sent once, to the token exchange; every other request carries the short-lived bearer
        self.assertEqual([(c["method"], c["url"], c["auth"]) for _i, c in fake.made],
                         [("POST", TOKENS, f"token {TOKEN}"), ("GET", PROJECTS, f"Bearer {BEARER}"),
                          ("GET", PROJECTS, f"Bearer {BEARER}")])

    def test_refused_api_token_fails_discovery_and_writes_no_record(self):
        connector = self.make_blackduck()
        for table in ([authenticate("error_unauthorized.json", 401)],
                      [authenticate({"expiresInMilliseconds": 7199998})],
                      [authenticate({"bearerToken": ["not", "text"]})]):
            with self.subTest(table=table[0]["response"]):
                op = self.run_operation(connector, OperationType.DISCOVER, BlackDuckFake(table))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(op.errors, [("Black Duck did not accept the API token. Create a new API token and "
                                              "save it on the connector.")])
                self.assertTrue(op.summary["auth_refused"])
                self.assertEqual(connector.records.count(), 0)

    def test_discovery_over_the_project_cap_fails_and_writes_nothing(self):
        connector = self.make_blackduck()
        with patch("dojo.pro.connectors.fetchers.blackduck.MAX_PROJECTS", 2):
            # totalCount 3 on the first page is enough: the second is never asked for
            op = self.run_operation(connector, OperationType.DISCOVER, BlackDuckFake([authenticate(), projects()[0]]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertIn("more than 2 projects", op.errors[0])
        self.assertEqual(connector.records.count(), 0)

    def test_discovery_skips_projects_without_a_usable_name(self):
        connector = self.make_blackduck()
        page1 = load("projects_page1.json")
        page1["items"][1]["name"] = 12
        page2 = load("projects_page2.json")
        page2["items"][0]["name"] = "G" * 201  # longer than the record key column: never cut into another name
        page1["items"][0]["name"] = "Alpha\x00 Service"
        op = self.run_operation(connector, OperationType.DISCOVER, BlackDuckFake(
            [authenticate(), get(PROJECTS, page(1), page1), get(PROJECTS, page(2), page2)]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual({r.vendor_id: r.attributes for r in connector.records.all()},
                         {"Alpha Service": {"PROJECT_ID": ALPHA, "PROJECT_NAME": "Alpha Service"}})

    def test_discovery_keeps_records_pinned_to_a_version(self):
        """A record saved before upstream 3.6.0 names a version too; it stays while its project is listed."""
        connector = self.make_blackduck()
        pinned = UpstreamRecord.objects.create(connector=connector, vendor_id=PROJECT, vendor_key_2="1.0",
                                               vendor_name="Alpha Service 1.0", state=RecordState.GOOD,
                                               last_seen=timezone.now() - timezone.timedelta(days=2))
        gone = UpstreamRecord.objects.create(connector=connector, vendor_id="Deleted Project", vendor_key_2="2.0",
                                             vendor_name="Deleted Project 2.0", state=RecordState.GOOD,
                                             last_seen=timezone.now() - timezone.timedelta(days=2))
        op = self.run_operation(connector, OperationType.DISCOVER, BlackDuckFake([authenticate(), *projects()]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        pinned.refresh_from_db()
        gone.refresh_from_db()
        self.assertEqual((pinned.state, gone.state), (RecordState.GOOD, RecordState.MISSING))
        self.assertEqual(connector.records.filter(vendor_id=PROJECT).count(), 2)


class BlackDuckSyncTest(BlackDuckWorldMixin, DojoTestCase):

    def test_sync_imports_the_released_versions_components_across_pages(self):
        connector = self.make_blackduck()
        product = self.mapped(connector)
        op = self.full_sync(connector)

        found = self.findings(product)
        # The same advisory in two components is two findings: the key holds the component version and origin
        self.assertEqual(set(found), ALL_UIDS)
        self.assertEqual(op.findings_new, 3)
        self.assertEqual({k: f.severity for k, f in found.items()},
                         {CODE_SERVER: "Medium", LODASH: "High", VSCODE: "Critical"})
        cs = found[CODE_SERVER]
        self.assertEqual(cs.title.casefold(), "bdsa-2021-2909 in cdr/code-server:3.3.0-rc.27")
        self.assertEqual((cs.component_name, cs.component_version, cs.cwe, cs.static_finding, cs.dynamic_finding),
                         ("cdr/code-server", "3.3.0-rc.27", 400, True, False))
        self.assertEqual(sorted(cs.vulnerability_ids),
                         ["BDSA-2021-2909", "CVE-2021-3810"])
        self.assertTrue(cs.description.startswith("code-server is vulnerable to a regular expression"))
        self.assertIn("**Remediation Status:** NEW", cs.description)
        self.assertEqual(str(cs.publish_date), "2021-10-01")
        self.assertIn("**Remediation Status:** NEEDS_REVIEW", found[LODASH].description)
        test = Test.objects.get(engagement__product=product)
        self.assertEqual(test.test_type.name, "Black Duck - Connectors Import")
        self.assertEqual(test.deduplication_algorithm, "unique_id_from_tool")

    def test_without_a_released_version_the_first_listed_version_is_synced(self):
        connector = self.make_blackduck()
        product = self.mapped(connector)
        op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(
            [authenticate(), lookup(), *versions("versions_unreleased.json"), *bom(version=MAIN)]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(self.findings(product)), ALL_UIDS)

    def test_a_record_pinned_to_a_version_syncs_that_version(self):
        connector = self.make_blackduck()
        product = self.mapped(connector, vendor_key_2="main")
        op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(
            [authenticate(), lookup(), *versions(), *bom(version=MAIN)]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(self.findings(product)), ALL_UIDS)

    def test_a_vanished_project_or_version_marks_the_record_missing_and_closes_nothing(self):
        connector = self.make_blackduck()
        product = self.mapped(connector)
        self.full_sync(connector)
        record = connector.records.get()
        legacy_only = load("projects_search_alpha.json")
        legacy_only["items"] = legacy_only["items"][:1]  # "Alpha Service Legacy" contains the name; it is not it
        legacy_only["totalCount"] = 1
        cases = {
            "project": [authenticate(), lookup(data=legacy_only)],
            "version": [authenticate(), lookup(), *versions()],
            "no version": [authenticate(), lookup(), get(VERSIONS, page(1), {"totalCount": 0, "items": []})],
        }
        messages = {"project": "Black Duck has no project named Alpha Service.",
                    "version": "The Black Duck project Alpha Service has no version named 2.0.",
                    "no version": "The Black Duck project Alpha Service has no version."}
        for name, table in cases.items():
            with self.subTest(name):
                UpstreamRecord.objects.filter(pk=record.pk).update(state=RecordState.GOOD,
                                                                   vendor_key_2="2.0" if name == "version" else "")
                op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(table))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(op.errors, [f"{record.display_name}: {messages[name]}"])
                self.assertEqual(op.findings_closed, 0)
                record.refresh_from_db()
                self.assertEqual(record.state, RecordState.MISSING)
                self.assertEqual(len(self.findings(product, active=True)), 3)

    def test_empty_bill_of_materials_imports_nothing_and_succeeds(self):
        connector = self.make_blackduck()
        product = self.mapped(connector)
        op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(
            [authenticate(), lookup(), *versions(), get(bom_url(), page(1), "vulnerable_bom_empty.json")]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(self.findings(product), {})

    def test_rerun_is_idempotent(self):
        connector = self.make_blackduck()
        product = self.mapped(connector)
        self.full_sync(connector)
        ids = {k: f.id for k, f in self.findings(product).items()}

        op = self.full_sync(connector)

        self.assertEqual((op.findings_new, op.findings_closed, op.findings_untouched), (0, 0, 3))
        self.assertEqual({k: f.id for k, f in self.findings(product).items()}, ids)
        self.assertEqual(Test.objects.filter(engagement__product=product).count(), 1)

    def test_a_component_no_longer_vulnerable_is_mitigated_next_sync(self):
        connector = self.make_blackduck()
        product = self.mapped(connector)
        self.full_sync(connector)

        page1 = load("vulnerable_bom_page1.json")
        page1["totalCount"] = 2
        op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(
            [authenticate(), lookup(), *versions(), get(bom_url(), page(1), page1)]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.findings_closed, 1)
        self.assertEqual(set(self.findings(product, active=True)), {CODE_SERVER, LODASH})
        self.assertTrue(self.findings(product, active=False)[VSCODE].is_mitigated)

    def test_failed_page_fails_the_record_and_changes_nothing(self):
        connector = self.make_blackduck()
        product = self.mapped(connector)
        self.full_sync(connector)

        op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(
            [authenticate(), lookup(), *versions(), get(bom_url(), page(1), "vulnerable_bom_page1.json"),
             get(bom_url(), page(2), {"errorMessage": "boom"}, 500)]))

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(len(op.errors), 1)
        self.assertIn("API request failed with status 500", op.errors[0])
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(len(self.findings(product, active=True)), 3)

    def test_malformed_json_fails_the_record_and_changes_nothing(self):
        connector = self.make_blackduck()
        product = self.mapped(connector)
        self.full_sync(connector)

        for bad in (get(bom_url(), page(1), raw=b"<html>proxy error</html>"),
                    get(bom_url(), page(1), {"totalCount": 1}),
                    get(bom_url(), page(1), ["not", "an", "object"])):
            with self.subTest(bad=bad):
                op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(
                    [authenticate(), lookup(), *versions(), bad]))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(len(op.errors), 1)
                self.assertEqual(op.findings_closed, 0)
                self.assertEqual(len(self.findings(product, active=True)), 3)
        self.assertIn("Black Duck returned an unexpected response", op.errors[0])

    def test_auth_error_fails_the_sync_and_the_tokens_are_never_logged(self):
        connector = self.make_blackduck()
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
            op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(
                [authenticate(), lookup(), *versions(), get(bom_url(), page(1), "error_unauthorized.json", 401)]))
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
        for secret in (TOKEN, BEARER):
            self.assertNotIn(secret, logged)
            self.assertNotIn(secret, json.dumps([op.errors, op.warnings, op.summary]))

    def test_rate_limit_is_retried_after_retry_after(self):
        connector = self.make_blackduck()
        product = self.mapped(connector)
        limited = get(bom_url(), page(2), {"errorMessage": "Too many requests"}, 429, {"Retry-After": "0"})
        table = sync_table()
        op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake([*table[:-1], limited, table[-1]]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(self.findings(product)), ALL_UIDS)

    def test_persistent_rate_limit_fails_the_record_and_defers_the_rest(self):
        connector = self.make_blackduck()
        product = self.mapped(connector)
        second = UpstreamRecord.objects.create(connector=connector, vendor_id="Beta Library",
                                               vendor_name="Beta Library")
        services.map_record(second, product=Product.objects.create(name="Beta", prod_type=self.prod_type,
                                                                   description="b"))
        # Synced before, so Alpha (never synced) runs first and Beta is the one deferred
        UpstreamRecord.objects.filter(pk=second.pk).update(last_synced_at=timezone.now())
        limited = [get(bom_url(), page(1), {"errorMessage": "Too many requests"}, 429, {"Retry-After": "0"})
                   for _ in range(3)]
        op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(
            [authenticate(), lookup(), *versions(), *limited]))

        self.assertNotEqual(op.status, OperationStatus.SUCCESS)
        self.assertEqual(len(op.errors), 1)
        self.assertIn("Rate limit exceeded", op.errors[0])
        self.assertEqual(op.summary["deferred"], 1)
        self.assertEqual(self.findings(product), {})

    def test_unusable_retry_after_defers_without_retrying(self):
        connector = self.make_blackduck()
        self.mapped(connector)
        second = UpstreamRecord.objects.create(connector=connector, vendor_id="Beta Library",
                                               vendor_name="Beta Library")
        services.map_record(second, product=Product.objects.create(name="Beta", prod_type=self.prod_type,
                                                                   description="b"))
        UpstreamRecord.objects.filter(pk=second.pk).update(last_synced_at=timezone.now())
        for value in ("NaN", "inf", "-1", "61", "Wed, 21 Oct 2026 07:28:00 GMT"):
            with self.subTest(retry_after=value):
                fake = BlackDuckFake([authenticate(), lookup(), *versions(),
                                      get(bom_url(), page(1), {"errorMessage": "slow down"}, 429,
                                          {"Retry-After": value})])
                op = self.run_operation(connector, OperationType.SYNC, fake)
                self.assertEqual(len(fake.made), len(fake.expected))  # the 429 was not retried
                self.assertEqual(len(op.errors), 1)
                self.assertIn("Rate limit exceeded", op.errors[0])
                self.assertEqual(op.summary["deferred"], 1)

    def test_more_components_than_the_cap_fails_with_a_message(self):
        connector = self.make_blackduck()
        product = self.mapped(connector)
        page1 = load("vulnerable_bom_page1.json")
        page1["totalCount"] = 10001
        op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(
            [authenticate(), lookup(), *versions(), get(bom_url(), page(1), page1)]))

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(len(op.errors), 1)
        self.assertIn("Black Duck reports 10001 vulnerable components for Alpha Service version 1.0; the connector "
                      "imports at most 10,000", op.errors[0])
        self.assertEqual(self.findings(product), {})

    def test_minimum_severity_drops_lower_findings(self):
        connector = self.make_blackduck(minimum_severity="High")
        product = self.mapped(connector)
        self.full_sync(connector)
        self.assertEqual(set(self.findings(product)), {LODASH, VSCODE})


def bom_page(*items, total=None):
    """One page holding exactly these items (page 1 of 1 unless total says more)."""
    data = load("vulnerable_bom_page1.json")
    data["items"] = list(items)
    data["totalCount"] = len(items) if total is None else total
    return data


def first_item(**vuln_changes):
    item = load("vulnerable_bom_page1.json")["items"][0]
    item["vulnerabilityWithRemediation"].update(vuln_changes)
    return item


class BlackDuckUntrustedDataTest(BlackDuckWorldMixin, DojoTestCase):

    """The SonarQube review's hardening, from the start: vendor JSON never crashes a reimport or closes by mistake."""

    def synced(self):
        connector = self.make_blackduck()
        product = self.mapped(connector)
        self.full_sync(connector)
        return connector, product

    def sync_page(self, connector, data):
        return self.run_operation(connector, OperationType.SYNC, BlackDuckFake(
            [authenticate(), lookup(), *versions(), get(bom_url(), page(1), data)]))

    def assert_nothing_changed(self, op, product):
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(set(self.findings(product, active=True)), ALL_UIDS)

    def test_hostile_fields_are_cleaned_and_the_finding_imported(self):
        connector, product = self.synced()
        hostile = first_item(vulnerabilityName="BDSA-2026-0001", description=["not", "text"], severity="BLOCKER",
                             cweId="CWE-99999999999", relatedVulnerability=f"{API}/vulnerabilities/" + "C" * 80,
                             vulnerabilityPublishedDate="2026-10-01" + "x" * 100, remediationStatus={"a": 1},
                             baseScore="NaN", overallScore=float("inf"))
        hostile["componentName"] = "evil\x00/" + "n" * 600
        hostile["componentVersionName"] = "9" * 150
        hostile["componentVersionOriginId"] = "origin\x00/1"
        second = load("vulnerable_bom_page1.json")["items"][1]
        second["componentName"] = ["lodash"]
        op = self.sync_page(connector, bom_page(hostile, second))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        found = self.findings(product, active=True)
        new_uid = ("BDSA-2026-0001|c432e751-ad85-4daa-8f4d-56043d6f8727/f3b270e0-29b2-4923-8e75-83fe4dee30fd|"
                   "origin/1")
        self.assertEqual(set(found), {new_uid, LODASH})
        finding = found[new_uid]
        self.assertEqual(len(finding.component_name), 500)
        self.assertNotIn("\x00", finding.component_name + finding.title + finding.description)
        self.assertEqual(finding.component_version, "9" * 100)
        self.assertEqual(finding.severity, "Info")  # BLOCKER is not a Black Duck severity
        self.assertIn(finding.cwe, (0, None))
        self.assertEqual(list(finding.vulnerability_ids), ["BDSA-2026-0001"])
        self.assertIsNone(finding.publish_date)
        self.assertNotIn("['not', 'text']", finding.description)
        self.assertNotIn("{'a': 1}", finding.description)
        self.assertNotIn("Score", finding.description)
        self.assertLessEqual(len(finding.title), 511)

    def test_unusable_key_fails_the_record_before_the_import(self):
        connector, product = self.synced()
        no_version = first_item()
        no_version["componentVersion"] = f"{API}/components/only-a-component"
        odd = first_item()
        odd["componentVersion"] = f"{API}/components/c c/versions/v"
        piped = first_item(vulnerabilityName="BDSA|2021")
        long_origin = first_item()
        long_origin["componentVersionOriginId"] = "o" * 500
        cases = {"blank name": first_item(vulnerabilityName="   "), "non-string name": first_item(vulnerabilityName=7),
                 "no name": first_item(vulnerabilityName=None), "no component version": no_version,
                 "odd component id": odd, "pipe in the name": piped,
                 "over 500": long_origin}
        for name, item in cases.items():
            with self.subTest(name):
                op = self.sync_page(connector, bom_page(item))
                self.assert_nothing_changed(op, product)
                self.assertIn("Black Duck returned a vulnerable component without a usable key", op.errors[0])

    def test_untrustworthy_paging_fails_the_record_and_closes_nothing(self):
        connector, product = self.synced()
        cases = {
            "negative total": [get(bom_url(), page(1), bom_page(total=-1))],
            "boolean total": [get(bom_url(), page(1), bom_page(total=True))],
            "empty page before the total": [get(bom_url(), page(1), "vulnerable_bom_page1.json"),
                                            get(bom_url(), page(2), bom_page(total=3))],
            "non-object item": [get(bom_url(), page(1), bom_page(first_item(), "x", total=2))],
            "items not a list": [get(bom_url(), page(1), {"totalCount": 1, "items": {"a": first_item()}})],
        }
        for name, table in cases.items():
            with self.subTest(name):
                op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(
                    [authenticate(), lookup(), *versions(), *table]))
                self.assert_nothing_changed(op, product)
                self.assertIn("Black Duck returned an unexpected response from /api/projects/", op.errors[0])

    def test_ids_are_read_from_links_and_requests_stay_on_the_server(self):
        """_meta.href only supplies the project and version IDs: its host is never contacted."""
        connector, product = self.synced()
        elsewhere = load("projects_search_alpha.json")
        elsewhere["items"][1]["_meta"]["href"] = f"https://evil.example.net/api/projects/{ALPHA}"
        fake = BlackDuckFake([authenticate(), lookup(data=elsewhere), *versions(), *bom()])
        op = self.run_operation(connector, OperationType.SYNC, fake)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertTrue(all(c["url"].startswith(f"{API}/") for _i, c in fake.made))

        traversal = load("projects_search_alpha.json")
        traversal["items"][1]["_meta"]["href"] = f"{PROJECTS}/{ALPHA}/../../users"
        odd_id = load("projects_search_alpha.json")
        odd_id["items"][1]["_meta"]["href"] = f"{PROJECTS}/a%2Fb"
        bad_version = load("versions.json")
        bad_version["items"][1]["_meta"]["href"] = f"{PROJECTS}/{ALPHA}/versions/x y"
        other_project = load("versions.json")
        other_project["items"][1]["_meta"]["href"] = f"{PROJECTS}/0f5e5b0c-0000-4000-8000-00000000b002/versions/{RELEASED}"
        cases = {"traversal": [authenticate(), lookup(data=traversal)],
                 "odd project id": [authenticate(), lookup(data=odd_id)],
                 "odd version id": [authenticate(), lookup(), get(VERSIONS, page(1), bad_version)],
                 "another project's version": [authenticate(), lookup(), get(VERSIONS, page(1), other_project)]}
        for name, table in cases.items():
            with self.subTest(name):
                op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(table))
                self.assert_nothing_changed(op, product)
                self.assertIn("Black Duck returned an unexpected response from /api/projects", op.errors[0])


class BlackDuckConfigurationTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SeededBehaviourSettingsMixin,
                                 BlackDuckWorldMixin, DojoTestCase):

    def form(self, **overrides):
        data = {"secret": TOKEN, "location": f"{SERVER}/", "label": "Black Duck", "minimum_severity": "Info",
                "enabled": "on", "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM", **overrides}
        return {k: v for k, v in data.items() if v is not None}

    def test_catalog_offers_black_duck_as_pro_does(self):
        self.client.force_login(self.admin)
        new_url = reverse("pro_connectors_upstream_new", kwargs={"key": "blackduck"})
        listing = self.client.get(reverse("pro_connectors_upstream"))
        new = self.client.get(new_url)

        self.assertEqual((listing.status_code, new.status_code), (200, 200))
        entry = next(s for s in catalog() if s.key == "blackduck")
        self.assertTrue(entry.available)
        self.assertEqual(entry.display_name, "Black Duck")
        self.assertContains(listing, new_url)
        # Pro asks for Location, Secret and Minimum Severity only
        form = new.context["form"]
        self.assertEqual(form["minimum_severity"].value(), "Info")
        self.assertEqual(get_spec("blackduck").import_fields, ())
        form = UpstreamConnectorForm(self.form(), spec=get_spec("blackduck"), user=self.admin)
        self.assertTrue(form.is_valid(), form.errors)

    def test_location_is_normalised_and_must_be_a_plain_https_url(self):
        spec = get_spec("blackduck")
        for given, stored in ((f"{SERVER}/", SERVER), (f"{SERVER}/api", SERVER), (f" {SERVER}/api/ ", SERVER),
                              ("HTTPS://bd.example.com:8443/", "https://bd.example.com:8443"),
                              ("https://bd.example.com/hub/", "https://bd.example.com/hub")):
            with self.subTest(given=given):
                form = UpstreamConnectorForm(self.form(location=given), spec=spec, user=self.admin)
                self.assertTrue(form.is_valid(), form.errors)
                self.assertEqual(form.cleaned_data["location"], stored)
        for location in ("http://blackduck.example.com", "https://bd.example.com:99999", "https://bd.example.com:0",
                         "https://bd.exa mple.com", "https://bd.example.com/a\tb", "https://bd.example.com/a\x7fb",
                         "https://user:pw@bd.example.com", "https://bd.example.com/?x=1", "https://bd.example.com\\x"):
            with self.subTest(location=location):
                form = UpstreamConnectorForm(self.form(location=location), spec=spec, user=self.admin)
                self.assertFalse(form.is_valid())
                self.assertIn("location", form.errors)

    def test_secret_is_write_only(self):
        connector = self.make_blackduck()
        self.assertNotIn(TOKEN, connector.secret)
        self.client.force_login(self.admin)
        edit_url = reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})
        for url in (edit_url, reverse("pro_connectors_upstream"),
                    reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id})):
            page_ = self.client.get(url)
            self.assertEqual(page_.status_code, 200)
            self.assertNotContains(page_, TOKEN)
            self.assertNotContains(page_, connector.secret)
        stored = connector.secret
        self.client.post(edit_url, self.form(secret="", label="Renamed"))
        connector.refresh_from_db()
        self.assertEqual((connector.label, connector.secret), ("Renamed", stored))

    def test_black_duck_tokens_are_redacted(self):
        from dojo.pro.diagnostics.services import redact_text  # noqa: PLC0415 -- local to the test

        for text in (f"Black Duck said {TOKEN} was refused", f"Authorization: token {TOKEN}",
                     f"Authorization: Bearer {BEARER}"):
            with self.subTest(text=text[:20]):
                redacted, changed = redact_text(text)
                self.assertTrue(changed)
                self.assertNotIn(TOKEN, redacted)
                self.assertNotIn(BEARER, redacted)

    def test_permissions_rbac_off_and_on(self):
        for rbac in (False, True):
            with self.subTest(rbac=rbac), override_settings(PRO_RBAC_ENABLED=rbac):
                if rbac:
                    if not shadow.is_installed():
                        shadow.install()
                        self.addCleanup(shadow.uninstall)
                    mark_switched_over()
                connector = self.make_blackduck(label=f"Black Duck rbac={rbac}")
                product = self.mapped(connector, name=f"Alpha rbac={rbac}")
                before = (UpstreamConnector.objects.count(), UpstreamOperation.objects.count())
                data = self.form(label=f"sneaky {rbac}")
                for user in (self.reader, self.outsider):
                    self.client.force_login(user)
                    for url in (reverse("pro_connectors_upstream_new", kwargs={"key": "blackduck"}),
                                reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})):
                        assert_denied(self, self.client.get(url))
                        assert_denied(self, self.client.post(url, data))
                    for operation in ("sync", "discover"):
                        assert_denied(self, self.client.post(reverse(
                            "pro_connectors_upstream_run", kwargs={"cid": connector.id, "operation": operation})))
                self.assertEqual((UpstreamConnector.objects.count(), UpstreamOperation.objects.count()), before)
                connector.refresh_from_db()
                self.assertEqual(connector.label, f"Black Duck rbac={rbac}")
                self.client.force_login(self.admin)
                self.assertEqual(self.client.get(reverse("pro_connectors_upstream_new",
                                                         kwargs={"key": "blackduck"})).status_code, 200)
                # A run attributed to a user who may not import into the asset contacts nobody and imports nothing
                fake = BlackDuckFake([])
                op = self.run_operation(connector, OperationType.SYNC, fake, user=self.outsider)
                self.assertEqual(op.errors, [(f"Alpha rbac={rbac}: pro-outsider is not allowed to import findings into "
                                              f"Alpha rbac={rbac}.")])
                self.assertEqual(fake.made, [])
                self.assertEqual(self.findings(product), {})

    def test_page_query_counts_do_not_grow_with_connectors_or_records(self):
        self.client.force_login(self.admin)
        first = self.make_blackduck(label="one")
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
            other = self.make_blackduck(label=f"more {n}")
            self.mapped(other, name=f"More {n}")
            UpstreamRecord.objects.create(connector=first, vendor_id=f"extra-{n}", vendor_name=f"Extra {n}")
        self.assertEqual(count(), baseline)


class BlackDuckEgressTest(BlackDuckWorldMixin, DojoTestCase):

    real_egress = True

    def test_blocked_host_is_refused_by_the_egress_policy(self):
        connector = self.make_blackduck(location="https://10.0.0.5")
        for operation in (OperationType.DISCOVER, OperationType.SYNC):
            with self.subTest(operation=operation):
                if operation == OperationType.SYNC:
                    self.mapped(connector)
                fake = BlackDuckFake([])
                op = self.run_operation(connector, operation, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertTrue(op.errors[0].startswith("The location was refused:"), op.errors)
                self.assertEqual(fake.made, [])


class RetiredBlackDuckConnectorTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SeededBehaviourSettingsMixin,
                                    BlackDuckWorldMixin, DojoTestCase):

    """A Black Duck connector saved before upstream 3.6.0, as pro_connectors 0015 left it: one record per version."""

    def setUp(self):
        super().setUp()
        self.connector = UpstreamConnector.objects.create(
            connector_key="blackduck", label="Legacy Black Duck", location=f"{SERVER}/", created_by=self.admin,
            secret=dojo_crypto_encrypt(TOKEN), options={})
        self.product = Product.objects.create(name="Alpha Service", prod_type=self.prod_type, description="a")
        self.engagement = Engagement.objects.create(
            name="Black Duck Connector - Legacy Black Duck", product=self.product, target_start=timezone.now(),
            target_end=timezone.now())
        old_type, _ = Test_Type.objects.get_or_create(name="BlackDuck API")
        self.old_test = Test.objects.create(engagement=self.engagement, test_type=old_type, scan_type="BlackDuck API",
                                            title="Alpha Service 1.0", target_start=timezone.now(),
                                            target_end=timezone.now())
        self.record = UpstreamRecord.objects.create(
            connector=self.connector, vendor_id=PROJECT, vendor_key_2="1.0", vendor_name="Alpha Service 1.0",
            state=RecordState.GOOD, product=self.product, engagement=self.engagement, mapped_at=timezone.now())
        UpstreamRecordTest.objects.create(record=self.record, subtype="default", test=self.old_test,
                                          imported_at=timezone.now())
        # As the removed OSS importer wrote them: unique_id_from_tool was the advisory name alone
        self.kept = self.old_finding("BDSA-2021-2909", "BDSA-2021-2909 in cdr/code-server:3.3.0-rc.27", "Medium")
        self.gone = self.old_finding("CVE-2020-0001", "CVE-2020-0001 in left-pad:1.0.0", "Low")

    def old_finding(self, uid, title, severity):
        finding = Finding(test=self.old_test, title=title, severity=severity, unique_id_from_tool=uid,
                          reporter=self.admin, active=True, verified=False, description="d", static_finding=True)
        finding.save(dedupe_option=False)
        return finding

    def edit_data(self, **overrides):
        return {"location": f"{SERVER}/", "label": "Legacy Black Duck", "minimum_severity": "Info", "enabled": "on",
                "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM", **overrides}

    def test_edit_form_opens_and_saves_without_the_secret(self):
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_edit", kwargs={"cid": self.connector.id})
        page_ = self.client.get(url)

        self.assertEqual(page_.status_code, 200)
        self.assertEqual(page_.context["form"]["location"].value(), f"{SERVER}/")
        self.assertNotContains(page_, TOKEN)
        stored = self.connector.secret
        saved = self.client.post(url, self.edit_data(label="Legacy Black Duck (native)"))
        self.assertEqual(saved.status_code, 302)
        self.connector.refresh_from_db()
        self.assertEqual((self.connector.label, self.connector.location, self.connector.secret),
                         ("Legacy Black Duck (native)", SERVER, stored))

    def test_first_native_sync_continues_the_existing_test(self):
        op = self.run_operation(self.connector, OperationType.SYNC, BlackDuckFake(
            [authenticate(), lookup(), *versions(), *bom()]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(Test.objects.filter(engagement__product=self.product).count(), 1)
        self.assertEqual(UpstreamRecordTest.objects.get(record=self.record).test_id, self.old_test.id)
        self.kept.refresh_from_db()
        self.gone.refresh_from_db()
        # The old test keeps its scan type, whose findings are matched by title and severity (legacy): the
        # code-server advisory continues as the same finding, the left-pad one is gone from Black Duck
        self.assertTrue(self.kept.active)
        self.assertFalse(self.gone.active)
        self.assertTrue(self.gone.is_mitigated)
        self.assertEqual(op.findings_new, 2)
        self.assertEqual(Finding.objects.filter(test=self.old_test, active=True).count(), 3)

    def project_record(self, product):
        record = UpstreamRecord.objects.create(connector=self.connector, vendor_id=PROJECT, vendor_name=PROJECT)
        services.map_record(record, product=product)
        return record

    def test_a_version_record_yields_to_the_project_record_of_the_same_asset(self):
        """
        Owner decision 2026-12-10 ("match Pro"): Pro has one record per project, no version-pinned ones. Under
        auto-map Discover adds the project's record, which maps to the asset the pre-3.6.0 version record already
        imports into; both syncing would import the project's components twice into one asset. The version record
        is skipped (its test and findings left as they are, its state unchanged) while the project record maps to
        the same asset; one mapped elsewhere still syncs.
        """
        project = self.project_record(self.product)
        op = self.run_operation(self.connector, OperationType.SYNC, BlackDuckFake(
            [authenticate(), lookup(), *versions(), *bom()]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.records_processed, 1)
        self.assertEqual(op.summary["skipped"], 1)
        self.assertEqual(op.warnings, [(f"{self.record.display_name}: skipped: the project's own record imports "
                                        "into the same asset (Black Duck records are per project, as on Pro).")])
        self.kept.refresh_from_db()
        self.gone.refresh_from_db()
        self.assertEqual((self.kept.active, self.gone.active), (True, True))  # the old test untouched
        new_test = UpstreamRecordTest.objects.get(record=project).test
        self.assertEqual(Finding.objects.filter(test=new_test, active=True).count(), 3)
        self.assertEqual(Finding.objects.filter(test__engagement__product=self.product, active=True).count(), 5)
        self.record.refresh_from_db()
        self.assertEqual(self.record.state, RecordState.GOOD)

    def test_a_version_record_still_syncs_when_the_project_record_maps_elsewhere(self):
        other = Product.objects.create(name="Alpha Service (project)", prod_type=self.prod_type, description="o")
        self.project_record(other)
        op = self.run_operation(self.connector, OperationType.SYNC, BlackDuckFake(
            [authenticate(), lookup(), *versions(), *bom(), lookup(), *versions(), *bom()]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.records_processed, 2)
        self.gone.refresh_from_db()
        self.assertTrue(self.gone.is_mitigated)

    def test_moving_the_location_to_another_host_needs_the_secret_again(self):
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_edit", kwargs={"cid": self.connector.id})
        data = self.edit_data(location="https://blackduck.other.example.com")
        refused = self.client.post(url, data)
        self.assertEqual(refused.status_code, 200)
        self.assertEqual(refused.context["form"].errors["secret"],
                         ["Enter the secret again to send it to a different location host."])
        self.connector.refresh_from_db()
        self.assertEqual(self.connector.location, f"{SERVER}/")
        self.client.post(url, {**data, "secret": TOKEN.replace("MDAw", "OTk5")})
        self.connector.refresh_from_db()
        self.assertEqual(self.connector.location, "https://blackduck.other.example.com")


class BlackDuckReviewFollowupsTest(BlackDuckWorldMixin, DojoTestCase):

    """Black Duck review, non-blocking items (2026-12-09): caps hold against a lying totalCount, odd scores and bearers."""

    def test_a_lying_total_count_cannot_list_more_projects_than_the_cap(self):
        connector = self.make_blackduck()
        page1 = load("projects_page1.json")
        page1["items"] += load("projects_page2.json")["items"]
        page1["totalCount"] = 1  # three projects on the page
        with patch("dojo.pro.connectors.fetchers.blackduck.MAX_PROJECTS", 2):
            op = self.run_operation(connector, OperationType.DISCOVER, BlackDuckFake(
                [authenticate(), get(PROJECTS, page(1), page1)]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertIn("more than 2 projects", op.errors[0])
        self.assertEqual(connector.records.count(), 0)

    def test_a_lying_total_count_cannot_import_more_components_than_the_cap(self):
        connector = self.make_blackduck()
        product = self.mapped(connector)
        self.full_sync(connector)
        items = load("vulnerable_bom_page1.json")["items"]
        with patch("dojo.pro.connectors.fetchers.blackduck.MAX_COMPONENTS", 1):
            op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(
                [authenticate(), lookup(), *versions(), get(bom_url(), page(1), bom_page(*items, total=1))]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertIn("vulnerable components for Alpha Service version 1.0; the connector imports at most 1.",
                      op.errors[0])
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(set(self.findings(product, active=True)), ALL_UIDS)

    def test_huge_integer_scores_are_dropped_like_other_invalid_scores(self):
        connector = self.make_blackduck()
        product = self.mapped(connector)
        huge = first_item(vulnerabilityName="BDSA-2026-0002", baseScore=10**400, overallScore=-(10**400))
        fine = first_item(vulnerabilityName="BDSA-2026-0003", baseScore=7.5, overallScore=8)
        op = self.run_operation(connector, OperationType.SYNC, BlackDuckFake(
            [authenticate(), lookup(), *versions(), get(bom_url(), page(1), bom_page(huge, fine))]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        found = {uid.split("|", 1)[0]: f for uid, f in self.findings(product, active=True).items()}
        self.assertEqual(set(found), {"BDSA-2026-0002", "BDSA-2026-0003"})
        self.assertNotIn("Score", found["BDSA-2026-0002"].description)
        self.assertIn("**Base Score:** 7.5", found["BDSA-2026-0003"].description)
        self.assertIn("**Overall Score:** 8", found["BDSA-2026-0003"].description)

    def test_bearer_token_must_be_visible_ascii_and_bounded(self):
        connector = self.make_blackduck()
        for bearer in ("bd-bearer-\u00e9", "bd\u2028bearer", "bd-bearer-\u00a0", "b" * 8193):
            with self.subTest(bearer=bearer[:12]):
                fake = BlackDuckFake([authenticate({"bearerToken": bearer, "expiresInMilliseconds": 7199998})],
                                     bearer=bearer)
                op = self.run_operation(connector, OperationType.DISCOVER, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(op.errors, [("Black Duck did not accept the API token. Create a new API token and "
                                              "save it on the connector.")])
                self.assertEqual(len(fake.made), 1)  # nothing is sent with that bearer
                self.assertEqual(connector.records.count(), 0)
        # The longest accepted bearer still works
        fake = BlackDuckFake([authenticate({"bearerToken": "b" * 8192, "expiresInMilliseconds": 7199998}),
                              *projects()], bearer="b" * 8192)
        op = self.run_operation(connector, OperationType.DISCOVER, fake)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
