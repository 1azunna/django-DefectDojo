"""
Tests for the native SonarQube connector (owner decision 2026-12-08: rebuilt after upstream 3.6.0 removed the OSS API
importer it used to pull through).

The API responses are doc-derived (hand-built from SonarQube's public Web API reference and its open-source web service
definitions), not recorded; see unittests/scans/pro/sonarqube/README.md. HTTP is faked only at requests.Session.request,
as a table of expected requests: each request's method, URL, query parameters, bearer token, body and redirect flag are
checked, and a request not in the table is recorded (and answered 599) rather than raised, because the runner swallows
exceptions. Every test lists at page size 2, so the two-page issues fixture (total 3) needs the reported total.
"""
from __future__ import annotations

import base64
import io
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

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "scans" / "pro" / "sonarqube"
SERVER = "https://sonarqube.example.com"
API = f"{SERVER}/api"
TOKEN = "squ_mock0000000000000000000000000000000000"  # placeholder, not a credential
PROJECT = "mock-project-alpha"
ALL_TYPES = "VULNERABILITY,BUG,CODE_SMELL"
ISSUES = f"{API}/issues/search"
HOTSPOTS = f"{API}/hotspots/search"
ISSUE_PARAMS = {"components": PROJECT, "types": ALL_TYPES, "resolved": "false", "ps": 2}
HOTSPOT_PARAMS = {"project": PROJECT, "status": "TO_REVIEW", "ps": 2}
VERSION_URL = f"{API}/server/version"
CURRENT_VERSION = "10.6.0.92116"  # what the default preamble's api/server/version answers
BEARER = f"Bearer {TOKEN}"
USERS_CURRENT = f"{API}/users/current"


def basic(token=TOKEN):
    """SonarQube's legacy token auth: the token as the Basic user name, with no password."""
    return "Basic " + base64.b64encode(f"{token}:".encode()).decode()


BASIC = basic()
CMD = "Change this code to not construct the OS command from user-controlled data."  # issue 0001, BLOCKER
NPE = 'A "NullPointerException" could be thrown; "name" is nullable here.'  # issue 0002, MAJOR, CONFIRMED
LITERAL = 'Define a constant instead of duplicating this literal "id" 3 times.'  # issue 0003, MINOR
HASH = "Make sure this weak hash algorithm is not used in a sensitive context here."  # hotspot 0001, HIGH
EVERY_TYPE = ["VULNERABILITY", "HOTSPOT", "BUG", "CODE_SMELL"]


def load(name):
    with (FIXTURES_DIR / name).open(encoding="utf-8") as f:
        return json.load(f)


class Body(io.BytesIO):

    """A streamed response body that counts the bytes the code read from it."""

    bytes_read = 0

    def read(self, size=-1):
        data = super().read(size)
        self.bytes_read += len(data)
        return data


def response(data=None, status=200, headers=None, raw=None, *, stream=False):
    resp = requests.Response()
    resp.status_code = status
    resp.headers["Content-Type"] = "application/json" if raw is None else "text/html"
    resp.headers.update(headers or {})
    content = raw if raw is not None else json.dumps(data).encode("utf-8")
    if stream:
        # Like requests with stream=True: nothing is read until the code reads the body (content reads all of it)
        resp.raw = Body(content)
    else:
        resp._content = content
    return resp


def _params(params) -> dict:
    return {k: [str(x) for x in v] if isinstance(v, (list, tuple)) else [str(v)] for k, v in (params or {}).items()}


class SonarQubeFake:

    """A table of expected GET requests, each answered once in order of match."""

    def __init__(self, expected, token=TOKEN, preamble=None, anonymous=()):
        # The run's preamble: the version probe and the Bearer credential check (default_preamble). Every entry, the
        # preamble's included, must be requested exactly once; preamble=[] for a run that contacts nobody.
        # ``anonymous``: what the server answers whoever asks (a token it ignores reads as anonymous), any number of
        # times and not required: a server without forced authentication.
        self.expected = [*(default_preamble() if preamble is None else preamble), *expected]
        self.anonymous = list(anonymous)
        self.token = token
        self.made = []
        self.anonymous_made = []
        self.unexpected = []

    def __call__(self, session, method, url, **kwargs):
        headers = kwargs.get("headers") or {}
        call = {"method": method.upper(), "url": url, "params": _params(kwargs.get("params")),
                "auth": headers.get("Authorization"), "json": kwargs.get("json"), "data": kwargs.get("data"),
                "allow_redirects": kwargs.get("allow_redirects"), "stream": bool(kwargs.get("stream"))}
        used = {i for i, _c in self.made}
        for idx, entry in enumerate(self.expected):
            if idx in used:
                continue
            auth = entry.get("auth", "bearer")
            wanted = {"bearer": f"Bearer {self.token}", "basic": basic(self.token), None: None}[auth]
            if self._matches(entry, call) and call["auth"] == wanted:
                resp = response(entry.get("response"), entry.get("status", 200), entry.get("headers"),
                                entry.get("raw"), stream=call["stream"])
                self.made.append((idx, {**call, "response": resp}))
                return resp
        for entry in self.anonymous:
            if self._matches(entry, call):
                self.anonymous_made.append(call)
                return response(entry.get("response"), entry.get("status", 200), entry.get("headers"),
                                entry.get("raw"), stream=call["stream"])
        self.unexpected.append(call)
        return response({"errors": [{"msg": "unexpected request"}]}, 599)

    @staticmethod
    def _matches(entry, call) -> bool:
        return ((entry["url"], _params(entry.get("params"))) == (call["url"], call["params"])
                and call["method"] == "GET" and call["json"] is None and call["data"] is None
                and call["allow_redirects"] is False and call["stream"] is bool(entry.get("stream")))

    def assert_complete(self, test):
        test.assertEqual(self.unexpected, [])
        test.assertEqual(sorted(i for i, _c in self.made), list(range(len(self.expected))))


def get(url, params=None, data=None, status=200, headers=None, raw=None, auth="bearer"):
    return {"url": url, "params": params, "response": load(data) if isinstance(data, str) else data,
            "status": status, "headers": headers, "raw": raw, "auth": auth}


def current_user(data="users_current.json", status=200, auth="bearer"):
    """api/users/current: the credential check (isLoggedIn must be true)."""
    return get(USERS_CURRENT, None, data, status, auth=auth)


def anonymous_user(auth="bearer"):
    return current_user("users_current_anonymous.json", auth=auth)


def server_version(version=CURRENT_VERSION, status=200, headers=None, raw=None):
    """api/server/version answers plain text and needs no credentials: the probe sends none, streamed."""
    entry = get(VERSION_URL, None, None, status, {"Content-Type": "text/plain", **(headers or {})},
                raw=version.encode() if raw is None else raw, auth=None)
    return {**entry, "stream": True}


def default_preamble():
    return [server_version(), current_user()]


def components(qualifiers="TRK", **extra):
    """api/components/search: self-hosted SonarQube is sent qualifiers=TRK; SonarCloud documents no such parameter."""
    params = {**({"qualifiers": qualifiers} if qualifiers else {}), "ps": 2, **extra}
    return [get(f"{API}/components/search", {**params, "p": 1}, "components_page1.json"),
            get(f"{API}/components/search", {**params, "p": 2}, "components_page2.json")]


def issues(page1="issues_page1.json", page2="issues_page2.json", **extra):
    params = {**ISSUE_PARAMS, **extra}
    return [get(ISSUES, {**params, "p": 1}, page1), get(ISSUES, {**params, "p": 2}, page2)]


def hotspots(data="hotspots_page1.json", **extra):
    return [get(HOTSPOTS, {**HOTSPOT_PARAMS, **extra, "p": 1}, data)]


class SonarQubeWorldMixin(ConnectorWorldMixin):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    real_egress = False  # True: the egress policy checks the location for real

    def setUp(self):
        super().setUp()
        patchers = [patch("dojo.pro.connectors.fetchers.sonarqube.PAGE_SIZE", 2)]
        if not self.real_egress:
            patchers.append(patch(SSRF_CHECK))
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def make_sonarqube(self, **options):
        data = {"label": "SonarQube", "location": f"{SERVER}/", "secret": TOKEN, "minimum_severity": "Info",
                "enabled": True, "sync_interval_hours": 24, "sync_time": time(0, 15), "discovery_interval_hours": 24,
                "discovery_time": time(0, 0), "auto_map": False, "issue_types": EVERY_TYPE, "organization": "",
                **options}
        return services.save_connector(get_spec("sonarqube"), data, user=self.admin)

    def run_operation(self, connector, operation, fake, user=None, *, check_requests=True):
        with patch.object(requests.Session, "request", autospec=True, side_effect=fake):
            op = services.request_operation(connector, operation, user=user or self.admin)
            op = services.execute_operation(op.id)
        if check_requests:  # False: the test checks the outcome first, then calls fake.assert_complete itself
            fake.assert_complete(self)
        return op

    def mapped(self, connector, name="Alpha Service"):
        record = UpstreamRecord.objects.create(connector=connector, vendor_id=PROJECT, vendor_name=name)
        product = Product.objects.create(name=name, prod_type=self.prod_type, description=name)
        services.map_record(record, product=product)
        return product

    def findings(self, product, **filters):
        return {f.unique_id_from_tool: f for f in Finding.objects.filter(test__engagement__product=product, **filters)}

    def full_sync(self, connector):
        op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake([*issues(), *hotspots()]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        return op


class SonarQubeDiscoveryTest(SonarQubeWorldMixin, DojoTestCase):

    def test_discovery_lists_projects_across_pages_with_attributes(self):
        connector = self.make_sonarqube()
        op = self.run_operation(connector, OperationType.DISCOVER, SonarQubeFake(components()))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.summary["visible"], 3)
        records = {r.vendor_id: r for r in connector.records.all()}
        self.assertEqual(set(records), {"mock-project-alpha", "mock-project-beta", "mock-project-gamma"})
        alpha = records["mock-project-alpha"]
        self.assertEqual((alpha.vendor_name, alpha.vendor_key_2, alpha.state), ("Alpha Service", "", RecordState.NEW))
        self.assertEqual(alpha.attributes, {"COMPONENT_KEY": "mock-project-alpha", "ORGANIZATION_KEY": "mock-org",
                                            "COMPONENT_NAME": "Alpha Service"})
        self.assertEqual(records["mock-project-gamma"].vendor_name, "Gamma Portal")

    def test_invalid_token_fails_discovery_and_writes_no_record(self):
        connector = self.make_sonarqube()
        op = self.run_operation(connector, OperationType.DISCOVER,
                                SonarQubeFake([anonymous_user(), anonymous_user(auth="basic")],
                                              preamble=[server_version()]))

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, [("SonarQube did not accept the token. Generate a new user token and save it on "
                                      "the connector.")])
        self.assertTrue(op.summary["auth_refused"])
        self.assertEqual(connector.records.count(), 0)


class SonarQubeSyncTest(SonarQubeWorldMixin, DojoTestCase):

    def test_sync_imports_issues_and_hotspots_across_pages_with_severities(self):
        connector = self.make_sonarqube()
        product = self.mapped(connector)
        op = self.full_sync(connector)

        found = self.findings(product)
        self.assertEqual(set(found), {"mock-issue-0001", "mock-issue-0002", "mock-issue-0003",
                                      "hotspot:mock-hotspot-0001"})
        self.assertEqual(op.findings_new, 4)
        self.assertEqual({k: f.severity for k, f in found.items()},
                         {"mock-issue-0001": "Critical", "mock-issue-0002": "Medium", "mock-issue-0003": "Low",
                          "hotspot:mock-hotspot-0001": "High"})
        cmd = found["mock-issue-0001"]
        # Finding.save title-cases titles
        self.assertEqual((cmd.title.casefold(), cmd.file_path, cmd.line, cmd.vuln_id_from_tool, cmd.static_finding),
                         (CMD.casefold(), "src/main/Cmd.java", 42, "java:S2076", True))
        self.assertTrue(cmd.description.startswith(CMD))
        self.assertIn(f"{SERVER}/project/issues?id={PROJECT}&issues=mock-issue-0001&open=mock-issue-0001",
                      cmd.references)
        self.assertIn("**Status:** CONFIRMED", found["mock-issue-0002"].description)
        hotspot = found["hotspot:mock-hotspot-0001"]
        self.assertEqual((hotspot.title.casefold(), hotspot.file_path, hotspot.line, hotspot.vuln_id_from_tool),
                         (HASH.casefold(), "src/main/Hash.java", 23, "java:S4790"))
        self.assertIn("weak-cryptography", hotspot.description)
        self.assertIn(f"{SERVER}/security_hotspots?id={PROJECT}&hotspots=mock-hotspot-0001", hotspot.references)
        test = Test.objects.get(engagement__product=product)
        self.assertEqual(test.test_type.name, "SonarQube - Connectors Import")
        self.assertEqual(test.deduplication_algorithm, "unique_id_from_tool")

    def test_empty_project_imports_nothing_and_succeeds(self):
        connector = self.make_sonarqube()
        product = self.mapped(connector)
        op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake(
            [get(ISSUES, {**ISSUE_PARAMS, "p": 1}, "issues_empty.json"), *hotspots("hotspots_empty.json")]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(self.findings(product), {})

    def test_rerun_is_idempotent(self):
        connector = self.make_sonarqube()
        product = self.mapped(connector)
        self.full_sync(connector)
        ids = {k: f.id for k, f in self.findings(product).items()}

        op = self.full_sync(connector)

        self.assertEqual((op.findings_new, op.findings_closed, op.findings_untouched), (0, 0, 4))
        self.assertEqual({k: f.id for k, f in self.findings(product).items()}, ids)
        self.assertEqual(Test.objects.filter(engagement__product=product).count(), 1)

    def test_closed_issue_and_reviewed_hotspot_are_mitigated_next_sync(self):
        connector = self.make_sonarqube()
        product = self.mapped(connector)
        self.full_sync(connector)

        # Issue 0003 was resolved (resolved=false leaves it out) and the hotspot was reviewed (status=TO_REVIEW too)
        page1 = load("issues_page1.json")
        page1["paging"]["total"] = 2
        op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake(
            [get(ISSUES, {**ISSUE_PARAMS, "p": 1}, page1), *hotspots("hotspots_empty.json")]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.findings_closed, 2)
        self.assertEqual(set(self.findings(product, active=True)), {"mock-issue-0001", "mock-issue-0002"})
        closed = self.findings(product, active=False)
        self.assertEqual(set(closed), {"mock-issue-0003", "hotspot:mock-hotspot-0001"})
        self.assertTrue(all(f.is_mitigated for f in closed.values()))

    def test_failed_page_fails_the_record_and_changes_nothing(self):
        connector = self.make_sonarqube()
        product = self.mapped(connector)
        self.full_sync(connector)

        op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake(
            [get(ISSUES, {**ISSUE_PARAMS, "p": 1}, "issues_page1.json"),
             get(ISSUES, {**ISSUE_PARAMS, "p": 2}, {"errors": [{"msg": "boom"}]}, 500)]))

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(len(op.errors), 1)
        self.assertIn("API request failed with status 500", op.errors[0])
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(len(self.findings(product, active=True)), 4)

    def test_malformed_json_fails_the_record_and_changes_nothing(self):
        connector = self.make_sonarqube()
        product = self.mapped(connector)
        self.full_sync(connector)

        for bad in (get(ISSUES, {**ISSUE_PARAMS, "p": 1}, raw=b"<html>proxy error</html>"),
                    get(ISSUES, {**ISSUE_PARAMS, "p": 1}, {"paging": {"pageIndex": 1, "pageSize": 2, "total": 1}})):
            with self.subTest(bad=bad):
                op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake([bad]))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(len(op.errors), 1)
                self.assertEqual(op.findings_closed, 0)
                self.assertEqual(len(self.findings(product, active=True)), 4)
        self.assertIn("SonarQube returned an unexpected response", op.errors[0])

    def test_auth_error_fails_the_sync_and_the_token_is_never_logged(self):
        connector = self.make_sonarqube()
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
            op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake(
                [get(ISSUES, {**ISSUE_PARAMS, "p": 1}, "error_unauthorized.json", 401)]))
        finally:
            for logger in loggers:
                logger.removeHandler(handler)

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, ["Authentication failed (401)."])
        self.assertTrue(op.summary["auth_refused"])
        self.assertEqual(op.findings_closed, 0)
        self.assertEqual(len(self.findings(product, active=True)), 4)
        formatter = logging.Formatter()
        logged = "\n".join(formatter.format(r) for r in records)
        self.assertIn("dojo.pro.connectors.services", {r.name for r in records})  # the failed run was logged
        self.assertNotIn(TOKEN, logged)
        self.assertNotIn(TOKEN, json.dumps([op.errors, op.warnings, op.summary]))

    def test_rate_limit_is_retried_after_retry_after(self):
        connector = self.make_sonarqube()
        product = self.mapped(connector)
        limited = get(ISSUES, {**ISSUE_PARAMS, "p": 2}, {"errors": [{"msg": "Too many requests"}]}, 429,
                      {"Retry-After": "0"})
        op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake(
            [issues()[0], limited, issues()[1], *hotspots()]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(len(self.findings(product)), 4)

    def test_persistent_rate_limit_fails_the_record_and_defers_the_rest(self):
        connector = self.make_sonarqube()
        product = self.mapped(connector)
        second = UpstreamRecord.objects.create(connector=connector, vendor_id="mock-project-beta",
                                               vendor_name="Beta Library")
        services.map_record(second, product=Product.objects.create(name="Beta", prod_type=self.prod_type,
                                                                   description="b"))
        # Synced before, so Alpha (never synced) runs first and Beta is the one deferred
        UpstreamRecord.objects.filter(pk=second.pk).update(last_synced_at=timezone.now())
        limited = [get(ISSUES, {**ISSUE_PARAMS, "p": 1}, {"errors": [{"msg": "Too many requests"}]}, 429,
                       {"Retry-After": "0"}) for _ in range(3)]
        op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake(limited))

        self.assertNotEqual(op.status, OperationStatus.SUCCESS)
        self.assertEqual(len(op.errors), 1)
        self.assertIn("Rate limit exceeded", op.errors[0])
        self.assertEqual(op.summary["deferred"], 1)
        self.assertEqual(self.findings(product), {})

    def test_more_than_10000_results_fails_with_a_narrowing_message(self):
        connector = self.make_sonarqube()
        product = self.mapped(connector)
        page1 = load("issues_page1.json")
        page1["paging"]["total"] = 10001
        op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake([get(ISSUES, {**ISSUE_PARAMS, "p": 1},
                                                                                  page1)]))

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(len(op.errors), 1)
        self.assertIn("SonarQube reports 10001 issues for Alpha Service; its API returns at most 10,000. Select fewer "
                      "Security Issue Types", op.errors[0])
        self.assertEqual(self.findings(product), {})

    def test_selected_issue_types_decide_the_requests(self):
        product_hotspots = None
        for types, expected in ((["HOTSPOT"], hotspots()),
                                (["VULNERABILITY"], issues(types="VULNERABILITY")),
                                (["CODE_SMELL", "VULNERABILITY"], issues(types="VULNERABILITY,CODE_SMELL"))):
            with self.subTest(types=types):
                connector = self.make_sonarqube(label=f"SonarQube {types}", issue_types=types)
                product = self.mapped(connector, name=f"Alpha {types}")
                op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake(expected))
                self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
                if types == ["HOTSPOT"]:
                    product_hotspots = product
        self.assertEqual(set(self.findings(product_hotspots)), {"hotspot:mock-hotspot-0001"})

    def test_minimum_severity_drops_lower_findings(self):
        connector = self.make_sonarqube(minimum_severity="High")
        product = self.mapped(connector)
        self.full_sync(connector)
        self.assertEqual(set(self.findings(product)), {"mock-issue-0001", "hotspot:mock-hotspot-0001"})


class SonarQubeConfigurationTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SeededBehaviourSettingsMixin,
                                 SonarQubeWorldMixin, DojoTestCase):

    def form(self, **overrides):
        data = {"secret": TOKEN, "location": f"{SERVER}/", "label": "SonarQube", "minimum_severity": "Info",
                "enabled": "on", "issue_types": ["VULNERABILITY", "HOTSPOT"], "organization": "",
                "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM", **overrides}
        return {k: v for k, v in data.items() if v is not None}

    def test_catalog_offers_sonarqube_with_pro_defaults(self):
        self.client.force_login(self.admin)
        new_url = reverse("pro_connectors_upstream_new", kwargs={"key": "sonarqube"})
        listing = self.client.get(reverse("pro_connectors_upstream"))
        new = self.client.get(new_url)

        self.assertEqual((listing.status_code, new.status_code), (200, 200))
        entry = next(s for s in catalog() if s.key == "sonarqube")
        self.assertTrue(entry.available)
        self.assertContains(listing, new_url)
        form = new.context["form"]
        self.assertEqual(form["issue_types"].value(), ["VULNERABILITY", "HOTSPOT"])
        self.assertEqual(form["minimum_severity"].value(), "Info")
        self.assertEqual(dict(form.fields["issue_types"].choices),
                         {"VULNERABILITY": "Security Vulnerabilities", "HOTSPOT": "Security Hotspots",
                          "BUG": "Bugs", "CODE_SMELL": "Code Smells"})

    def test_location_is_normalised_and_must_use_https(self):
        spec = get_spec("sonarqube")
        for given, stored in ((f"{SERVER}/", SERVER), (f"{SERVER}/api", SERVER), (f" {SERVER}/api/ ", SERVER),
                              ("https://sq.example.com/sonar/", "https://sq.example.com/sonar")):
            with self.subTest(given=given):
                form = UpstreamConnectorForm(self.form(location=given), spec=spec, user=self.admin)
                self.assertTrue(form.is_valid(), form.errors)
                self.assertEqual(form.cleaned_data["location"], stored)
        form = UpstreamConnectorForm(self.form(location="http://sonarqube.example.com"), spec=spec, user=self.admin)
        self.assertFalse(form.is_valid())
        self.assertIn("must use https", str(form.errors["location"]))

    def test_sonarcloud_requires_the_organization_and_sends_it(self):
        spec = get_spec("sonarqube")
        form = UpstreamConnectorForm(self.form(location="https://sonarcloud.io/"), spec=spec, user=self.admin)
        self.assertFalse(form.is_valid())
        self.assertEqual(form.errors["organization"], ["SonarCloud needs the organization key."])

        connector = self.make_sonarqube(location="https://sonarcloud.io", organization="mock-org")
        cloud = "https://sonarcloud.io/api"
        # SonarQube Cloud is not probed for a server version: Bearer and the current parameters. Its
        # api/components/search ("Search for projects") documents organization, p, ps and q, and no qualifiers
        # (https://sonarcloud.io/api/webservices/list, read 2026-12-14), so none is sent.
        fake = SonarQubeFake([get(f"{cloud}/users/current", None, "users_current.json"),
                              *[dict(e, url=e["url"].replace(API, cloud))
                                for e in components(qualifiers=None, organization="mock-org")]],
                             preamble=[])
        op = self.run_operation(connector, OperationType.DISCOVER, fake)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(connector.records.count(), 3)

    def test_secret_is_write_only(self):
        connector = self.make_sonarqube()
        self.assertNotIn(TOKEN, connector.secret)
        self.client.force_login(self.admin)
        edit_url = reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})
        for url in (edit_url, reverse("pro_connectors_upstream"),
                    reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id})):
            page = self.client.get(url)
            self.assertEqual(page.status_code, 200)
            self.assertNotContains(page, TOKEN)
            self.assertNotContains(page, connector.secret)
        stored = connector.secret
        self.client.post(edit_url, self.form(secret="", label="Renamed"))
        connector.refresh_from_db()
        self.assertEqual((connector.label, connector.secret), ("Renamed", stored))

    def test_permissions_rbac_off_and_on(self):
        for rbac in (False, True):
            with self.subTest(rbac=rbac), override_settings(PRO_RBAC_ENABLED=rbac):
                if rbac:
                    if not shadow.is_installed():
                        shadow.install()
                        self.addCleanup(shadow.uninstall)
                    mark_switched_over()
                connector = self.make_sonarqube(label=f"SonarQube rbac={rbac}")
                product = self.mapped(connector, name=f"Alpha rbac={rbac}")
                before = UpstreamOperation.objects.count()
                for user in (self.reader, self.outsider):
                    self.client.force_login(user)
                    for url in (reverse("pro_connectors_upstream_new", kwargs={"key": "sonarqube"}),
                                reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})):
                        assert_denied(self, self.client.get(url))
                    assert_denied(self, self.client.post(
                        reverse("pro_connectors_upstream_run", kwargs={"cid": connector.id, "operation": "sync"})))
                self.assertEqual(UpstreamOperation.objects.count(), before)
                self.client.force_login(self.admin)
                self.assertEqual(self.client.get(reverse("pro_connectors_upstream_new",
                                                         kwargs={"key": "sonarqube"})).status_code, 200)
                # A run attributed to a user who may not import into the asset contacts nobody and imports nothing
                fake = SonarQubeFake([], preamble=[])
                op = self.run_operation(connector, OperationType.SYNC, fake, user=self.outsider)
                self.assertEqual(op.errors, [(f"Alpha rbac={rbac}: pro-outsider is not allowed to import findings into "
                                              f"Alpha rbac={rbac}.")])
                self.assertEqual(fake.made, [])
                self.assertEqual(self.findings(product), {})

    def test_page_query_counts_do_not_grow_with_connectors_or_records(self):
        self.client.force_login(self.admin)
        first = self.make_sonarqube(label="one")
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
            other = self.make_sonarqube(label=f"more {n}")
            self.mapped(other, name=f"More {n}")
            UpstreamRecord.objects.create(connector=first, vendor_id=f"extra-{n}", vendor_name=f"Extra {n}")
        self.assertEqual(count(), baseline)


class SonarQubeEgressTest(SonarQubeWorldMixin, DojoTestCase):

    real_egress = True

    def test_blocked_host_is_refused_by_the_egress_policy(self):
        connector = self.make_sonarqube(location="https://10.0.0.5")
        for operation in (OperationType.DISCOVER, OperationType.SYNC):
            with self.subTest(operation=operation):
                if operation == OperationType.SYNC:
                    self.mapped(connector)
                fake = SonarQubeFake([], preamble=[])
                op = self.run_operation(connector, operation, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertTrue(op.errors[0].startswith("The location was refused:"), op.errors)
                self.assertEqual(fake.made, [])


class RetiredSonarQubeConnectorTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SeededBehaviourSettingsMixin,
                                    SonarQubeWorldMixin, DojoTestCase):

    """A SonarQube connector saved before upstream 3.6.0, as pro_connectors 0015 left it."""

    def setUp(self):
        super().setUp()
        self.connector = UpstreamConnector.objects.create(
            connector_key="sonarqube", label="Legacy SonarQube", location=API, created_by=self.admin,
            secret=dojo_crypto_encrypt(TOKEN), options={"hotspots": True})
        self.product = Product.objects.create(name="Alpha Service", prod_type=self.prod_type, description="a")
        self.engagement = Engagement.objects.create(
            name="SonarQube Connector - Legacy SonarQube", product=self.product, target_start=timezone.now(),
            target_end=timezone.now())
        old_type, _ = Test_Type.objects.get_or_create(name="SonarQube API Import")
        self.old_test = Test.objects.create(engagement=self.engagement, test_type=old_type,
                                            scan_type="SonarQube API Import", title="Alpha Service",
                                            target_start=timezone.now(), target_end=timezone.now())
        self.record = UpstreamRecord.objects.create(
            connector=self.connector, vendor_id=PROJECT, vendor_name="Alpha Service", state=RecordState.GOOD,
            product=self.product, engagement=self.engagement, mapped_at=timezone.now())
        UpstreamRecordTest.objects.create(record=self.record, subtype="default", test=self.old_test,
                                          imported_at=timezone.now())
        self.kept = self.old_finding("mock-issue-0001", "Old wording of the command injection issue", "Critical")
        self.gone = self.old_finding("hotspot:mock-hotspot-0009", "An old hotspot", "Low")

    def old_finding(self, uid, title, severity):
        finding = Finding(test=self.old_test, title=title, severity=severity, unique_id_from_tool=uid,
                          reporter=self.admin, active=True, verified=False, description="d", static_finding=True)
        finding.save(dedupe_option=False)
        return finding

    def test_edit_form_opens_and_asks_for_the_issue_types(self):
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_edit", kwargs={"cid": self.connector.id})
        page = self.client.get(url)

        self.assertEqual(page.status_code, 200)
        form = page.context["form"]
        self.assertEqual(form["location"].value(), API)
        self.assertFalse(form["issue_types"].value())
        self.assertContains(page, "Not set for this connector yet: choose a value.")
        self.assertNotContains(page, TOKEN)

        data = {"location": API, "label": "Legacy SonarQube", "minimum_severity": "Info", "enabled": "on",
                "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM"}
        refused = self.client.post(url, data)
        self.assertEqual(refused.status_code, 200)
        self.assertIn("issue_types", refused.context["form"].errors)
        self.client.post(url, {**data, "issue_types": ["VULNERABILITY", "HOTSPOT"]})
        self.connector.refresh_from_db()
        self.assertEqual(self.connector.location, SERVER)
        self.assertEqual(self.connector.options["issue_types"], ["VULNERABILITY", "HOTSPOT"])
        self.assertEqual(self.connector.label, "Legacy SonarQube")

    def test_sync_before_the_issue_types_are_chosen_contacts_nobody_and_changes_nothing(self):
        fake = SonarQubeFake([], preamble=[])
        op = self.run_operation(self.connector, OperationType.SYNC, fake)

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, [("Alpha Service [SonarQube]: Choose the Security Issue Types on the connector's "
                                      "edit page before it can sync.")])
        self.assertEqual(fake.made, [])
        self.assertEqual(Finding.objects.filter(test=self.old_test, active=True).count(), 2)

    def test_first_native_sync_reimports_into_the_existing_test(self):
        self.connector.options = {"hotspots": True, "issue_types": EVERY_TYPE, "organization": ""}
        self.connector.save(update_fields=["options"])
        op = self.run_operation(self.connector, OperationType.SYNC, SonarQubeFake([*issues(), *hotspots()]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(Test.objects.filter(engagement__product=self.product).count(), 1)
        self.assertEqual(UpstreamRecordTest.objects.get(record=self.record).test_id, self.old_test.id)
        self.kept.refresh_from_db()
        self.gone.refresh_from_db()
        self.assertTrue(self.kept.active)  # matched by its issue key, though its title changed
        self.assertFalse(self.gone.active)
        self.assertTrue(self.gone.is_mitigated)
        self.assertEqual(set(Finding.objects.filter(test=self.old_test, active=True)
                             .values_list("unique_id_from_tool", flat=True)),
                         {"mock-issue-0001", "mock-issue-0002", "mock-issue-0003", "hotspot:mock-hotspot-0001"})
        self.assertEqual(op.findings_new, 3)

    def test_moving_the_location_to_another_host_needs_the_secret_again(self):
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_edit", kwargs={"cid": self.connector.id})
        data = {"location": "https://sonarqube.other.example.com", "label": "Legacy SonarQube",
                "minimum_severity": "Info", "enabled": "on", "issue_types": ["VULNERABILITY"],
                "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM"}
        refused = self.client.post(url, data)
        self.assertEqual(refused.status_code, 200)
        self.assertEqual(refused.context["form"].errors["secret"],
                         ["Enter the secret again to send it to a different location host."])
        self.connector.refresh_from_db()
        self.assertEqual(self.connector.location, API)
        self.client.post(url, {**data, "secret": "squ_rotated000000000000000000000000000000"})
        self.connector.refresh_from_db()
        self.assertEqual(self.connector.location, "https://sonarqube.other.example.com")


def issue_page(*issues_, total=None):
    """One issues page holding exactly these items (page 1 of 1 unless total says more)."""
    page = load("issues_page1.json")
    page["issues"] = list(issues_)
    page["paging"]["total"] = len(issues_) if total is None else total
    return page


def first_issue(**changes):
    issue = load("issues_page1.json")["issues"][0]
    issue.update(changes)
    return issue


class SonarQubeUntrustedDataTest(SonarQubeWorldMixin, DojoTestCase):

    """Review fixes (Antigravity): vendor JSON never crashes a reimport half-way or closes findings by mistake."""

    def synced(self):
        connector = self.make_sonarqube(issue_types=["VULNERABILITY", "BUG", "CODE_SMELL"])
        product = self.mapped(connector)
        op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake(issues()))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        return connector, product

    def sync_page(self, connector, page):
        return self.run_operation(connector, OperationType.SYNC,
                                  SonarQubeFake([get(ISSUES, {**ISSUE_PARAMS, "p": 1}, page)]))

    def assert_nothing_changed(self, op, product):
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(set(self.findings(product, active=True)),
                         {"mock-issue-0001", "mock-issue-0002", "mock-issue-0003"})

    def test_hostile_fields_are_cleaned_and_the_finding_imported(self):
        connector, product = self.synced()
        long_path = "src/" + "d/" * 2500 + "F.java"
        hostile = first_issue(
            key="mock-issue-0009", tags="injection", impacts={"softwareQuality": "SECURITY"}, rule="r" * 600,
            component=f"{PROJECT}:{long_path}", line=2**31, message="Bad\x00 command", severity="BLOCKER",
            creationDate="2026-10-01" + "x" * 100, project=PROJECT, type="VULNERABILITY", status=["OPEN"],
        )
        op = self.sync_page(connector, issue_page(hostile, first_issue(key="mock-issue-0002\x00")))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        found = self.findings(product, active=True)
        # 0009 is new (a reimport never rewrites a matched finding's fields); 0002 matches despite the NUL byte
        self.assertEqual(set(found), {"mock-issue-0009", "mock-issue-0002"})
        finding = found["mock-issue-0009"]
        self.assertEqual(len(finding.file_path), 4000)
        self.assertEqual(finding.vuln_id_from_tool, "r" * 500)
        self.assertIsNone(finding.line)
        self.assertNotIn("\x00", finding.title + finding.description)
        self.assertEqual(finding.title.casefold(), "bad command")
        self.assertNotIn("i, n, j", finding.description)
        self.assertNotIn("**Tags:**", finding.description)
        self.assertNotIn("**Impacts:**", finding.description)
        self.assertNotIn("['OPEN']", finding.description)
        self.assertEqual([t.name for t in finding.tags.all()], ["vulnerability"])

    def test_unusable_key_fails_the_record_before_the_import(self):
        connector, product = self.synced()
        for key in ("   ", "k" * 501, None, 7):
            with self.subTest(key=key if not isinstance(key, str) else key[:10]):
                op = self.sync_page(connector, issue_page(first_issue(key=key)))
                self.assert_nothing_changed(op, product)
                self.assertIn("SonarQube returned an issue without a usable key", op.errors[0])
        hotspot = load("hotspots_page1.json")
        hotspot["hotspots"][0]["key"] = "h" * 493  # "hotspot:" makes it 501
        connector.options = {**connector.options, "issue_types": ["HOTSPOT"]}
        connector.save(update_fields=["options"])
        op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake(hotspots(hotspot)))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertIn("SonarQube returned a hotspot without a usable key", op.errors[0])
        self.assertEqual(op.findings_closed, 0)

    def test_untrustworthy_paging_fails_the_record_and_closes_nothing(self):
        connector, product = self.synced()
        cases = {
            "negative total": [get(ISSUES, {**ISSUE_PARAMS, "p": 1}, issue_page(total=-1))],
            "boolean total": [get(ISSUES, {**ISSUE_PARAMS, "p": 1}, issue_page(total=True))],
            "empty page before the total": [
                get(ISSUES, {**ISSUE_PARAMS, "p": 1}, "issues_page1.json"),
                get(ISSUES, {**ISSUE_PARAMS, "p": 2}, issue_page(total=3))],
            "non-object item": [get(ISSUES, {**ISSUE_PARAMS, "p": 1},
                                    issue_page(first_issue(), "mock-issue-0002", total=2))],
        }
        for name, table in cases.items():
            with self.subTest(name):
                op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake(table))
                self.assert_nothing_changed(op, product)
                self.assertIn("SonarQube returned an unexpected response from /api/issues/search", op.errors[0])

    def test_unusable_retry_after_defers_without_retrying(self):
        connector = self.make_sonarqube(issue_types=["VULNERABILITY", "BUG", "CODE_SMELL"])
        self.mapped(connector)
        second = UpstreamRecord.objects.create(connector=connector, vendor_id="mock-project-beta",
                                               vendor_name="Beta Library")
        services.map_record(second, product=Product.objects.create(name="Beta", prod_type=self.prod_type,
                                                                   description="b"))
        UpstreamRecord.objects.filter(pk=second.pk).update(last_synced_at=timezone.now())
        for value in ("NaN", "inf", "-1", "61", "Wed, 21 Oct 2026 07:28:00 GMT"):
            with self.subTest(retry_after=value):
                fake = SonarQubeFake([get(ISSUES, {**ISSUE_PARAMS, "p": 1}, {"errors": [{"msg": "slow down"}]}, 429,
                                          {"Retry-After": value})])
                op = self.run_operation(connector, OperationType.SYNC, fake)
                self.assertEqual(len(fake.made), 3)  # the version probe, the credential check, one 429
                self.assertEqual(len(op.errors), 1)
                self.assertIn("Rate limit exceeded", op.errors[0])
                self.assertEqual(op.summary["deferred"], 1)


class SonarQubeHardeningTest(SonarQubeWorldMixin, DojoTestCase):

    """Review fixes (Antigravity), non-blocking: location, discovery, options and redaction."""

    def form(self, **overrides):
        return SonarQubeConfigurationTest.form(self, **overrides)

    def test_location_refuses_bad_ports_whitespace_and_control_characters(self):
        spec = get_spec("sonarqube")
        for location in ("https://sq.example.com:99999", "https://sq.example.com:0", "https://sq.exa mple.com",
                         "https://sq.example.com/a\tb", "https://sq.example.com/a\x7fb"):
            with self.subTest(location=location):
                form = UpstreamConnectorForm(self.form(location=location), spec=spec, user=self.admin)
                self.assertFalse(form.is_valid())
                self.assertIn("location", form.errors)
        form = UpstreamConnectorForm(self.form(location="HTTPS://sq.example.com:8443/"), spec=spec, user=self.admin)
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(form.cleaned_data["location"], "https://sq.example.com:8443")

    def test_sonarcloud_with_a_trailing_dot_still_needs_the_organization(self):
        form = UpstreamConnectorForm(self.form(location="https://sonarcloud.io./"), spec=get_spec("sonarqube"),
                                     user=self.admin)
        self.assertFalse(form.is_valid())
        self.assertEqual(form.errors["organization"], ["SonarCloud needs the organization key."])

    def test_discovery_over_the_project_cap_fails_and_writes_nothing(self):
        connector = self.make_sonarqube()
        with patch("dojo.pro.connectors.fetchers.sonarqube.MAX_PROJECTS", 2):
            op = self.run_operation(connector, OperationType.DISCOVER, SonarQubeFake(components()))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertIn("more than 2 projects", op.errors[0])
        self.assertEqual(connector.records.count(), 0)

    def test_discovery_skips_components_without_a_string_key(self):
        connector = self.make_sonarqube()
        page1 = load("components_page1.json")
        page1["components"][1]["key"] = 12
        page1["components"][0]["name"] = ["Alpha"]
        fake = SonarQubeFake([get(f"{API}/components/search", {"qualifiers": "TRK", "ps": 2, "p": 1}, page1),
                              components()[1]])
        op = self.run_operation(connector, OperationType.DISCOVER, fake)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        records = {r.vendor_id: r.vendor_name for r in connector.records.all()}
        self.assertEqual(records, {"mock-project-alpha": "mock-project-alpha", "mock-project-gamma": "Gamma Portal"})

    def test_unknown_issue_types_refuse_the_sync(self):
        connector = self.make_sonarqube()
        self.mapped(connector)
        for stored in (["BOGUS"], ["", "vulnerability"], "VULNERABILITY"):
            with self.subTest(stored=stored):
                connector.options = {**connector.options, "issue_types": stored}
                connector.save(update_fields=["options"])
                fake = SonarQubeFake([], preamble=[])
                op = self.run_operation(connector, OperationType.SYNC, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertIn("Choose the Security Issue Types", op.errors[0])
                self.assertEqual(fake.made, [])

    def test_sonarqube_tokens_are_redacted(self):
        from dojo.pro.diagnostics.services import redact_text  # noqa: PLC0415 -- local to the test

        for token in (TOKEN, "sqa_0123456789abcdef0123456789abcdef01234567",
                      "sqp_0123456789abcdef0123456789abcdef01234567"):
            with self.subTest(token=token[:4]):
                text, redacted = redact_text(f"SonarQube said {token} was refused")
                self.assertTrue(redacted)
                self.assertNotIn(token, text)


class SonarQubeAccessTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SeededBehaviourSettingsMixin,
                          SonarQubeWorldMixin, DojoTestCase):

    def test_discover_and_configuration_posts_are_denied_rbac_off_and_on(self):
        for rbac in (False, True):
            with self.subTest(rbac=rbac), override_settings(PRO_RBAC_ENABLED=rbac):
                if rbac:
                    if not shadow.is_installed():
                        shadow.install()
                        self.addCleanup(shadow.uninstall)
                    mark_switched_over()
                connector = self.make_sonarqube(label=f"SonarQube {rbac}")
                data = SonarQubeConfigurationTest.form(self, label=f"sneaky {rbac}")
                before = (UpstreamConnector.objects.count(), UpstreamOperation.objects.count())
                for user in (self.reader, self.outsider):
                    self.client.force_login(user)
                    assert_denied(self, self.client.post(
                        reverse("pro_connectors_upstream_new", kwargs={"key": "sonarqube"}), data))
                    assert_denied(self, self.client.post(
                        reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id}), data))
                    assert_denied(self, self.client.post(
                        reverse("pro_connectors_upstream_run", kwargs={"cid": connector.id, "operation": "discover"})))
                self.assertEqual((UpstreamConnector.objects.count(), UpstreamOperation.objects.count()), before)
                connector.refresh_from_db()
                self.assertEqual(connector.label, f"SonarQube {rbac}")


LEGACY_ISSUE_PARAMS = {"componentKeys": PROJECT, "types": ALL_TYPES, "resolved": "false", "ps": 2}
LEGACY_HOTSPOT_PARAMS = {"projectKey": PROJECT, "status": "TO_REVIEW", "ps": 2}


def pulls(*, legacy=False, auth="bearer"):
    """A full pull of PROJECT: both issue pages and the hotspot page, with the parameters and scheme a server takes."""
    issue_params, hotspot_params = (LEGACY_ISSUE_PARAMS, LEGACY_HOTSPOT_PARAMS) if legacy else (ISSUE_PARAMS,
                                                                                                HOTSPOT_PARAMS)
    return [get(ISSUES, {**issue_params, "p": 1}, "issues_page1.json", auth=auth),
            get(ISSUES, {**issue_params, "p": 2}, "issues_page2.json", auth=auth),
            get(HOTSPOTS, {**hotspot_params, "p": 1}, "hotspots_page1.json", auth=auth)]


class SonarQubeServerVersionTest(SonarQubeWorldMixin, DojoTestCase):

    """
    Owner decision 2026-12-09: SonarQube Server before 10.2 (and before 10.0) works too. The run reads api/server/version
    once; before 10.2 it sends componentKeys / projectKey, before 10.0 the token as HTTP Basic user with no password.
    """

    def sync(self, connector, table, preamble):
        op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake(table, preamble=preamble))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        return op

    def assert_full_pull(self, product):
        self.assertEqual(set(self.findings(product)), {"mock-issue-0001", "mock-issue-0002", "mock-issue-0003",
                                                       "hotspot:mock-hotspot-0001"})

    def test_sonarcloud_searches_with_its_own_parameter_names(self):
        """
        Owner decision 2026-12-10 ("match Pro"; Pro's SonarQube page names no parameters, so SonarCloud's own Web
        API decides). https://sonarcloud.io/api/webservices/list (read 2026-12-10): api/issues/search takes
        componentKeys and organization (no "components"); api/hotspots/search takes projectKey (no "project",
        no organization).
        """
        connector = self.make_sonarqube(location="https://sonarcloud.io", organization="mock-org")
        product = self.mapped(connector)
        cloud = "https://sonarcloud.io/api"
        table = [dict(e, url=e["url"].replace(API, cloud)) for e in pulls(legacy=True)]
        table[0]["params"] = {**table[0]["params"], "organization": "mock-org"}
        table[1]["params"] = {**table[1]["params"], "organization": "mock-org"}
        op = self.sync(connector, table, preamble=[get(f"{cloud}/users/current", None, "users_current.json")])
        self.assert_full_pull(product)
        self.assertEqual(op.findings_new, 4)

    def test_sonarqube_9_9_lts_gets_basic_token_auth_and_the_legacy_parameters(self):
        connector = self.make_sonarqube()
        op = self.run_operation(connector, OperationType.DISCOVER, SonarQubeFake(
            [dict(e, auth="basic") for e in components()],
            preamble=[server_version("9.9.4.87374"), current_user(auth="basic")]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(connector.records.count(), 3)

        product = Product.objects.create(name="Alpha Service", prod_type=self.prod_type, description="a")
        services.map_record(connector.records.get(vendor_id=PROJECT), product=product)
        op = self.sync(connector, pulls(legacy=True, auth="basic"),
                       [server_version("9.9.4.87374"), current_user(auth="basic")])
        self.assertEqual(op.findings_new, 4)
        self.assert_full_pull(product)

    def test_sonarqube_10_0_and_10_1_get_bearer_and_the_legacy_parameters(self):
        for version in ("10.0.0.68432", "10.1.0.73491"):
            with self.subTest(version=version):
                connector = self.make_sonarqube(label=f"SonarQube {version}")
                product = self.mapped(connector, name=f"Alpha {version}")
                self.sync(connector, pulls(legacy=True), [server_version(version), current_user()])
                self.assert_full_pull(product)

    def test_sonarqube_10_2_and_later_get_bearer_and_the_current_parameters(self):
        for version in ("10.2.0.77647", "10.8.1.101195", "2025.1.0.102418", "25.1.0.102122"):
            with self.subTest(version=version):
                connector = self.make_sonarqube(label=f"SonarQube {version}")
                product = self.mapped(connector, name=f"Alpha {version}")
                self.sync(connector, pulls(), [server_version(version), current_user()])
                self.assert_full_pull(product)

    def test_the_version_is_read_once_per_run(self):
        connector = self.make_sonarqube(issue_types=["VULNERABILITY", "BUG", "CODE_SMELL"])
        product = self.mapped(connector)
        beta = UpstreamRecord.objects.create(connector=connector, vendor_id="mock-project-beta",
                                             vendor_name="Beta Library")
        services.map_record(beta, product=Product.objects.create(name="Beta", prod_type=self.prod_type,
                                                                 description="b"))
        empty_beta = load("issues_empty.json")
        # One probe and one credential check in the preamble serve both records: a second would be unexpected
        self.sync(connector, [*pulls(legacy=True)[:2],
                              get(ISSUES, {**LEGACY_ISSUE_PARAMS, "componentKeys": "mock-project-beta", "p": 1},
                                  empty_beta)],
                  [server_version("10.1.0.73491"), current_user()])
        self.assertEqual(len(self.findings(product)), 3)

    def test_refused_bearer_falls_back_to_basic_and_neither_scheme_is_logged(self):
        records = []

        class Keep(logging.Handler):
            def emit(self, record):
                records.append(record)

        handler = Keep(level=logging.DEBUG)
        loggers = [logging.getLogger(), logging.getLogger("dojo")]
        for logger in loggers:
            logger.addHandler(handler)
        try:
            ops = []
            # A 401 and an anonymous answer (isLoggedIn false) are both a refusal; an unknown version tries Bearer first
            for refusal, version in ((current_user("error_unauthorized.json", 401), server_version("10.4.1.88267")),
                                     (anonymous_user(), server_version("", status=404))):
                with self.subTest(refusal=refusal["status"]):
                    connector = self.make_sonarqube(label=f"SonarQube {refusal['status']}")
                    product = self.mapped(connector, name=f"Alpha {refusal['status']}")
                    ops.append(self.sync(connector, pulls(auth="basic"), [version, refusal, current_user(auth="basic")]))
                    self.assert_full_pull(product)
            # Both schemes refused: the token is refused, nothing is pulled
            connector = self.make_sonarqube(label="SonarQube refused")
            self.mapped(connector, name="Alpha refused")
            op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake([], preamble=[
                server_version("10.4.1.88267"), current_user("error_unauthorized.json", 401),
                current_user("error_unauthorized.json", 401, auth="basic")]))
            ops.append(op)
        finally:
            for logger in loggers:
                logger.removeHandler(handler)

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, [("SonarQube did not accept the token. Generate a new user token and save it on "
                                      "the connector.")])
        self.assertTrue(op.summary["auth_refused"])
        logged = "\n".join(logging.Formatter().format(r) for r in records)
        self.assertIn("dojo.pro.connectors.services", {r.name for r in records})
        shown = json.dumps([[o.errors, o.warnings, o.summary] for o in ops])
        for secret in (TOKEN, BASIC.split()[1], BASIC, BEARER):
            self.assertNotIn(secret, logged)
            self.assertNotIn(secret, shown)

    def test_a_rejected_current_parameter_is_retried_with_the_legacy_one(self):
        connector = self.make_sonarqube(issue_types=["HOTSPOT"])
        product = self.mapped(connector)
        rejected = get(HOTSPOTS, {**HOTSPOT_PARAMS, "p": 1},
                       {"errors": [{"msg": "Either 'projectKey' or 'hotspots' must be provided"}]}, 400)
        # The version probe fails, so the run starts with the current parameters
        self.sync(connector, [rejected, pulls(legacy=True)[2]], [server_version("", status=500), current_user()])
        self.assertEqual(set(self.findings(product)), {"hotspot:mock-hotspot-0001"})

    def test_items_of_another_project_fail_the_record_and_change_nothing(self):
        # A server that ignores the project parameter answers with every project's issues
        connector = self.make_sonarqube(issue_types=["VULNERABILITY", "BUG", "CODE_SMELL"])
        product = self.mapped(connector)
        self.sync(connector, issues(), None)
        # Another project's key, no project at all, or a null one: none is known to be this project's
        for name, change in (("another project", {"project": "mock-project-beta"}), ("missing", None),
                             ("null", {"project": None})):
            with self.subTest(name):
                page = load("issues_page1.json")
                if change is None:
                    del page["issues"][1]["project"]
                else:
                    page["issues"][1].update(change)
                op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake(
                    [get(ISSUES, {**ISSUE_PARAMS, "p": 1}, page)]))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertIn("SonarQube returned an issue of another project", op.errors[0])
                self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
                self.assertEqual(len(self.findings(product, active=True)), 3)


ANONYMOUS_SERVER = (  # a SonarQube 9.9 without forced authentication answers anyone, and ignores a bearer header
    get(f"{API}/authentication/validate", None, "authentication_validate.json", auth=None),
    get(USERS_CURRENT, None, "users_current_anonymous.json", auth=None),
    get(ISSUES, {**ISSUE_PARAMS, "p": 1}, "issues_empty.json", auth=None),
    get(HOTSPOTS, {**HOTSPOT_PARAMS, "p": 1}, "hotspots_empty.json", auth=None),
    get(f"{API}/components/search", {"qualifiers": "TRK", "ps": 2, "p": 1},
        {"paging": {"pageIndex": 1, "pageSize": 2, "total": 0}, "components": []}, auth=None),
)


class SonarQubeAnonymousAccessTest(SonarQubeWorldMixin, DojoTestCase):

    """
    Review fix (Antigravity, blocking, 2026-12-09): a token is accepted only when api/users/current says isLoggedIn.
    api/authentication/validate answers valid:true to an anonymous caller when authentication is not forced, and
    SonarQube 9.9 ignores a bearer header: trusting it ran the sync anonymously, read empty lists and closed every finding.
    """

    def test_unknown_version_on_a_9_9_server_falls_back_to_basic(self):
        for name, version in (("404", server_version("", status=404)), ("500", server_version("", status=500)),
                              ("redirect", server_version("", status=302, headers={"Location": f"{SERVER}/login"})),
                              ("403", server_version("", status=403))):
            with self.subTest(version=name):
                connector = self.make_sonarqube(label=f"SonarQube {name}")
                product = self.mapped(connector, name=f"Alpha {name}")
                fake = SonarQubeFake(pulls(auth="basic"),
                                     preamble=[version, anonymous_user(), current_user(auth="basic")],
                                     anonymous=ANONYMOUS_SERVER)
                op = self.run_operation(connector, OperationType.SYNC, fake)
                self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
                self.assertEqual(fake.anonymous_made, [])
                self.assertEqual(set(self.findings(product)), {"mock-issue-0001", "mock-issue-0002", "mock-issue-0003",
                                                               "hotspot:mock-hotspot-0001"})

    def test_no_scheme_logged_in_fails_the_sync_and_closes_nothing(self):
        connector = self.make_sonarqube()
        product = self.mapped(connector)
        # Seed the four findings (a validate answer is on offer only so the test still reaches its point if the check
        # goes back to trusting it)
        seed = SonarQubeFake(pulls(), anonymous=[ANONYMOUS_SERVER[0]])
        self.run_operation(connector, OperationType.SYNC, seed, check_requests=False)
        self.assertEqual(len(self.findings(product, active=True)), 4)

        fake = SonarQubeFake([], preamble=[server_version("", status=404), anonymous_user(),
                                           anonymous_user(auth="basic")], anonymous=ANONYMOUS_SERVER)
        op = self.run_operation(connector, OperationType.SYNC, fake, check_requests=False)

        # The outcome first: an anonymous sync would read empty lists and close all four
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(len(self.findings(product, active=True)), 4)
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, [("SonarQube did not accept the token. Generate a new user token and save it on "
                                      "the connector.")])
        self.assertTrue(op.summary["auth_refused"])
        self.assertEqual(fake.anonymous_made, [])
        fake.assert_complete(self)

    def test_no_scheme_logged_in_fails_discovery_and_marks_nothing_missing(self):
        connector = self.make_sonarqube()
        product = self.mapped(connector)
        record = connector.records.get(vendor_id=PROJECT)
        self.assertEqual(record.product_id, product.id)
        state = record.state

        fake = SonarQubeFake([], preamble=[server_version("", status=500), anonymous_user(),
                                           anonymous_user(auth="basic")], anonymous=ANONYMOUS_SERVER)
        op = self.run_operation(connector, OperationType.DISCOVER, fake, check_requests=False)

        # The outcome first: an anonymous Discover would list no project and mark the mapped record missing
        record.refresh_from_db()
        self.assertNotEqual(record.state, RecordState.MISSING)
        self.assertEqual(record.state, state)
        self.assertEqual(connector.records.count(), 1)
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertTrue(op.summary["auth_refused"])
        self.assertEqual(fake.anonymous_made, [])
        fake.assert_complete(self)


class SonarQubeVersionProbeTest(SonarQubeWorldMixin, DojoTestCase):

    """Review fixes (Antigravity, non-blocking, 2026-12-09): the version read is bounded, rate-limited and tolerant."""

    def test_version_with_a_suffix_is_read_by_its_leading_numbers(self):
        for version in ("9.9.4-SNAPSHOT", "9.9.4.87374-LTS", "9.9+build.7"):
            with self.subTest(version=version):
                connector = self.make_sonarqube(label=f"SonarQube {version}")
                product = self.mapped(connector, name=f"Alpha {version}")
                op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake(
                    pulls(legacy=True, auth="basic"), preamble=[server_version(version), current_user(auth="basic")]))
                self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
                self.assertEqual(len(self.findings(product)), 4)

    def test_parse_version_takes_ascii_digits_only(self):
        from dojo.pro.connectors.fetchers.sonarqube import parse_version  # noqa: PLC0415 -- the function under test

        self.assertEqual(parse_version("9.9.4-SNAPSHOT"), (9, 9))
        self.assertEqual(parse_version("10.2.0.77647"), (10, 2))
        self.assertEqual(parse_version(" 25.1.0.102122\n"), (25, 1))
        for text in ("\u0669.\u0669", "\uff19.\uff19.4", "9.9abc", "<html>9.9</html>", "", "-9.9", None):
            with self.subTest(text=text):
                self.assertIsNone(parse_version(text))

    def test_an_oversized_version_body_is_not_read_past_its_limit(self):
        connector = self.make_sonarqube()
        product = self.mapped(connector)
        fake = SonarQubeFake(pulls(), preamble=[server_version(raw=b"9" * 1_000_000), current_user()])
        op = self.run_operation(connector, OperationType.SYNC, fake)

        # Too long to be a version: unknown, so the run tries the bearer scheme and the current parameters
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(len(self.findings(product)), 4)
        body = fake.made[0][1]["response"].raw
        self.assertLessEqual(body.bytes_read, 65)
        self.assertTrue(body.closed)

    def test_a_rate_limited_version_read_is_retried_after_retry_after(self):
        connector = self.make_sonarqube()
        product = self.mapped(connector)
        limited = server_version("", status=429, headers={"Retry-After": "0"})
        op = self.run_operation(connector, OperationType.SYNC, SonarQubeFake(
            pulls(legacy=True, auth="basic"), preamble=[limited, server_version("9.9.4.87374"),
                                                        current_user(auth="basic")]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(len(self.findings(product)), 4)

    def test_a_persistently_rate_limited_version_read_defers_the_run(self):
        connector = self.make_sonarqube()
        self.mapped(connector)
        second = UpstreamRecord.objects.create(connector=connector, vendor_id="mock-project-beta",
                                               vendor_name="Beta Library")
        services.map_record(second, product=Product.objects.create(name="Beta", prod_type=self.prod_type,
                                                                   description="b"))
        UpstreamRecord.objects.filter(pk=second.pk).update(last_synced_at=timezone.now())
        fake = SonarQubeFake([], preamble=[server_version("", status=429, headers={"Retry-After": "61"})])
        op = self.run_operation(connector, OperationType.SYNC, fake)

        self.assertNotEqual(op.status, OperationStatus.SUCCESS)
        self.assertEqual(len(op.errors), 1)
        self.assertIn("Rate limit exceeded", op.errors[0])
        self.assertEqual(op.summary["deferred"], 1)
        self.assertEqual(len(fake.made), 1)  # no credentials were sent
