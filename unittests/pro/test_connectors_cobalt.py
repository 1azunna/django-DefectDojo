"""
Tests for the native Cobalt.io connector (owner decision 2026-12-08, part 4: rebuilt after upstream 3.6.0 removed the
OSS Cobalt.io API importer it used to pull through).

The API responses are doc-derived (Cobalt.io's public docs repository and the removed OSS importer's fixture), not
recorded; see unittests/scans/pro/cobalt/README.md. HTTP is faked only at requests.Session.request, as a table of
expected requests: each request's method, URL, query parameters, its exact headers (Authorization, Accept and, for an
organization's data, X-Org-Token: nothing else), body and redirect flag are checked, and a request not in the table is
recorded (and answered 599) rather than raised, because the runner swallows exceptions. Every test lists at page size
2, so the two-page fixtures need the cursor in pagination.next_page.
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
from dojo.utils import dojo_crypto_encrypt, prepare_for_view
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin, SeededBehaviourSettingsMixin
from unittests.pro.rbac_world import mark_switched_over
from unittests.pro.test_connectors_upstream import SSRF_CHECK, ConnectorWorldMixin, assert_denied

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "scans" / "pro" / "cobalt"
API = "https://api.cobalt.io"
# Placeholders, not credentials
TOKEN = "EXAMPLE.cobalt-personal-token_00000000000000000000000000000000"
ALPHA_TOKEN = "EXAMPLE-org-token-alpha-0000000000000001"
BETA_TOKEN = "EXAMPLE-org-token-beta-00000000000000002"
ACCEPT = "application/vnd.cobalt.v2+json"
ORGS = f"{API}/orgs"
ASSETS = f"{API}/assets"
FINDINGS = f"{API}/findings"
ALPHA = "or_Alpha01"
BETA = "or_Beta002"
ASSET = "as_Web0001"
F1 = "vl_Find0001"  # high, need_fix
F2 = "vl_Find0002"  # medium, check_fix
F3 = "vl_Find0003"  # informational, new
ALL_UIDS = {F1, F2, F3}
ATTRIBUTES = {"ASSET_ID": ASSET, "ASSET_TITLE": "Alpha Web", "ORG_ID": ALPHA, "ORG_NAME": "Alpha Org"}
TOKEN_REFUSED = ("Cobalt.io did not accept the API token. Create a new personal API token (Settings > API Tokens in "
                 "Cobalt.io) and save it on the connector.")
NO_ORG_CHOICE = ("Set the Organization Token on the connector's edit page (or tick All organizations for every "
                 "organization the API token can access) and save it before the connector can run.")
GONE_TOKEN = "EXAMPLE-org-token-gone-000000000000099"  # a placeholder, not a credential
UNSEEN_PIN = "The API token cannot access the Cobalt.io organization of the Organization Token."


def load(name):
    with (FIXTURES_DIR / name).open(encoding="utf-8") as f:
        return json.load(f)


def response(data=None, status=200, headers=None, raw=None):
    resp = requests.Response()
    resp.status_code = status
    resp.headers["Content-Type"] = "application/vnd.cobalt.v2+json" if raw is None else "text/html"
    resp.headers.update(headers or {})
    resp._content = raw if raw is not None else json.dumps(data).encode("utf-8")
    return resp


def _params(params) -> dict:
    return {k: [str(x) for x in v] if isinstance(v, (list, tuple)) else [str(v)] for k, v in (params or {}).items()}


class CobaltFake:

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
            expected_headers = {"Authorization": f"Bearer {self.token}", "Accept": ACCEPT}
            if entry.get("org"):
                expected_headers["X-Org-Token"] = entry["org"]
            if ((entry["url"], _params(entry.get("params"))) == (call["url"], call["params"])
                    and call["method"] == "GET" and headers == expected_headers
                    and call["json"] is None and call["data"] is None and call["allow_redirects"] is False):
                self.made.append((idx, call))
                return response(entry.get("response"), entry.get("status", 200), entry.get("headers"),
                                entry.get("raw"))
        self.unexpected.append(call)
        return response({"errors": [{"message": "unexpected request"}]}, 599)

    def assert_complete(self, test):
        test.assertEqual(self.unexpected, [])
        test.assertEqual(sorted(i for i, _c in self.made), list(range(len(self.expected))))


def get(url, params=None, data=None, status=200, headers=None, raw=None, org=None):
    return {"url": url, "params": params, "response": load(data) if isinstance(data, str) else data,
            "status": status, "headers": headers, "raw": raw, "org": org}


def orgs(data="orgs.json", status=200, headers=None, raw=None):
    return get(ORGS, {"limit": 2}, data, status, headers, raw)


def alpha_assets(*, page2=True):
    """The alpha organization's assets: as_Web0001 is on the first page, so a lookup stops there."""
    first = get(ASSETS, {"limit": 2}, "assets_alpha_page1.json", org=ALPHA_TOKEN)
    if not page2:
        return [first]
    return [first, get(ASSETS, {"limit": 2, "cursor": "YXNzZXRzLTI"}, "assets_alpha_page2.json", org=ALPHA_TOKEN)]


def beta_assets():
    return [get(ASSETS, {"limit": 2}, "assets_beta.json", org=BETA_TOKEN)]


def finding_params(cursor=None):
    params = {"asset": ASSET, "limit": 2}
    if cursor:
        params["cursor"] = cursor
    return params


def findings_pages(page1="findings_page1.json", page2="findings_page2.json"):
    return [get(FINDINGS, finding_params(), page1, org=ALPHA_TOKEN),
            get(FINDINGS, finding_params("ZmluZGluZ3MtMg"), page2, org=ALPHA_TOKEN)]


def sync_table():
    """A sync of the as_Web0001 record: prove the token, find the asset in its organization, then its findings."""
    return [orgs(), *alpha_assets(page2=False), *findings_pages()]


def find_page(*items, next_page=None):
    """One findings page holding exactly these items."""
    return {"data": list(items), "pagination": {"next_page": next_page, "prev_page": None}}


def first_item(**resource):
    item = load("findings_page1.json")["data"][0]
    item["resource"].update(resource)
    return item


class CobaltWorldMixin(ConnectorWorldMixin):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    real_egress = False  # True: the egress policy checks the location for real

    def setUp(self):
        super().setUp()
        patchers = [patch("dojo.pro.connectors.fetchers.cobalt.PAGE_SIZE", 2)]
        if not self.real_egress:
            patchers.append(patch(SSRF_CHECK))
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def make_cobalt(self, **options):
        data = {"label": "Cobalt", "location": f"{API}/", "secret": TOKEN, "minimum_severity": "Info",
                "enabled": True, "sync_interval_hours": 24, "sync_time": time(0, 15), "discovery_interval_hours": 24,
                "discovery_time": time(0, 0), "auto_map": False, **options}
        return services.save_connector(get_spec("cobalt"), data, user=self.admin)

    def run_operation(self, connector, operation, fake, user=None):
        with patch.object(requests.Session, "request", autospec=True, side_effect=fake):
            op = services.request_operation(connector, operation, user=user or self.admin)
            op = services.execute_operation(op.id)
        fake.assert_complete(self)
        return op

    def mapped(self, connector, name="Alpha Web", attributes=None, vendor_id=ASSET):
        record = UpstreamRecord.objects.create(connector=connector, vendor_id=vendor_id, vendor_name=name,
                                               attributes=dict(ATTRIBUTES) if attributes is None else attributes)
        product = Product.objects.create(name=name, prod_type=self.prod_type, description=name)
        services.map_record(record, product=product)
        return product

    def findings(self, product, **filters):
        return {f.unique_id_from_tool: f for f in Finding.objects.filter(test__engagement__product=product, **filters)}

    def full_sync(self, connector):
        op = self.run_operation(connector, OperationType.SYNC, CobaltFake(sync_table()))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        return op

    def sync_page(self, connector, data):
        return self.run_operation(connector, OperationType.SYNC, CobaltFake(
            [orgs(), *alpha_assets(page2=False), get(FINDINGS, finding_params(), data, org=ALPHA_TOKEN)]))


def keep_logs():
    records = []

    class Keep(logging.Handler):
        def emit(self, record):
            records.append(record)

    handler = Keep(level=logging.DEBUG)
    # "dojo" does not propagate to the root logger (settings LOGGING), so both get the handler
    loggers = [logging.getLogger(), logging.getLogger("dojo")]
    for logger in loggers:
        logger.addHandler(handler)

    def stop():
        for logger in loggers:
            logger.removeHandler(handler)
        return "\n".join(logging.Formatter().format(r) for r in records), records

    return stop


class CobaltDiscoveryTest(CobaltWorldMixin, DojoTestCase):

    def test_discovery_lists_every_organizations_assets_across_pages_with_attributes(self):
        connector = self.make_cobalt()
        fake = CobaltFake([orgs(), *alpha_assets(), *beta_assets()])
        op = self.run_operation(connector, OperationType.DISCOVER, fake)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.summary["visible"], 4)
        records = {r.vendor_id: r for r in connector.records.all()}
        self.assertEqual(set(records), {"as_Web0001", "as_Api0002", "as_Mob0003", "as_Bet0004"})
        web = records[ASSET]
        self.assertEqual((web.vendor_name, web.vendor_key_2, web.state), ("Alpha Web", "", RecordState.NEW))
        self.assertEqual(web.attributes, ATTRIBUTES)
        self.assertEqual(records["as_Bet0004"].attributes, {"ASSET_ID": "as_Bet0004", "ASSET_TITLE": "Beta Portal",
                                                            "ORG_ID": BETA, "ORG_NAME": "Beta Org"})
        # The token is proven against the organizations it belongs to before anything is listed; the /orgs request
        # carries no organization token, every asset request the token of its own organization
        self.assertEqual([c["url"] for _i, c in fake.made], [ORGS, ASSETS, ASSETS, ASSETS])
        self.assertNotIn("X-Org-Token", fake.made[0][1]["headers"])

    def test_an_organization_token_pins_discovery_to_that_organization(self):
        connector = self.make_cobalt(secret_2=BETA_TOKEN)
        op = self.run_operation(connector, OperationType.DISCOVER, CobaltFake([orgs(), *beta_assets()]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(connector.records.values_list("vendor_id", flat=True)), {"as_Bet0004"})

    def test_an_organization_the_token_cannot_see_fails_and_marks_nothing_missing(self):
        connector = self.make_cobalt(secret_2=GONE_TOKEN)
        record = UpstreamRecord.objects.create(connector=connector, vendor_id=ASSET, vendor_name="Alpha Web",
                                               state=RecordState.GOOD, attributes=dict(ATTRIBUTES))
        op = self.run_operation(connector, OperationType.DISCOVER, CobaltFake([orgs()]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertIn(UNSEEN_PIN, op.errors[0])
        record.refresh_from_db()
        self.assertEqual(record.state, RecordState.GOOD)

    def test_refused_token_fails_discovery_and_writes_no_record(self):
        connector = self.make_cobalt()
        for status in (401, 403):
            with self.subTest(status=status):
                op = self.run_operation(connector, OperationType.DISCOVER, CobaltFake(
                    [orgs("error_unauthorized.json", status)]))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(op.errors, [TOKEN_REFUSED])
                self.assertTrue(op.summary["auth_refused"])
                self.assertEqual(connector.records.count(), 0)

    def test_an_anonymous_answer_is_not_authentication(self):
        """A server that answers callers it does not know with empty lists never stands in for a real login."""
        connector = self.make_cobalt()
        product = self.mapped(connector)
        self.full_sync(connector)
        record = connector.records.get()
        UpstreamRecord.objects.filter(pk=record.pk).update(state=RecordState.GOOD,
                                                           last_seen=timezone.now() - timezone.timedelta(days=2))
        no_token = load("orgs.json")
        for org in no_token["data"]:
            org["resource"]["token"] = ""
        no_id = load("orgs.json")
        for org in no_id["data"]:
            org["resource"]["id"] = None
        odd_token = load("orgs.json")
        for org in odd_token["data"]:
            org["resource"]["token"] = "tok\r\nX-Injected: 1"
        for name, answer in (("anonymous", "orgs_anonymous.json"), ("no token", no_token), ("no id", no_id),
                             ("odd token", odd_token), ("not a list", {"data": {"resource": {}}, "pagination": {}}),
                             ("not resources", {"data": ["x", 1], "pagination": {"next_page": None}})):
            for operation in (OperationType.SYNC, OperationType.DISCOVER):
                with self.subTest(name, operation=operation):
                    # Each case starts from a present record (a broken one must not leave the next nothing to sync)
                    UpstreamRecord.objects.filter(pk=record.pk).update(state=RecordState.GOOD)
                    # Only the proof is asked: assets and findings (empty to an anonymous caller) never are
                    op = self.run_operation(connector, operation, CobaltFake([orgs(answer)]))
                    self.assertEqual(op.status, OperationStatus.FAILED)
                    self.assertTrue(op.errors[-1].endswith(TOKEN_REFUSED), op.errors)
                    self.assertEqual(op.findings_closed, 0)
                    record.refresh_from_db()
                    self.assertEqual(record.state, RecordState.GOOD)  # discover marked nothing missing
                    self.assertEqual(set(self.findings(product, active=True)), ALL_UIDS)

    def test_a_malformed_token_is_never_sent(self):
        connector = self.make_cobalt()
        for token in ("with space", "tok\r\nX-Injected: 1", "passé-token", "t" * 901, "tab\ttoken"):
            with self.subTest(token=token[:20]):
                UpstreamConnector.objects.filter(pk=connector.pk).update(secret=dojo_crypto_encrypt(token))
                connector.refresh_from_db()
                fake = CobaltFake([], token=token)
                op = self.run_operation(connector, OperationType.DISCOVER, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(op.errors, [TOKEN_REFUSED])
                self.assertEqual(fake.made, [])
                self.assertEqual(fake.unexpected, [])

    def test_discovery_over_the_asset_cap_fails_and_writes_nothing(self):
        connector = self.make_cobalt(secret_2=ALPHA_TOKEN)
        with patch("dojo.pro.connectors.fetchers.cobalt.MAX_ASSETS", 1):
            op = self.run_operation(connector, OperationType.DISCOVER, CobaltFake(
                [orgs(), get(ASSETS, {"limit": 2}, "assets_alpha_page1.json", org=ALPHA_TOKEN)]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertIn("more than 1 assets", op.errors[0])
        self.assertEqual(connector.records.count(), 0)

    def test_discovery_skips_assets_without_a_usable_id_and_cleans_titles(self):
        connector = self.make_cobalt(secret_2=BETA_TOKEN)
        page = load("assets_beta.json")
        good = page["data"][0]
        good["resource"]["title"] = ["not", "text"]
        bad = []
        for value in ("../../orgs", "", None, 7, "a" * 65, "as\x00x"):
            item = json.loads(json.dumps(good))
            item["resource"]["id"] = value
            bad.append(item)
        nul_title = json.loads(json.dumps(good))
        nul_title["resource"]["id"] = "as_Nul0005"
        nul_title["resource"]["title"] = "Nul\x00 " + "t" * 300
        page["data"] = [*bad, {"resource": "x"}, {"links": {}}, good, nul_title]
        op = self.run_operation(connector, OperationType.DISCOVER, CobaltFake(
            [orgs(), get(ASSETS, {"limit": 2}, page, org=BETA_TOKEN)]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        records = {r.vendor_id: r for r in connector.records.all()}
        self.assertEqual(set(records), {"as_Bet0004", "as_Nul0005"})
        self.assertEqual(records["as_Bet0004"].vendor_name, "as_Bet0004")
        self.assertEqual(records["as_Nul0005"].vendor_name, ("Nul " + "t" * 300)[:200])


class CobaltSyncTest(CobaltWorldMixin, DojoTestCase):

    maxDiff = None

    def test_sync_imports_the_assets_findings_across_pages(self):
        connector = self.make_cobalt()
        product = self.mapped(connector)
        op = self.full_sync(connector)

        found = self.findings(product)
        self.assertEqual(set(found), ALL_UIDS)
        self.assertEqual(op.findings_new, 3)
        self.assertEqual({k: f.severity for k, f in found.items()}, {F1: "High", F2: "Medium", F3: "Info"})
        sqli = found[F1]
        self.assertEqual(sqli.title.casefold(), "sql injection in login")  # DefectDojo title-cases on save
        self.assertEqual((sqli.active, sqli.verified, sqli.static_finding, sqli.dynamic_finding),
                         (True, True, False, True))
        self.assertTrue(sqli.description.startswith("SQL injection in login: placeholder description."))
        for line in ("**State:** need_fix", "**Impact:** 5", "**Likelihood:** 4", "**Tag:** #PT1001_1",
                     "**Type:** Injection", "**Pentest:** pt_Alpha01",
                     "**Affected targets:** https://alpha.example.com/login",
                     "**Severity justification:** Placeholder justification.",
                     "**Cobalt.io link:** https://api.cobalt.io/links/eyJmaW5kaW5nIjoie30ifQ1"):
            self.assertIn(line, sqli.description)
        self.assertEqual(sqli.mitigation, "Fix SQL injection in login.")
        self.assertEqual(sqli.steps_to_reproduce, "Steps for SQL injection in login.")
        self.assertEqual(sqli.references, "https://api.cobalt.io/links/eyJmaW5kaW5nIjoie30ifQ1")
        self.assertEqual(str(sqli.date), "2026-10-01")
        self.assertEqual((found[F3].active, found[F3].verified), (True, False))  # new: not verified yet
        test = Test.objects.get(engagement__product=product)
        self.assertEqual(test.test_type.name, "Cobalt.io - Connectors Import")
        self.assertEqual(test.deduplication_algorithm, "unique_id_from_tool")

    def test_finding_states_map_as_the_removed_importer_did(self):
        connector = self.make_cobalt()
        product = self.mapped(connector)
        states = ["carried_over", "check_fix", "duplicate", "invalid", "need_fix", "new", "out_of_scope", "triaging",
                  "valid_fix", "wont_fix"]
        items = []
        for n, state in enumerate(states, start=1):
            item = first_item(state=state, severity="high", title=f"State {state}")
            item["resource"]["id"] = f"vl_State{n:04d}"
            items.append(item)
        op = self.sync_page(connector, find_page(*items))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        found = {f.title.casefold().removeprefix("state "): f for f in self.findings(product).values()}
        self.assertEqual(set(found), set(states))
        flags = {state: (f.active, f.verified, f.is_mitigated, f.false_p, f.out_of_scope, f.risk_accepted,
                         f.duplicate)
                 for state, f in found.items()}
        self.assertEqual(flags, {
            "carried_over": (True, True, False, False, False, False, False),
            "check_fix": (True, True, False, False, False, False, False),
            "duplicate": (True, True, False, False, False, False, True),
            # DefectDojo itself closes a false positive or out-of-scope finding (mitigated, not verified)
            "invalid": (False, False, True, True, False, False, False),
            "need_fix": (True, True, False, False, False, False, False),
            "new": (True, False, False, False, False, False, False),
            "out_of_scope": (False, False, True, False, True, False, False),
            "triaging": (True, False, False, False, False, False, False),
            "valid_fix": (False, True, True, False, False, False, False),
            "wont_fix": (True, True, False, False, False, True, False),
        })

    def test_a_record_found_without_its_organization_is_searched_in_every_organization(self):
        """A record saved before upstream 3.6.0 has no ORG_ID: the sync finds its asset in the token's organizations."""
        connector = self.make_cobalt()
        product = self.mapped(connector, vendor_id="as_Bet0004", name="Beta Portal", attributes={})
        empty = {"data": [], "pagination": {"next_page": None, "prev_page": None}}
        fake = CobaltFake([orgs(), *alpha_assets(), *beta_assets(),
                           get(FINDINGS, {"asset": "as_Bet0004", "limit": 2}, empty, org=BETA_TOKEN)])
        op = self.run_operation(connector, OperationType.SYNC, fake)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.findings(product), {})

    def test_a_record_of_another_organization_than_the_pin_fails_and_closes_nothing(self):
        connector = self.make_cobalt()
        product = self.mapped(connector)
        self.full_sync(connector)
        connector.secret_2 = dojo_crypto_encrypt(BETA_TOKEN)
        connector.save()
        fake = CobaltFake([orgs()])  # the pin is resolved, then refused before any asset or finding is asked
        op = self.run_operation(connector, OperationType.SYNC, fake)
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertIn("belongs to another Cobalt.io organization than the connector's Organization Token",
                      op.errors[0])
        self.assertEqual(op.findings_closed, 0)
        self.assertEqual(set(self.findings(product, active=True)), ALL_UIDS)

    def test_a_vanished_asset_marks_the_record_missing_and_closes_nothing(self):
        connector = self.make_cobalt()
        product = self.mapped(connector)
        self.full_sync(connector)
        record = connector.records.get()
        similar = load("assets_alpha_page1.json")
        similar["data"][0]["resource"]["id"] = "as_Web00011"  # starts with the ID; it is not it
        op = self.run_operation(connector, OperationType.SYNC, CobaltFake(
            [orgs(), get(ASSETS, {"limit": 2}, similar, org=ALPHA_TOKEN), alpha_assets()[1]]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, [f"{record.display_name}: Cobalt.io has no asset as_Web0001 in Alpha Org."])
        self.assertEqual(op.findings_closed, 0)
        record.refresh_from_db()
        self.assertEqual(record.state, RecordState.MISSING)
        self.assertEqual(len(self.findings(product, active=True)), 3)

    def test_a_record_without_a_usable_asset_id_is_gone_without_a_request(self):
        connector = self.make_cobalt()
        for vendor_id in ("   ", "../../orgs"):
            with self.subTest(vendor_id=vendor_id):
                UpstreamRecord.objects.filter(connector=connector).delete()
                record = UpstreamRecord.objects.create(connector=connector, vendor_id=vendor_id, vendor_name="Blank",
                                                       state=RecordState.GOOD)
                services.map_record(record, product=Product.objects.create(
                    name=f"Blank {vendor_id}", prod_type=self.prod_type, description="b"))
                fake = CobaltFake([])
                op = self.run_operation(connector, OperationType.SYNC, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(fake.made, [])
                self.assertIn("The record has no usable Cobalt.io asset ID.", op.errors[0])
                record.refresh_from_db()
                self.assertEqual(record.state, RecordState.MISSING)

    def test_no_findings_imports_nothing_and_succeeds(self):
        connector = self.make_cobalt()
        product = self.mapped(connector)
        op = self.sync_page(connector, "findings_empty.json")
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(self.findings(product), {})

    def test_rerun_is_idempotent(self):
        connector = self.make_cobalt()
        product = self.mapped(connector)
        self.full_sync(connector)
        ids = {k: f.id for k, f in self.findings(product).items()}

        op = self.full_sync(connector)

        self.assertEqual((op.findings_new, op.findings_closed, op.findings_untouched), (0, 0, 3))
        self.assertEqual({k: f.id for k, f in self.findings(product).items()}, ids)
        self.assertEqual(Test.objects.filter(engagement__product=product).count(), 1)

    def test_a_finding_fixed_or_gone_is_mitigated_next_sync(self):
        connector = self.make_cobalt()
        product = self.mapped(connector)
        self.full_sync(connector)

        page1 = load("findings_page1.json")
        page1["data"][1]["resource"]["state"] = "valid_fix"
        page1["pagination"]["next_page"] = None  # F3 is no longer listed
        op = self.sync_page(connector, page1)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(self.findings(product, active=True)), {F1})
        closed = self.findings(product, active=False)
        self.assertTrue(closed[F2].is_mitigated)
        self.assertTrue(closed[F3].is_mitigated)

    def test_failed_page_fails_the_record_and_changes_nothing(self):
        connector = self.make_cobalt()
        product = self.mapped(connector)
        self.full_sync(connector)

        op = self.run_operation(connector, OperationType.SYNC, CobaltFake(
            [orgs(), *alpha_assets(page2=False), get(FINDINGS, finding_params(), "findings_page1.json", org=ALPHA_TOKEN),
             get(FINDINGS, finding_params("ZmluZGluZ3MtMg"), {"errors": [{"message": "boom"}]}, 500, org=ALPHA_TOKEN)]))

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(len(op.errors), 1)
        self.assertIn("Cobalt.io answered /findings with HTTP 500.", op.errors[0])
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(len(self.findings(product, active=True)), 3)

    def test_malformed_json_fails_the_record_and_changes_nothing(self):
        connector = self.make_cobalt()
        product = self.mapped(connector)
        self.full_sync(connector)

        cases = {"html": (get(FINDINGS, finding_params(), raw=b"<html>proxy error</html>", org=ALPHA_TOKEN),
                          "Cobalt.io returned an unusable response from /findings."),
                 "no data": (get(FINDINGS, finding_params(), {"pagination": {"next_page": None}}, org=ALPHA_TOKEN),
                             "Cobalt.io returned an unexpected response from /findings."),
                 "a list": (get(FINDINGS, finding_params(), ["not", "an", "object"], org=ALPHA_TOKEN),
                            "Cobalt.io returned an unexpected response from /findings.")}
        for name, (bad, message) in cases.items():
            with self.subTest(name):
                op = self.run_operation(connector, OperationType.SYNC, CobaltFake(
                    [orgs(), *alpha_assets(page2=False), bad]))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(len(op.errors), 1)
                self.assertIn(message, op.errors[0])
                self.assertEqual(op.findings_closed, 0)
                self.assertEqual(len(self.findings(product, active=True)), 3)

    def test_auth_error_fails_the_sync_and_no_token_is_ever_logged(self):
        connector = self.make_cobalt()
        product = self.mapped(connector)
        self.full_sync(connector)
        stop = keep_logs()
        try:
            op = self.run_operation(connector, OperationType.SYNC, CobaltFake(
                [orgs(), *alpha_assets(page2=False),
                 get(FINDINGS, finding_params(), "error_unauthorized.json", 401, org=ALPHA_TOKEN)]))
        finally:
            logged, records = stop()

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, ["Authentication failed (401)."])
        self.assertTrue(op.summary["auth_refused"])
        self.assertEqual(op.findings_closed, 0)
        self.assertEqual(len(self.findings(product, active=True)), 3)
        self.assertIn("dojo.pro.connectors.services", {r.name for r in records})  # the failed run was logged
        stored = json.dumps([op.errors, op.warnings, op.summary,
                             list(connector.records.values_list("attributes", flat=True)), connector.options])
        for secret in (TOKEN, ALPHA_TOKEN, BETA_TOKEN):
            self.assertNotIn(secret, logged)
            self.assertNotIn(secret, stored)

    def test_rate_limit_is_retried_after_retry_after(self):
        connector = self.make_cobalt()
        product = self.mapped(connector)
        limited = get(FINDINGS, finding_params("ZmluZGluZ3MtMg"), {"errors": [{"message": "Too many requests"}]},
                      429, {"Retry-After": "0"}, org=ALPHA_TOKEN)
        table = sync_table()
        op = self.run_operation(connector, OperationType.SYNC, CobaltFake([*table[:-1], limited, table[-1]]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(self.findings(product)), ALL_UIDS)

    def second_record(self, connector):
        second = UpstreamRecord.objects.create(connector=connector, vendor_id="as_Api0002", vendor_name="Alpha API",
                                               attributes={**ATTRIBUTES, "ASSET_ID": "as_Api0002"})
        services.map_record(second, product=Product.objects.create(name="Alpha API", prod_type=self.prod_type,
                                                                   description="b"))
        # Synced before, so as_Web0001 (never synced) runs first and as_Api0002 is the one deferred
        UpstreamRecord.objects.filter(pk=second.pk).update(last_synced_at=timezone.now())

    def test_persistent_rate_limit_fails_the_record_and_defers_the_rest(self):
        connector = self.make_cobalt()
        product = self.mapped(connector)
        self.second_record(connector)
        limited = [get(FINDINGS, finding_params(), {"errors": [{"message": "Too many requests"}]}, 429,
                       {"Retry-After": "0"}, org=ALPHA_TOKEN) for _ in range(3)]
        op = self.run_operation(connector, OperationType.SYNC, CobaltFake(
            [orgs(), *alpha_assets(page2=False), *limited]))

        self.assertNotEqual(op.status, OperationStatus.SUCCESS)
        self.assertEqual(len(op.errors), 1)
        self.assertIn("Rate limit exceeded", op.errors[0])
        self.assertEqual(op.summary["deferred"], 1)
        self.assertEqual(self.findings(product), {})

    def test_unusable_retry_after_defers_without_retrying(self):
        connector = self.make_cobalt()
        self.mapped(connector)
        self.second_record(connector)
        for value in ("NaN", "inf", "-1", "61", "Wed, 21 Oct 2026 07:28:00 GMT", None):
            with self.subTest(retry_after=value):
                fake = CobaltFake([orgs(), *alpha_assets(page2=False),
                                   get(FINDINGS, finding_params(), {"errors": [{"message": "slow down"}]}, 429,
                                       {"Retry-After": value} if value else None, org=ALPHA_TOKEN)])
                op = self.run_operation(connector, OperationType.SYNC, fake)
                self.assertEqual(len(fake.made), len(fake.expected))  # the 429 was not retried
                self.assertEqual(len(op.errors), 1)
                self.assertIn("Rate limit exceeded", op.errors[0])
                self.assertEqual(op.summary["deferred"], 1)

    def test_more_findings_than_the_cap_fails_with_a_message(self):
        connector = self.make_cobalt()
        product = self.mapped(connector)
        self.full_sync(connector)
        with patch("dojo.pro.connectors.fetchers.cobalt.MAX_FINDINGS", 1):
            # Counted on the items actually returned: Cobalt.io reports no total
            op = self.sync_page(connector, "findings_page1.json")
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertIn("Cobalt.io lists more than 1 findings for Alpha Web; the connector imports at most 1.",
                      op.errors[0])
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(set(self.findings(product, active=True)), ALL_UIDS)

    def test_minimum_severity_drops_lower_findings(self):
        connector = self.make_cobalt(minimum_severity="Medium")
        product = self.mapped(connector)
        self.full_sync(connector)
        self.assertEqual(set(self.findings(product)), {F1, F2})


class CobaltUntrustedDataTest(CobaltWorldMixin, DojoTestCase):

    """The SonarQube, Black Duck and Bugcrowd reviews' hardening, from the start: vendor JSON never crashes or closes."""

    def synced(self):
        connector = self.make_cobalt()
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
                             suggested_fix={"a": 1}, created_at="2026-10-01" + "x" * 100, impact=10**400,
                             likelihood=True, affected_targets=["https://x.example.com/\x00" + "u" * 3000, 7, None],
                             type_category=7, tag="#T\x00ag", proof_of_concept="p" * 20_000)
        hostile["resource"]["id"] = "vl_Hostile1"
        hostile["links"] = {"ui": {"url": "https://evil.example.net/links/x"}}
        huge = first_item(severity="HIGH", title="Odd severity", created_at=12, affected_targets="not a list")
        huge["resource"]["id"] = "vl_Huge0002"
        huge["links"] = "not an object"
        rest = load("findings_page1.json")["data"] + load("findings_page2.json")["data"]
        op = self.sync_page(connector, find_page(hostile, huge, *rest))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        found = self.findings(product, active=True)
        self.assertEqual(set(found), {*ALL_UIDS, "vl_Hostile1", "vl_Huge0002"})
        finding = found["vl_Hostile1"]
        self.assertEqual(len(finding.title), 511)
        text = finding.title + finding.description + (finding.mitigation or "") + (finding.steps_to_reproduce or "")
        self.assertNotIn("\x00", text)
        self.assertEqual(finding.severity, "Info")  # a bool is not a Cobalt.io severity
        self.assertNotIn("['not', 'text']", finding.description)
        self.assertIsNone(finding.mitigation)
        self.assertNotIn("**Impact:**", finding.description)  # a huge number is dropped, not an OverflowError
        self.assertNotIn("**Likelihood:**", finding.description)  # a bool is not a number
        self.assertNotIn("**Type:**", finding.description)
        self.assertIn("**Tag:** #Tag", finding.description)
        self.assertNotIn("evil.example.net", finding.description)  # a link off the configured server is dropped
        self.assertIsNone(finding.references)
        self.assertLessEqual(len(finding.steps_to_reproduce), 10_000)
        self.assertLessEqual(len(finding.description), 14_000)
        self.assertEqual(found["vl_Huge0002"].severity, "Info")  # severities are lower-case on Cobalt.io
        self.assertEqual(found["vl_Huge0002"].date, timezone.now().date())  # no date read from a non-string
        self.assertNotIn("**Affected targets:**", found["vl_Huge0002"].description)

    def test_unusable_finding_id_fails_the_record_before_the_import(self):
        connector, product = self.synced()
        cases = {}
        for name, value in (("blank", "  "), ("number", 7), ("missing", None), ("traversal", "../../orgs"),
                            ("too long", "a" * 65), ("pipe", "a|b")):
            item = first_item()
            item["resource"]["id"] = value
            cases[name] = item
        cases["resource not an object"] = {"resource": ["x"], "links": {}}
        cases["no resource"] = {"links": {}}
        for name, item in cases.items():
            with self.subTest(name):
                op = self.sync_page(connector, find_page(item))
                self.assert_nothing_changed(op, product)
                self.assertIn("Cobalt.io returned a finding without a usable ID", op.errors[0])

    def test_unknown_state_fails_the_record_before_the_import(self):
        connector, product = self.synced()
        for state in ("archived", None, ["new"]):
            with self.subTest(state=state):
                op = self.sync_page(connector, find_page(first_item(state=state)))
                self.assert_nothing_changed(op, product)
                self.assertIn("Cobalt.io returned a finding in a state the connector does not know", op.errors[0])

    def test_untrustworthy_paging_fails_the_record_and_closes_nothing(self):
        connector, product = self.synced()
        first = get(FINDINGS, finding_params(), "findings_page1.json", org=ALPHA_TOKEN)
        repeat = load("findings_page2.json")
        repeat["pagination"]["next_page"] = "/findings?cursor=ZmluZGluZ3MtMg"  # the cursor just used
        cases = {
            "no pagination": [get(FINDINGS, finding_params(), {"data": [first_item()]}, org=ALPHA_TOKEN)],
            "pagination not an object": [get(FINDINGS, finding_params(), {"data": [], "pagination": "x"},
                                             org=ALPHA_TOKEN)],
            "next page not a string": [get(FINDINGS, finding_params(), find_page(first_item(), next_page=3),
                                           org=ALPHA_TOKEN)],
            "next page of another listing": [get(FINDINGS, finding_params(),
                                                 find_page(first_item(), next_page="/assets?cursor=x"),
                                                 org=ALPHA_TOKEN)],
            "next page without a cursor": [get(FINDINGS, finding_params(),
                                               find_page(first_item(), next_page="/findings?limit=2"),
                                               org=ALPHA_TOKEN)],
            "odd cursor": [get(FINDINGS, finding_params(),
                               find_page(first_item(), next_page="/findings?cursor=a%0d%0aX-Injected:1"),
                               org=ALPHA_TOKEN)],
            "two cursors": [get(FINDINGS, finding_params(),
                                find_page(first_item(), next_page="/findings?cursor=a&cursor=b"), org=ALPHA_TOKEN)],
            "repeated cursor": [first, get(FINDINGS, finding_params("ZmluZGluZ3MtMg"), repeat, org=ALPHA_TOKEN)],
            "empty page with a next page": [get(FINDINGS, finding_params(),
                                                find_page(next_page="/findings?cursor=ZmluZGluZ3MtMg"),
                                                org=ALPHA_TOKEN)],
            "non-object item": [get(FINDINGS, finding_params(), find_page(first_item(), "x"), org=ALPHA_TOKEN)],
            "data not a list": [get(FINDINGS, finding_params(), {"data": {"a": first_item()},
                                                                 "pagination": {"next_page": None}}, org=ALPHA_TOKEN)],
        }
        for name, table in cases.items():
            with self.subTest(name):
                op = self.run_operation(connector, OperationType.SYNC, CobaltFake(
                    [orgs(), *alpha_assets(page2=False), *table]))
                self.assert_nothing_changed(op, product)
                self.assertIn("Cobalt.io returned an unexpected response from /findings", op.errors[0])

    def test_a_finding_of_another_asset_fails_the_record(self):
        connector, product = self.synced()
        missing = first_item()
        del missing["resource"]["asset_id"]
        for name, item in (("another asset", first_item(asset_id="as_Api0002")), ("missing", missing),
                           ("null", first_item(asset_id=None)), ("number", first_item(asset_id=1))):
            with self.subTest(name):
                op = self.sync_page(connector, find_page(item))
                self.assert_nothing_changed(op, product)
                self.assertIn("Cobalt.io returned a finding of another asset for Alpha Web", op.errors[0])

    def test_requests_stay_on_the_server_and_links_are_never_followed(self):
        connector, _product = self.synced()
        page1 = load("findings_page1.json")
        # Only the cursor is read from next_page; the host it names is never contacted
        page1["pagination"]["next_page"] = "https://evil.example.net/findings?cursor=ZmluZGluZ3MtMg&limit=500"
        assets = load("assets_alpha_page1.json")
        assets["links"] = {"next": "//evil.example.net/assets"}
        fake = CobaltFake([orgs(), get(ASSETS, {"limit": 2}, assets, org=ALPHA_TOKEN),
                           get(FINDINGS, finding_params(), page1, org=ALPHA_TOKEN),
                           get(FINDINGS, finding_params("ZmluZGluZ3MtMg"), "findings_page2.json", org=ALPHA_TOKEN)])
        op = self.run_operation(connector, OperationType.SYNC, fake)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertTrue(all(c["url"].startswith(f"{API}/") for _i, c in fake.made))

    def test_an_odd_asset_listing_fails_the_record(self):
        connector, product = self.synced()
        odd = load("assets_alpha_page1.json")
        odd["data"][0] = "not an object"
        op = self.run_operation(connector, OperationType.SYNC, CobaltFake(
            [orgs(), get(ASSETS, {"limit": 2}, odd, org=ALPHA_TOKEN)]))
        self.assert_nothing_changed(op, product)
        self.assertIn("Cobalt.io returned an unexpected response from /assets", op.errors[0])


class CobaltConfigurationTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SeededBehaviourSettingsMixin,
                              CobaltWorldMixin, DojoTestCase):

    def form(self, **overrides):
        data = {"secret": TOKEN, "location": f"{API}/", "label": "Cobalt", "minimum_severity": "Info",
                "enabled": "on", "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM", "secret_2": "", **overrides}
        return {k: v for k, v in data.items() if v is not None}

    def test_catalog_offers_cobalt_as_pro_does(self):
        self.client.force_login(self.admin)
        new_url = reverse("pro_connectors_upstream_new", kwargs={"key": "cobalt"})
        listing = self.client.get(reverse("pro_connectors_upstream"))
        new = self.client.get(new_url)

        self.assertEqual((listing.status_code, new.status_code), (200, 200))
        entry = next(s for s in catalog() if s.key == "cobalt")
        self.assertTrue(entry.available)
        self.assertEqual(entry.display_name, "Cobalt.io")
        self.assertContains(listing, new_url)
        form = new.context["form"]
        # Pro: Location https://api.cobalt.io (or a regional host); an optional Organization Token pins one
        # organization (owner decision 2026-12-10: Pro's form fields); there is no Organization ID field
        self.assertEqual(form["location"].value(), API)
        self.assertEqual(str(form.fields["secret_2"].label), "Organization Token")
        self.assertFalse(form.fields["secret_2"].required)
        self.assertNotIn("organization_id", form.fields)
        spec = get_spec("cobalt")
        self.assertTrue(UpstreamConnectorForm(self.form(), spec=spec, user=self.admin).is_valid())
        pinned = UpstreamConnectorForm(self.form(secret_2=f" {ALPHA_TOKEN} "), spec=spec, user=self.admin)
        self.assertTrue(pinned.is_valid(), pinned.errors)
        self.assertEqual(pinned.cleaned_data["secret_2"], ALPHA_TOKEN)
        for value in ("with space", "passé", "tab\tx", "t" * 513):
            with self.subTest(secret_2=value[:20]):
                form = UpstreamConnectorForm(self.form(secret_2=value), spec=spec, user=self.admin)
                self.assertFalse(form.is_valid())
                self.assertIn("secret_2", form.errors)

    def test_location_is_normalised_and_must_be_a_plain_https_url(self):
        spec = get_spec("cobalt")
        for given, stored in ((f"{API}/", API), (f" {API}// ", API), ("HTTPS://api.cobalt.io", API),
                              ("https://api.us.cobalt.io/", "https://api.us.cobalt.io")):
            with self.subTest(given=given):
                form = UpstreamConnectorForm(self.form(location=given), spec=spec, user=self.admin)
                self.assertTrue(form.is_valid(), form.errors)
                self.assertEqual(form.cleaned_data["location"], stored)
        for location in ("http://api.cobalt.io", "https://api.cobalt.io:99999", "https://api.cobalt.io:0",
                         "https://api.co balt.io", "https://api.cobalt.io/a\tb", "https://api.cobalt.io/a\x7fb",
                         "https://user:pw@api.cobalt.io", "https://api.cobalt.io/?x=1", "https://api.cobalt.io\\x"):
            with self.subTest(location=location):
                form = UpstreamConnectorForm(self.form(location=location), spec=spec, user=self.admin)
                self.assertFalse(form.is_valid())
                self.assertIn("location", form.errors)

    def test_token_must_be_visible_ascii(self):
        spec = get_spec("cobalt")
        for token in ("with space", "passé", "tab\tx"):
            with self.subTest(token=token):
                form = UpstreamConnectorForm(self.form(secret=token), spec=spec, user=self.admin)
                self.assertFalse(form.is_valid())
                self.assertIn("secret", form.errors)

    def test_secret_is_write_only(self):
        connector = self.make_cobalt()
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

    def test_cobalt_tokens_are_redacted(self):
        for secret in (TOKEN, "EX!$%&*()[]{}<>?.tok~en", ALPHA_TOKEN):
            for text in (f"Authorization: Bearer {secret}", f"bearer {secret} refused", f"X-Org-Token: {secret}",
                         f'{{"resource": {{"id": "or_1", "token": "{secret}"}}}}', f"x-org-token={secret}"):
                with self.subTest(text=text):
                    redacted, changed = redact_text(text)
                    self.assertTrue(changed)
                    self.assertNotIn(secret, redacted)
                    self.assertNotIn(secret[-8:], redacted)

    def test_permissions_rbac_off_and_on(self):
        for rbac in (False, True):
            with self.subTest(rbac=rbac), override_settings(PRO_RBAC_ENABLED=rbac):
                if rbac:
                    if not shadow.is_installed():
                        shadow.install()
                        self.addCleanup(shadow.uninstall)
                    mark_switched_over()
                connector = self.make_cobalt(label=f"Cobalt rbac={rbac}")
                product = self.mapped(connector, name=f"Alpha rbac={rbac}")
                before = (UpstreamConnector.objects.count(), UpstreamOperation.objects.count())
                data = self.form(label=f"sneaky {rbac}")
                for user in (self.reader, self.outsider):
                    self.client.force_login(user)
                    for url in (reverse("pro_connectors_upstream_new", kwargs={"key": "cobalt"}),
                                reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})):
                        assert_denied(self, self.client.get(url))
                        assert_denied(self, self.client.post(url, data))
                    for operation in ("sync", "discover"):
                        assert_denied(self, self.client.post(reverse(
                            "pro_connectors_upstream_run", kwargs={"cid": connector.id, "operation": operation})))
                self.assertEqual((UpstreamConnector.objects.count(), UpstreamOperation.objects.count()), before)
                connector.refresh_from_db()
                self.assertEqual(connector.label, f"Cobalt rbac={rbac}")
                self.client.force_login(self.admin)
                self.assertEqual(self.client.get(reverse("pro_connectors_upstream_new",
                                                         kwargs={"key": "cobalt"})).status_code, 200)
                # A run attributed to a user who may not import into the asset contacts nobody and imports nothing
                fake = CobaltFake([])
                op = self.run_operation(connector, OperationType.SYNC, fake, user=self.outsider)
                self.assertEqual(op.errors, [(f"Alpha rbac={rbac}: pro-outsider is not allowed to import findings into "
                                              f"Alpha rbac={rbac}.")])
                self.assertEqual(fake.made, [])
                self.assertEqual(self.findings(product), {})

    def test_page_query_counts_do_not_grow_with_connectors_or_records(self):
        self.client.force_login(self.admin)
        first = self.make_cobalt(label="one")
        self.mapped(first)
        UpstreamRecord.objects.create(connector=first, vendor_id="as_Extra001", vendor_name="Extra")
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
            other = self.make_cobalt(label=f"more {n}")
            self.mapped(other, name=f"More {n}")
            UpstreamRecord.objects.create(connector=first, vendor_id=f"as_Extra{n:03d}x", vendor_name=f"Extra {n}")
        self.assertEqual(count(), baseline)


class CobaltEgressTest(CobaltWorldMixin, DojoTestCase):

    real_egress = True

    def test_blocked_host_is_refused_by_the_egress_policy(self):
        connector = self.make_cobalt(location="https://10.0.0.5")
        for operation in (OperationType.DISCOVER, OperationType.SYNC):
            with self.subTest(operation=operation):
                if operation == OperationType.SYNC:
                    self.mapped(connector)
                fake = CobaltFake([])
                op = self.run_operation(connector, operation, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertTrue(op.errors[0].startswith("The location was refused:"), op.errors)
                self.assertEqual(fake.made, [])


class RetiredCobaltConnectorTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SeededBehaviourSettingsMixin,
                                 CobaltWorldMixin, DojoTestCase):

    """
    A Cobalt.io connector saved before upstream 3.6.0, as pro_connectors 0015 left it: label, location and secret kept,
    no options (its Organization Token was in the dropped Tool_Configuration's extras), records without attributes,
    the OSS scan type on its test.
    """

    def setUp(self):
        super().setUp()
        self.connector = UpstreamConnector.objects.create(
            connector_key="cobalt", label="Legacy Cobalt", location=API, created_by=self.admin,
            secret=dojo_crypto_encrypt(TOKEN), options={})
        self.product = Product.objects.create(name="Alpha Web", prod_type=self.prod_type, description="a")
        self.engagement = Engagement.objects.create(
            name="Cobalt.io Connector - Legacy Cobalt", product=self.product, target_start=timezone.now(),
            target_end=timezone.now())
        old_type, _ = Test_Type.objects.get_or_create(name="Cobalt.io API Import")
        self.old_test = Test.objects.create(engagement=self.engagement, test_type=old_type,
                                            scan_type="Cobalt.io API Import", title="Alpha Web",
                                            target_start=timezone.now(), target_end=timezone.now())
        self.record = UpstreamRecord.objects.create(
            connector=self.connector, vendor_id=ASSET, vendor_name="Alpha Web", state=RecordState.GOOD,
            product=self.product, engagement=self.engagement, mapped_at=timezone.now())
        UpstreamRecordTest.objects.create(record=self.record, subtype="default", test=self.old_test,
                                          imported_at=timezone.now())
        # As the removed OSS importer wrote them: unique_id_from_tool was the finding ID, as now. The title has
        # changed on Cobalt.io since, so only the ID can match it
        self.kept = self.old_finding(F1, "SQLi (old title)", "High")
        self.gone = self.old_finding("vl_Gone0099", "Old open redirect", "Low")

    def old_finding(self, uid, title, severity):
        finding = Finding(test=self.old_test, title=title, severity=severity, unique_id_from_tool=uid,
                          reporter=self.admin, active=True, verified=True, description="d", dynamic_finding=True,
                          static_finding=False)
        finding.save(dedupe_option=False)
        return finding

    def edit_data(self, **overrides):
        return {"location": API, "label": "Legacy Cobalt", "minimum_severity": "Info", "enabled": "on",
                "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM", **overrides}

    def test_sync_and_discovery_are_refused_until_the_organization_is_chosen(self):
        for operation in (OperationType.SYNC, OperationType.DISCOVER):
            with self.subTest(operation=operation):
                fake = CobaltFake([])
                op = self.run_operation(self.connector, operation, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertTrue(op.errors[0].endswith(NO_ORG_CHOICE), op.errors)
                self.assertEqual(fake.made, [])
                self.record.refresh_from_db()
                self.assertEqual(self.record.state, RecordState.GOOD)
                self.assertEqual(Finding.objects.filter(test=self.old_test, active=True).count(), 2)

    def test_edit_form_asks_for_the_organization_token_and_saves_without_the_secret(self):
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_edit", kwargs={"cid": self.connector.id})
        page_ = self.client.get(url)

        self.assertEqual(page_.status_code, 200)
        form = page_.context["form"]
        self.assertEqual(form["location"].value(), API)
        self.assertIn(form["secret_2"].value(), (None, ""))
        self.assertTrue(str(form.fields["secret_2"].help_text).startswith(
            "Not set for this connector yet: choose a value."))  # asked, never assumed
        self.assertNotContains(page_, TOKEN)
        stored = self.connector.secret
        saved = self.client.post(url, self.edit_data(secret_2=ALPHA_TOKEN))
        self.assertEqual(saved.status_code, 302)
        self.connector.refresh_from_db()
        self.assertEqual(self.connector.secret, stored)
        self.assertEqual(prepare_for_view(self.connector.secret_2), ALPHA_TOKEN)
        self.assertNotIn(ALPHA_TOKEN, self.connector.secret_2 + json.dumps(self.connector.options))
        # Once chosen the form no longer asks; blank keeps the stored token
        self.assertFalse(str(UpstreamConnectorForm(
            connector=self.connector, spec=get_spec("cobalt"), user=self.admin).fields["secret_2"].help_text)
            .startswith("Not set"))
        self.client.post(url, self.edit_data(label="Renamed"))
        self.connector.refresh_from_db()
        self.assertEqual((self.connector.label, prepare_for_view(self.connector.secret_2)), ("Renamed", ALPHA_TOKEN))

    def test_first_native_sync_continues_the_existing_test(self):
        self.connector.options = {"organization_id": ""}
        self.connector.save()
        # The record has no ORG_ID (saved before upstream 3.6.0): its asset is found in the alpha organization
        op = self.run_operation(self.connector, OperationType.SYNC, CobaltFake(
            [orgs(), *alpha_assets(page2=False), *findings_pages()]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(Test.objects.filter(engagement__product=self.product).count(), 1)
        self.assertEqual(UpstreamRecordTest.objects.get(record=self.record).test_id, self.old_test.id)
        self.kept.refresh_from_db()
        self.gone.refresh_from_db()
        # The old scan type matches by unique_id_from_tool, the finding ID both importers set
        self.assertTrue(self.kept.active)
        self.assertFalse(self.gone.active)
        self.assertTrue(self.gone.is_mitigated)
        self.assertEqual(op.findings_new, 2)
        self.assertEqual(Finding.objects.filter(test=self.old_test, active=True).count(), 3)

    def test_moving_the_location_to_another_host_needs_the_secret_again(self):
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_edit", kwargs={"cid": self.connector.id})
        UpstreamConnector.objects.filter(pk=self.connector.pk).update(location="")  # 0015 copied a blank URL
        data = self.edit_data(location="https://api.us.cobalt.io", secret_2__all="on")  # noqa: S106
        refused = self.client.post(url, data)
        self.assertEqual(refused.status_code, 200)
        self.assertEqual(refused.context["form"].errors["secret"],
                         ["Enter the secret again to send it to a different location host."])
        self.connector.refresh_from_db()
        self.assertEqual(self.connector.location, "")
        self.client.post(url, {**data, "secret": TOKEN + "x"})
        self.connector.refresh_from_db()
        self.assertEqual(self.connector.location, "https://api.us.cobalt.io")


def boundary_body(secret):
    """An error body whose 200-character cut falls inside the echoed secret."""
    head = "Authorization: Bearer "
    return ("e" * (200 - len(head) - 6) + head + secret).encode()


class CobaltSecretLeakTest(CobaltWorldMixin, DojoTestCase):

    """The Bugcrowd review's fix, from the start: no part of either token leaves the fetcher, whatever is echoed."""

    def leaked(self, connector, table):
        stop = keep_logs()
        events_before = set(DiagnosticEvent.objects.values_list("id", flat=True))
        try:
            op = self.run_operation(connector, OperationType.SYNC, CobaltFake(table))
        finally:
            logged, _records = stop()
        self.assertEqual(op.status, OperationStatus.FAILED)
        events = DiagnosticEvent.objects.exclude(id__in=events_before)
        self.assertTrue(events.exists())
        texts = [json.dumps([op.errors, op.warnings, op.summary]), logged]
        texts += [json.dumps([e.summary, e.detail_message, e.detail]) for e in events]
        return op, "\n".join(texts)

    def test_error_bodies_never_carry_either_token(self):
        connector = self.make_cobalt()
        self.mapped(connector)
        for secret in (TOKEN, ALPHA_TOKEN):
            cases = {
                "400 echo cut at 200": [orgs(), *alpha_assets(page2=False),
                                        get(FINDINGS, finding_params(), status=400, raw=boundary_body(secret),
                                            org=ALPHA_TOKEN)],
                "500 full echo": [orgs(), *alpha_assets(page2=False),
                                  get(FINDINGS, finding_params(), status=500, raw=f"token {secret} refused".encode(),
                                      org=ALPHA_TOKEN)],
                "500 bare secret": [orgs(), *alpha_assets(page2=False),
                                    get(FINDINGS, finding_params(), {"errors": [{"message": secret}]}, 500,
                                        org=ALPHA_TOKEN)],
                "assets 400 echo": [orgs(), get(ASSETS, {"limit": 2}, status=400, raw=boundary_body(secret),
                                                org=ALPHA_TOKEN)],
                "proof 400 echo": [orgs(status=400, raw=boundary_body(secret))],
                "proof non-JSON echo": [orgs(raw=f"<html>{secret}</html>".encode())],
            }
            for name, table in cases.items():
                with self.subTest(name, secret=secret[:8]):
                    op, text = self.leaked(connector, table)
                    self.assertNotIn(secret[-10:], text)
                    self.assertNotIn(secret[:20], text)
                    self.assertRegex(op.errors[0], r"Cobalt\.io (answered /(findings|assets|orgs) with HTTP (400|500)"
                                                   r"|returned an unusable response from /orgs)\.")

    def test_a_rate_limited_403_on_the_proof_defers_instead_of_refusing_the_token(self):
        connector = self.make_cobalt()
        op = self.run_operation(connector, OperationType.DISCOVER, CobaltFake([
            orgs({"errors": [{"message": "slow down"}]}, 403, {"X-RateLimit-Remaining": "0", "Retry-After": "120"})]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertNotIn(TOKEN_REFUSED, op.errors)
        self.assertIn("Rate limit exceeded", op.errors[0])
        self.assertFalse(op.summary.get("auth_refused"))


class CobaltReviewFollowupsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SeededBehaviourSettingsMixin,
                                CobaltWorldMixin, DojoTestCase):

    """The Cobalt.io review's follow-ups (2026-12-09)."""

    def test_a_malformed_link_is_dropped_and_the_finding_imported(self):
        connector = self.make_cobalt()
        product = self.mapped(connector)
        odd = first_item()
        odd["links"] = {"ui": {"url": "https://[invalid/x"}}  # urlsplit raises ValueError: Invalid IPv6 URL
        op = self.sync_page(connector, find_page(odd))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        finding = self.findings(product)[F1]
        self.assertIsNone(finding.references)
        self.assertNotIn("**Cobalt.io link:**", finding.description)

    def test_url_origin_refuses_a_malformed_url_as_a_fetch_error(self):
        from dojo.pro.connectors.fetchers.base import FetchError, require_same_origin, url_origin  # noqa: PLC0415

        for url in ("https://[invalid/x", "https://[::1/x", "https://a]b/"):
            for check in (url_origin, lambda u: require_same_origin(u, API)):
                with self.subTest(url=url):
                    try:
                        check(url)
                    except FetchError:
                        continue
                    except ValueError as exc:  # what urlsplit raises: it must not leave the helper as is
                        self.fail(f"ValueError left the helper: {exc}")
                    self.fail("a malformed URL was accepted")

    def test_a_json_token_with_escaped_quotes_is_redacted_whole(self):
        for text in ('{"token": "ab\\"cd-SECRETTAIL"}', '{"resource": {"token": "x\\\\y\\"SECRETTAIL"}}',
                     '{"access_token": "\\"SECRETTAIL\\""}'):
            with self.subTest(text=text):
                redacted, changed = redact_text(text)
                self.assertTrue(changed)
                self.assertNotIn("SECRETTAIL", redacted)

    def test_saving_a_retired_connector_blank_does_not_choose_every_organization(self):
        connector = UpstreamConnector.objects.create(
            connector_key="cobalt", label="Legacy Cobalt", location=API, created_by=self.admin,
            secret=dojo_crypto_encrypt(TOKEN), options={})
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})
        data = {"location": API, "label": "Renamed", "minimum_severity": "Info", "enabled": "on",
                "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM", "secret_2": ""}
        self.assertIn("secret_2__all", self.client.get(url).context["form"].fields)
        refused = self.client.post(url, data)
        self.assertEqual(refused.status_code, 200)
        self.assertIn("secret_2", refused.context["form"].errors)
        connector.refresh_from_db()
        self.assertEqual((connector.label, connector.options), ("Legacy Cobalt", {}))
        fake = CobaltFake([])
        op = self.run_operation(connector, OperationType.DISCOVER, fake)
        self.assertTrue(op.errors[0].endswith(NO_ORG_CHOICE), op.errors)
        self.assertEqual(fake.made, [])
        # A pin and the box together are no choice either
        both = self.client.post(url, {**data, "secret_2": ALPHA_TOKEN, "secret_2__all": "on"})
        self.assertEqual(both.status_code, 200)
        self.assertIn("secret_2", both.context["form"].errors)
        # All organizations, ticked: an explicit choice, and Discover runs
        saved = self.client.post(url, {**data, "secret_2__all": "on"})
        self.assertEqual(saved.status_code, 302)
        connector.refresh_from_db()
        self.assertEqual((connector.label, connector.options, connector.secret_2),
                         ("Renamed", {"all_organizations": True}, ""))
        op = self.run_operation(connector, OperationType.DISCOVER, CobaltFake([orgs(), *alpha_assets(),
                                                                               *beta_assets()]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)


class CobaltOrganizationTokenTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SeededBehaviourSettingsMixin,
                                  CobaltWorldMixin, DojoTestCase):

    """
    Owner decision 2026-12-10 ("match Pro"): Pro's form asks for an optional Organization Token, which pins the
    connector to one organization. It is a second secret: encrypted, write-only, redacted, never rendered back.
    """

    def form_data(self, **overrides):
        return {"secret": TOKEN, "location": API, "label": "Cobalt", "minimum_severity": "Info", "enabled": "on",
                "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM", **overrides}

    def test_the_organization_token_is_encrypted_write_only_and_never_rendered(self):
        self.client.force_login(self.admin)
        created = self.client.post(reverse("pro_connectors_upstream_new", kwargs={"key": "cobalt"}),
                                   self.form_data(secret_2=BETA_TOKEN))
        self.assertEqual(created.status_code, 302)
        connector = UpstreamConnector.objects.get(connector_key="cobalt")
        self.assertNotIn(BETA_TOKEN, connector.secret_2)
        self.assertEqual(prepare_for_view(connector.secret_2), BETA_TOKEN)
        self.assertNotIn(BETA_TOKEN, json.dumps(connector.options))
        edit_url = reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})
        page_ = self.client.get(edit_url)
        self.assertNotContains(page_, BETA_TOKEN)
        self.assertNotContains(page_, connector.secret_2)
        self.assertEqual(str(page_.context["form"].fields["secret_2"].help_text),
                         "An Organization Token is stored. Leave this empty to keep it, or tick All organizations "
                         "to remove it.")
        # A new connector left blank syncs every organization, as on Pro
        blank = self.client.post(reverse("pro_connectors_upstream_new", kwargs={"key": "cobalt"}),
                                 self.form_data(label="Every org"))
        self.assertEqual(blank.status_code, 302)
        every = UpstreamConnector.objects.get(label="Every org")
        self.assertEqual((every.secret_2, every.options), ("", {"all_organizations": True}))

    def test_the_pin_is_the_organization_whose_token_matches(self):
        connector = self.make_cobalt(secret_2=BETA_TOKEN)
        fake = CobaltFake([orgs(), *beta_assets()])
        op = self.run_operation(connector, OperationType.DISCOVER, fake)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(connector.records.values_list("vendor_id", flat=True)), {"as_Bet0004"})
        self.assertEqual(fake.made[1][1]["headers"]["X-Org-Token"], BETA_TOKEN)
        self.assertEqual(connector.records.get().attributes["ORG_ID"], BETA)

    def test_all_organizations_removes_the_stored_token(self):
        connector = self.make_cobalt(secret_2=BETA_TOKEN)
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})
        both = self.client.post(url, self.form_data(secret="", secret_2=ALPHA_TOKEN, secret_2__all="on"))  # noqa: S106
        self.assertEqual(both.status_code, 200)
        self.assertIn("secret_2", both.context["form"].errors)
        cleared = self.client.post(url, self.form_data(secret="", secret_2__all="on"))  # noqa: S106
        self.assertEqual(cleared.status_code, 302)
        connector.refresh_from_db()
        self.assertEqual((connector.secret_2, connector.options), ("", {"all_organizations": True}))
        op = self.run_operation(connector, OperationType.DISCOVER, CobaltFake([orgs(), *alpha_assets(),
                                                                               *beta_assets()]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(connector.records.count(), 4)

    def test_moving_to_another_host_needs_both_secrets_again(self):
        connector = self.make_cobalt(secret_2=BETA_TOKEN)
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})
        moved = self.form_data(location="https://api.us.cobalt.io", secret=TOKEN + "x")
        refused = self.client.post(url, moved)
        self.assertEqual(refused.status_code, 200)
        self.assertEqual(refused.context["form"].errors["secret_2"],
                         ["Enter the Organization Token again to send it to a different location host."])
        connector.refresh_from_db()
        self.assertEqual(connector.location, API)
        saved = self.client.post(url, {**moved, "secret_2": BETA_TOKEN + "y"})
        self.assertEqual(saved.status_code, 302)
        connector.refresh_from_db()
        self.assertEqual((connector.location, prepare_for_view(connector.secret_2)),
                         ("https://api.us.cobalt.io", BETA_TOKEN + "y"))

    def test_a_connector_pinned_by_organization_id_must_choose_again(self):
        """Saved by this fork between 2026-12-09 and 2026-12-10 with an Organization ID: its pin has no token."""
        connector = self.make_cobalt()
        UpstreamConnector.objects.filter(pk=connector.pk).update(options={"organization_id": ALPHA})
        connector.refresh_from_db()
        fake = CobaltFake([])
        op = self.run_operation(connector, OperationType.DISCOVER, fake)
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertTrue(op.errors[0].endswith(NO_ORG_CHOICE), op.errors)
        self.assertEqual(fake.made, [])
        self.assertIn("secret_2__all", UpstreamConnectorForm(
            connector=connector, spec=get_spec("cobalt"), user=self.admin).fields)

    def test_the_organization_token_never_leaves_in_errors_or_logs(self):
        connector = self.make_cobalt(secret_2=ALPHA_TOKEN)
        self.mapped(connector)
        stop = keep_logs()
        try:
            op = self.run_operation(connector, OperationType.SYNC, CobaltFake([
                orgs(), *alpha_assets(page2=False),
                get(FINDINGS, finding_params(), status=500, raw=f"bad org token {ALPHA_TOKEN}".encode(),
                    org=ALPHA_TOKEN)]))
        finally:
            logged, _records = stop()
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertNotIn(ALPHA_TOKEN, json.dumps([op.errors, op.warnings, op.summary]) + logged)
        redacted, changed = redact_text(f"X-Org-Token: {ALPHA_TOKEN}")
        self.assertTrue(changed)
        self.assertNotIn(ALPHA_TOKEN, redacted)
