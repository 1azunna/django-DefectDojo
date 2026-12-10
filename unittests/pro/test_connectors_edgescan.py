"""
Tests for the native Edgescan connector (owner decision 2026-12-08, part 5: rebuilt after upstream 3.6.0 removed the
OSS Edgescan API importer it used to pull through).

The API responses are doc-derived (Edgescan's API Guide v1.3 and the removed OSS importer's fixture), not recorded;
see unittests/scans/pro/edgescan/README.md. HTTP is faked only at requests.Session.request, as a table of expected
requests: each request's method, URL, query parameters, its exact headers (X-API-TOKEN and Accept, nothing else),
body and redirect flag are checked, and a request not in the table is recorded (and answered 599) rather than raised,
because the runner swallows exceptions. Every test lists at page size 2 (l=2), paging by offset (o) up to the
reported total.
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

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "scans" / "pro" / "edgescan"
API = "https://live.edgescan.com"
# A placeholder in the shape of the guide's sample (hex, "|", digits), not a credential
TOKEN = "EXAMPLE5d90c7ecf574d728|265"
ACCEPT = "application/json"
ASSETS = f"{API}/api/v1/assets.json"
VULNS = f"{API}/api/v1/vulnerabilities.json"
ASSET = "60"
V1 = "21581"  # severity 4, CWE-79, CVE-2026-0001, CVSS v3 vector
V2 = "21582"  # severity 3
V3 = "21583"  # severity 1
ALL_UIDS = {V1, V2, V3}
ATTRIBUTES = {"ASSET_ID": ASSET, "ASSET_NAME": "Alpha Web"}
TOKEN_REFUSED = ("Edgescan did not accept the API token. Create a new API token (Account settings > API tokens in "
                 "Edgescan) and save it on the connector.")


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


class EdgescanFake:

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
                    and call["method"] == "GET" and headers == {"X-API-TOKEN": self.token, "Accept": ACCEPT}
                    and call["json"] is None and call["data"] is None and call["allow_redirects"] is False):
                self.made.append((idx, call))
                return response(entry.get("response"), entry.get("status", 200), entry.get("headers"),
                                entry.get("raw"))
        self.unexpected.append(call)
        return response({"message": "unexpected request"}, 599)

    def assert_complete(self, test):
        test.assertEqual(self.unexpected, [])
        test.assertEqual(sorted(i for i, _c in self.made), list(range(len(self.expected))))


def get(url, params=None, data=None, status=200, headers=None, raw=None):
    return {"url": url, "params": params, "response": load(data) if isinstance(data, str) else data,
            "status": status, "headers": headers, "raw": raw}


def asset_params(offset=0):
    return {"l": 2, "o": offset, "s[id]": "asc"}


def assets(data="assets_page1.json", status=200, headers=None, raw=None, offset=0):
    return get(ASSETS, asset_params(offset), data, status, headers, raw)


def all_assets():
    return [assets(), assets("assets_page2.json", offset=2)]


def vuln_params(offset=0, asset=ASSET, **extra):
    key = "c[asset_id_in]" if "," in asset else "c[asset_id]"
    return {key: asset, "c[status]": "open", "l": 2, "o": offset, "s[id]": "asc", **extra}


def vulns_pages(page1="vulnerabilities_page1.json", page2="vulnerabilities_page2.json"):
    return [get(VULNS, vuln_params(), page1), get(VULNS, vuln_params(2), page2)]


def sync_table():
    """A sync of the asset 60 record: prove the token (asset 60 is on the first asset page), then its vulnerabilities."""
    return [assets(), *vulns_pages()]


def vuln_page(*items, total=None):
    """One vulnerabilities page holding exactly these items."""
    return {"total": len(items) if total is None else total, "count": len(items), "vulnerabilities": list(items)}


def first_item(**fields):
    item = load("vulnerabilities_page1.json")["vulnerabilities"][0]
    item.update(fields)
    return item


class EdgescanWorldMixin(ConnectorWorldMixin):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    real_egress = False  # True: the egress policy checks the location for real

    def setUp(self):
        super().setUp()
        patchers = [patch("dojo.pro.connectors.fetchers.edgescan.PAGE_SIZE", 2)]
        if not self.real_egress:
            patchers.append(patch(SSRF_CHECK))
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def make_edgescan(self, **options):
        data = {"label": "Edgescan", "location": f"{API}/", "secret": TOKEN, "minimum_severity": "Info",
                "enabled": True, "sync_interval_hours": 24, "sync_time": time(0, 15), "discovery_interval_hours": 24,
                "discovery_time": time(0, 0), "auto_map": False, "opened_after": "", **options}
        return services.save_connector(get_spec("edgescan"), data, user=self.admin)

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
        op = self.run_operation(connector, OperationType.SYNC, EdgescanFake(sync_table()))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        return op

    def sync_page(self, connector, data):
        return self.run_operation(connector, OperationType.SYNC, EdgescanFake(
            [assets(), get(VULNS, vuln_params(), data)]))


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


class EdgescanDiscoveryTest(EdgescanWorldMixin, DojoTestCase):

    def test_discovery_lists_every_asset_across_pages_with_attributes(self):
        connector = self.make_edgescan()
        fake = EdgescanFake(all_assets())
        op = self.run_operation(connector, OperationType.DISCOVER, fake)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.summary["visible"], 3)
        records = {r.vendor_id: r for r in connector.records.all()}
        self.assertEqual(set(records), {"60", "61", "62"})
        web = records[ASSET]
        self.assertEqual((web.vendor_name, web.vendor_key_2, web.state), ("Alpha Web", "", RecordState.NEW))
        self.assertEqual(web.attributes, ATTRIBUTES)
        self.assertEqual(records["62"].attributes, {"ASSET_ID": "62", "ASSET_NAME": "Gamma App"})
        self.assertEqual([c["url"] for _i, c in fake.made], [ASSETS, ASSETS])

    def test_refused_token_fails_discovery_and_writes_no_record(self):
        connector = self.make_edgescan()
        for status in (401, 403):
            with self.subTest(status=status):
                op = self.run_operation(connector, OperationType.DISCOVER, EdgescanFake(
                    [assets("error_forbidden.json", status)]))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(op.errors, [TOKEN_REFUSED])
                self.assertTrue(op.summary["auth_refused"])
                self.assertEqual(connector.records.count(), 0)

    def test_an_anonymous_answer_is_not_authentication(self):
        """A server that answers callers it does not know with empty lists never stands in for a real login."""
        connector = self.make_edgescan()
        product = self.mapped(connector)
        self.full_sync(connector)
        record = connector.records.get()
        no_id = load("assets_page1.json")
        for asset in no_id["assets"]:
            asset["id"] = None
        odd_ids = load("assets_page1.json")
        for asset, value in zip(odd_ids["assets"], ("60", True), strict=True):
            asset["id"] = value
        for name, answer in (("anonymous", "assets_anonymous.json"), ("no id", no_id), ("odd ids", odd_ids),
                             ("not a list", {"total": 1, "count": 1, "assets": {"id": 60}}),
                             ("not objects", {"total": 2, "count": 2, "assets": ["x", 1]}),
                             ("no total", {"assets": load("assets_page1.json")["assets"]}),
                             ("a list", [{"id": 60, "name": "Alpha Web"}])):
            for operation in (OperationType.SYNC, OperationType.DISCOVER):
                with self.subTest(name, operation=operation):
                    # Each case starts from a present record (a broken one must not leave the next nothing to sync)
                    UpstreamRecord.objects.filter(pk=record.pk).update(state=RecordState.GOOD)
                    # Only the proof is asked: vulnerabilities (empty to an anonymous caller) never are
                    op = self.run_operation(connector, operation, EdgescanFake([assets(answer)]))
                    self.assertEqual(op.status, OperationStatus.FAILED)
                    self.assertTrue(op.errors[-1].endswith(TOKEN_REFUSED), op.errors)
                    self.assertEqual(op.findings_closed, 0)
                    record.refresh_from_db()
                    self.assertEqual(record.state, RecordState.GOOD)  # discover marked nothing missing
                    self.assertEqual(set(self.findings(product, active=True)), ALL_UIDS)

    def test_a_malformed_token_is_never_sent(self):
        connector = self.make_edgescan()
        for token in ("with space", "tok\r\nX-Injected: 1", "passé-token", "t" * 901, "tab\ttoken"):
            with self.subTest(token=token[:20]):
                UpstreamConnector.objects.filter(pk=connector.pk).update(secret=dojo_crypto_encrypt(token))
                connector.refresh_from_db()
                fake = EdgescanFake([], token=token)
                op = self.run_operation(connector, OperationType.DISCOVER, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(op.errors, [TOKEN_REFUSED])
                self.assertEqual(fake.made, [])
                self.assertEqual(fake.unexpected, [])

    def test_discovery_over_the_asset_cap_fails_and_writes_nothing(self):
        connector = self.make_edgescan()
        for name, table in (("total over the cap", [assets()]),
                            ("items over the cap", [assets({"total": 1, "count": 2,
                                                            "assets": load("assets_page1.json")["assets"]})])):
            with self.subTest(name), patch("dojo.pro.connectors.fetchers.edgescan.MAX_ASSETS", 1):
                op = self.run_operation(connector, OperationType.DISCOVER, EdgescanFake(table))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertIn("Edgescan lists more than 1 assets", op.errors[0])
                self.assertEqual(connector.records.count(), 0)

    def test_discovery_skips_assets_without_a_usable_id_and_cleans_names(self):
        connector = self.make_edgescan()
        page = load("assets_page2.json")
        good = page["assets"][0]
        good["name"] = ["not", "text"]
        bad = []
        for value in ("62", "", None, True, -1, 0, 10**13, 1.5):
            item = dict(good)
            item["id"] = value
            bad.append(item)
        nul_name = dict(good)
        nul_name["id"] = 63
        nul_name["name"] = "Nul\x00 " + "t" * 300
        page["assets"] = [*bad, {"name": "no id"}, good, nul_name]
        page["total"] = page["count"] = len(page["assets"])
        with patch("dojo.pro.connectors.fetchers.edgescan.PAGE_SIZE", 20):
            op = self.run_operation(connector, OperationType.DISCOVER, EdgescanFake(
                [get(ASSETS, {"l": 20, "o": 0, "s[id]": "asc"}, page)]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        records = {r.vendor_id: r for r in connector.records.all()}
        self.assertEqual(set(records), {"62", "63"})
        self.assertEqual(records["62"].vendor_name, "62")
        self.assertEqual(records["63"].vendor_name, ("Nul " + "t" * 300)[:200])


class EdgescanSyncTest(EdgescanWorldMixin, DojoTestCase):

    maxDiff = None

    def test_sync_imports_the_assets_open_vulnerabilities_across_pages(self):
        connector = self.make_edgescan()
        product = self.mapped(connector)
        op = self.full_sync(connector)

        found = self.findings(product)
        self.assertEqual(set(found), ALL_UIDS)
        self.assertEqual(op.findings_new, 3)
        self.assertEqual({k: f.severity for k, f in found.items()}, {V1: "High", V2: "Medium", V3: "Info"})
        xss = found[V1]
        self.assertEqual(xss.title.casefold(), "cross-site scripting (reflected)")  # DefectDojo title-cases on save
        self.assertEqual((xss.active, xss.verified, xss.static_finding, xss.dynamic_finding),
                         (True, True, False, True))
        self.assertTrue(xss.description.startswith("Placeholder description of reflected XSS."))
        for line in ("**Status:** open", "**Location:** https://app.alpha.example.com/search",
                     "**Layer:** application", "**Risk:** 4", "**Threat:** 5", "**CVSS score:** 6.1"):
            self.assertIn(line, xss.description)
        self.assertEqual(xss.mitigation, "Encode output for its context.")
        self.assertEqual(xss.cwe, 79)
        self.assertEqual(xss.cvssv3, "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
        self.assertEqual(set(xss.vulnerability_ids), {"CVE-2026-0001"})
        self.assertEqual(str(xss.date), "2026-10-05")
        self.assertEqual(found[V2].cwe, 326)
        test = Test.objects.get(engagement__product=product)
        self.assertEqual(test.test_type.name, "Edgescan - Connectors Import")
        self.assertEqual(test.deduplication_algorithm, "unique_id_from_tool")

    def test_a_stored_opened_after_is_ignored(self):
        """Pro has no Opened After option (owner decision 2026-12-10): a date a connector stored is never sent."""
        connector = self.make_edgescan()
        UpstreamConnector.objects.filter(pk=connector.pk).update(options={"opened_after": "2026-10-01"})
        connector.refresh_from_db()
        product = self.mapped(connector)
        op = self.run_operation(connector, OperationType.SYNC, EdgescanFake(
            [assets(), get(VULNS, vuln_params(), "vulnerabilities_empty.json")]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.findings(product), {})

    def test_an_asset_on_a_later_page_is_found(self):
        connector = self.make_edgescan()
        product = self.mapped(connector, vendor_id="62", name="Gamma App", attributes={})
        op = self.run_operation(connector, OperationType.SYNC, EdgescanFake(
            [*all_assets(), get(VULNS, vuln_params(asset="62"), "vulnerabilities_empty.json")]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.findings(product), {})

    def test_a_vanished_asset_marks_the_record_missing_and_closes_nothing(self):
        connector = self.make_edgescan()
        product = self.mapped(connector)
        self.full_sync(connector)
        record = connector.records.get()
        similar = load("assets_page1.json")
        similar["assets"][0]["id"] = 600  # starts with the ID; it is not it
        op = self.run_operation(connector, OperationType.SYNC, EdgescanFake(
            [assets(similar), assets("assets_page2.json", offset=2)]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, [f"{record.display_name}: Edgescan has no asset 60."])
        self.assertEqual(op.findings_closed, 0)
        record.refresh_from_db()
        self.assertEqual(record.state, RecordState.MISSING)
        self.assertEqual(len(self.findings(product, active=True)), 3)

    def test_a_record_without_a_usable_asset_id_is_gone_without_a_request(self):
        connector = self.make_edgescan()
        for vendor_id in ("   ", "../../users", "60,", "6O", "-60", "1" * 13, ",".join(["7"] * 51)):
            with self.subTest(vendor_id=vendor_id[:20]):
                UpstreamRecord.objects.filter(connector=connector).delete()
                record = UpstreamRecord.objects.create(connector=connector, vendor_id=vendor_id, vendor_name="Blank",
                                                       state=RecordState.GOOD)
                services.map_record(record, product=Product.objects.create(
                    name=f"Blank {vendor_id[:20]}", prod_type=self.prod_type, description="b"))
                fake = EdgescanFake([])
                op = self.run_operation(connector, OperationType.SYNC, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(fake.made, [])
                self.assertIn("The record has no usable Edgescan asset ID.", op.errors[0])
                record.refresh_from_db()
                self.assertEqual(record.state, RecordState.MISSING)

    def test_no_vulnerabilities_imports_nothing_and_succeeds(self):
        connector = self.make_edgescan()
        product = self.mapped(connector)
        op = self.sync_page(connector, "vulnerabilities_empty.json")
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(self.findings(product), {})

    def test_rerun_is_idempotent(self):
        connector = self.make_edgescan()
        product = self.mapped(connector)
        self.full_sync(connector)
        ids = {k: f.id for k, f in self.findings(product).items()}

        op = self.full_sync(connector)

        self.assertEqual((op.findings_new, op.findings_closed, op.findings_untouched), (0, 0, 3))
        self.assertEqual({k: f.id for k, f in self.findings(product).items()}, ids)
        self.assertEqual(Test.objects.filter(engagement__product=product).count(), 1)

    def test_a_vulnerability_no_longer_open_is_mitigated_next_sync(self):
        connector = self.make_edgescan()
        product = self.mapped(connector)
        self.full_sync(connector)

        page1 = load("vulnerabilities_page1.json")
        page1["total"] = 2  # V3 is no longer listed as open
        op = self.sync_page(connector, page1)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(self.findings(product, active=True)), {V1, V2})
        self.assertTrue(self.findings(product, active=False)[V3].is_mitigated)

    def test_failed_page_fails_the_record_and_changes_nothing(self):
        connector = self.make_edgescan()
        product = self.mapped(connector)
        self.full_sync(connector)

        op = self.run_operation(connector, OperationType.SYNC, EdgescanFake(
            [assets(), get(VULNS, vuln_params(), "vulnerabilities_page1.json"),
             get(VULNS, vuln_params(2), {"message": "boom"}, 500)]))

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(len(op.errors), 1)
        self.assertIn("Edgescan answered /api/v1/vulnerabilities.json with HTTP 500.", op.errors[0])
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(len(self.findings(product, active=True)), 3)

    def test_malformed_json_fails_the_record_and_changes_nothing(self):
        connector = self.make_edgescan()
        product = self.mapped(connector)
        self.full_sync(connector)

        cases = {"html": (get(VULNS, vuln_params(), raw=b"<html>proxy error</html>"),
                          "Edgescan returned an unusable response from /api/v1/vulnerabilities.json."),
                 "no list": (get(VULNS, vuln_params(), {"total": 0, "count": 0}),
                             "Edgescan returned an unexpected response from /api/v1/vulnerabilities.json."),
                 "a list": (get(VULNS, vuln_params(), ["not", "an", "object"]),
                            "Edgescan returned an unexpected response from /api/v1/vulnerabilities.json.")}
        for name, (bad, message) in cases.items():
            with self.subTest(name):
                op = self.run_operation(connector, OperationType.SYNC, EdgescanFake([assets(), bad]))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(len(op.errors), 1)
                self.assertIn(message, op.errors[0])
                self.assertEqual(op.findings_closed, 0)
                self.assertEqual(len(self.findings(product, active=True)), 3)

    def test_auth_error_fails_the_sync_and_the_token_is_never_logged(self):
        connector = self.make_edgescan()
        product = self.mapped(connector)
        self.full_sync(connector)
        stop = keep_logs()
        try:
            op = self.run_operation(connector, OperationType.SYNC, EdgescanFake(
                [assets(), get(VULNS, vuln_params(), "error_forbidden.json", 401)]))
        finally:
            logged, records = stop()

        self.assertEqual(op.status, OperationStatus.FAILED)
        # A 401 after the proof says what a 403 says (review follow-up 2026-12-10)
        self.assertEqual(op.errors, [TOKEN_REFUSED])
        self.assertTrue(op.summary["auth_refused"])
        self.assertEqual(op.findings_closed, 0)
        self.assertEqual(len(self.findings(product, active=True)), 3)
        self.assertIn("dojo.pro.connectors.services", {r.name for r in records})  # the failed run was logged
        stored = json.dumps([op.errors, op.warnings, op.summary,
                             list(connector.records.values_list("attributes", flat=True)), connector.options])
        self.assertNotIn(TOKEN, logged)
        self.assertNotIn(TOKEN, stored)

    def test_rate_limit_is_retried_after_retry_after(self):
        connector = self.make_edgescan()
        product = self.mapped(connector)
        limited = get(VULNS, vuln_params(2), {"message": "Too many requests"}, 429, {"Retry-After": "0"})
        table = sync_table()
        op = self.run_operation(connector, OperationType.SYNC, EdgescanFake([*table[:-1], limited, table[-1]]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(self.findings(product)), ALL_UIDS)

    def second_record(self, connector):
        second = UpstreamRecord.objects.create(connector=connector, vendor_id="61", vendor_name="Beta Net",
                                               attributes={"ASSET_ID": "61", "ASSET_NAME": "Beta Net"})
        services.map_record(second, product=Product.objects.create(name="Beta Net", prod_type=self.prod_type,
                                                                   description="b"))
        # Synced before, so asset 60 (never synced) runs first and asset 61 is the one deferred
        UpstreamRecord.objects.filter(pk=second.pk).update(last_synced_at=timezone.now())

    def test_persistent_rate_limit_fails_the_record_and_defers_the_rest(self):
        connector = self.make_edgescan()
        product = self.mapped(connector)
        self.second_record(connector)
        limited = [get(VULNS, vuln_params(), {"message": "Too many requests"}, 429, {"Retry-After": "0"})
                   for _ in range(3)]
        op = self.run_operation(connector, OperationType.SYNC, EdgescanFake([assets(), *limited]))

        self.assertNotEqual(op.status, OperationStatus.SUCCESS)
        self.assertEqual(len(op.errors), 1)
        self.assertIn("Rate limit exceeded", op.errors[0])
        self.assertEqual(op.summary["deferred"], 1)
        self.assertEqual(self.findings(product), {})

    def test_unusable_retry_after_defers_without_retrying(self):
        connector = self.make_edgescan()
        self.mapped(connector)
        self.second_record(connector)
        for value in ("NaN", "inf", "-1", "61", "Wed, 21 Oct 2026 07:28:00 GMT", None):
            with self.subTest(retry_after=value):
                fake = EdgescanFake([assets(), get(VULNS, vuln_params(), {"message": "slow down"}, 429,
                                                   {"Retry-After": value} if value else None)])
                op = self.run_operation(connector, OperationType.SYNC, fake)
                self.assertEqual(len(fake.made), len(fake.expected))  # the 429 was not retried
                self.assertEqual(len(op.errors), 1)
                self.assertIn("Rate limit exceeded", op.errors[0])
                self.assertEqual(op.summary["deferred"], 1)

    def test_more_vulnerabilities_than_the_cap_fails_with_a_message(self):
        connector = self.make_edgescan()
        product = self.mapped(connector)
        self.full_sync(connector)
        lying = load("vulnerabilities_page1.json")
        lying["total"] = 1  # a total can lie: the items actually returned count too
        for name, page in (("total", "vulnerabilities_page1.json"), ("items returned", lying)):
            with self.subTest(name), patch("dojo.pro.connectors.fetchers.edgescan.MAX_VULNERABILITIES", 1):
                op = self.sync_page(connector, page)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertIn("open vulnerabilities for Alpha Web; the connector imports at most 1.", op.errors[0])
                self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
                self.assertEqual(set(self.findings(product, active=True)), ALL_UIDS)

    def test_minimum_severity_drops_lower_findings(self):
        connector = self.make_edgescan(minimum_severity="Medium")
        product = self.mapped(connector)
        self.full_sync(connector)
        self.assertEqual(set(self.findings(product)), {V1, V2})


class EdgescanUntrustedDataTest(EdgescanWorldMixin, DojoTestCase):

    """The SonarQube, Black Duck, Bugcrowd and Cobalt.io reviews' hardening, from the start."""

    def synced(self):
        connector = self.make_edgescan()
        product = self.mapped(connector)
        self.full_sync(connector)
        return connector, product

    def assert_nothing_changed(self, op, product):
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual((op.findings_new, op.findings_closed), (0, 0))
        self.assertEqual(set(self.findings(product, active=True)), ALL_UIDS)

    def test_hostile_fields_are_cleaned_and_the_finding_imported(self):
        connector, product = self.synced()
        hostile = first_item(id=31001, name="evil\x00 " + "t" * 600, description=["not", "text"], severity=True,
                             remediation={"a": 1}, date_opened="2026-10-01" + "x" * 100, risk=10**400, threat=True,
                             layer=7, location="https://x.example.com/\x00" + "u" * 3000, label="L\x00bl",
                             cwes=["CWE-79x", 79, "CWE-" + "9" * 30, None, "CWE-89"], cves=["CVE-2026-0002\x00",
                                                                                           "not-a-cve", 7,
                                                                                           "CVE-2026-0003"],
                             cvss_vector="CVSS:3.0/garbage", cvss_score=float("inf"))
        huge = first_item(id=31002, severity=9, name="Odd severity", date_opened=12, cwes="CWE-79", cves="CVE-x",
                          cvss_version=True, cvss_score=10**400)
        rest = load("vulnerabilities_page1.json")["vulnerabilities"] + load("vulnerabilities_page2.json")[
            "vulnerabilities"]
        with patch("dojo.pro.connectors.fetchers.edgescan.PAGE_SIZE", 20):
            op = self.run_operation(connector, OperationType.SYNC, EdgescanFake(
                [get(ASSETS, {"l": 20, "o": 0, "s[id]": "asc"}, "assets_page1.json"),
                 get(VULNS, {**vuln_params(), "l": 20}, vuln_page(hostile, huge, *rest))]))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        found = self.findings(product, active=True)
        self.assertEqual(set(found), {*ALL_UIDS, "31001", "31002"})
        finding = found["31001"]
        self.assertEqual(len(finding.title), 511)
        text = finding.title + finding.description + (finding.mitigation or "")
        self.assertNotIn("\x00", text)
        self.assertEqual(finding.severity, "Info")  # a bool is not an Edgescan severity
        self.assertNotIn("['not', 'text']", finding.description)
        self.assertIsNone(finding.mitigation)
        self.assertNotIn("**Risk:**", finding.description)  # a huge number is dropped, not an OverflowError
        self.assertNotIn("**Threat:**", finding.description)  # a bool is not a number
        self.assertNotIn("**Layer:**", finding.description)
        self.assertNotIn("**CVSS score:**", finding.description)
        self.assertIn("**Label:** Lbl", finding.description)
        self.assertLessEqual(len(finding.description), 14_000)
        self.assertEqual(finding.cwe, 89)  # the first CWE that is one
        self.assertEqual(set(finding.vulnerability_ids), {"CVE-2026-0002", "CVE-2026-0003"})
        self.assertIsNone(finding.cvssv3)
        self.assertEqual(found["31002"].severity, "Info")
        self.assertEqual(found["31002"].date, timezone.now().date())  # no date read from a non-string
        self.assertEqual(found["31002"].cwe, 0)
        self.assertFalse(found["31002"].vulnerability_ids)

    def test_unusable_vulnerability_id_fails_the_record_before_the_import(self):
        connector, product = self.synced()
        for name, value in (("string", "21581"), ("bool", True), ("missing", None), ("zero", 0), ("negative", -5),
                            ("float", 1.5), ("huge", 10**13)):
            with self.subTest(name):
                item = first_item(id=value)
                if value is None:
                    del item["id"]
                op = self.sync_page(connector, vuln_page(item))
                self.assert_nothing_changed(op, product)
                self.assertIn("Edgescan returned a vulnerability without a usable ID", op.errors[0])

    def test_a_vulnerability_that_is_not_open_fails_the_record(self):
        connector, product = self.synced()
        for status in ("closed", None, ["open"]):
            with self.subTest(status=status):
                op = self.sync_page(connector, vuln_page(first_item(status=status)))
                self.assert_nothing_changed(op, product)
                self.assertIn("Edgescan returned a vulnerability that is not open for Alpha Web", op.errors[0])

    def test_untrustworthy_paging_fails_the_record_and_closes_nothing(self):
        connector, product = self.synced()
        first = get(VULNS, vuln_params(), "vulnerabilities_page1.json")
        cases = {
            "negative total": [get(VULNS, vuln_params(), vuln_page(first_item(), total=-1))],
            "boolean total": [get(VULNS, vuln_params(), vuln_page(first_item(), total=True))],
            "string total": [get(VULNS, vuln_params(), vuln_page(first_item(), total="3"))],
            "no total": [get(VULNS, vuln_params(), {"vulnerabilities": [first_item()]})],
            "empty page before the total": [first, get(VULNS, vuln_params(2), vuln_page(total=3))],
            "empty first page with a total": [get(VULNS, vuln_params(), vuln_page(total=2))],
            "total shrinks below what was read": [first, get(VULNS, vuln_params(2), vuln_page(total=1))],
            "total shrinks, page not empty": [first, get(VULNS, vuln_params(2), vuln_page(
                load("vulnerabilities_page2.json")["vulnerabilities"][0], total=1))],
            "non-object item": [get(VULNS, vuln_params(), vuln_page(first_item(), "x"))],
            "list not a list": [get(VULNS, vuln_params(), {"total": 1, "vulnerabilities": {"a": first_item()}})],
        }
        for name, table in cases.items():
            with self.subTest(name):
                op = self.run_operation(connector, OperationType.SYNC, EdgescanFake([assets(), *table]))
                self.assert_nothing_changed(op, product)
                self.assertIn("Edgescan returned an unexpected response from /api/v1/vulnerabilities.json",
                              op.errors[0])

    def test_a_vulnerability_of_another_asset_fails_the_record(self):
        connector, product = self.synced()
        missing = first_item()
        del missing["asset_id"]
        for name, item in (("another asset", first_item(asset_id=61)), ("missing", missing),
                           ("null", first_item(asset_id=None)), ("string", first_item(asset_id="60")),
                           ("bool", first_item(asset_id=True))):
            with self.subTest(name):
                op = self.sync_page(connector, vuln_page(item))
                self.assert_nothing_changed(op, product)
                self.assertIn("Edgescan returned a vulnerability of another asset for Alpha Web", op.errors[0])

    def test_requests_stay_on_the_server_and_links_are_never_followed(self):
        connector, _product = self.synced()
        page1 = load("vulnerabilities_page1.json")
        page1["links"] = {"next": "https://evil.example.net/api/v1/vulnerabilities.json?o=2"}
        page1["next"] = "//evil.example.net/x"
        fake = EdgescanFake([assets(), get(VULNS, vuln_params(), page1),
                             get(VULNS, vuln_params(2), "vulnerabilities_page2.json")])
        op = self.run_operation(connector, OperationType.SYNC, fake)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertTrue(all(c["url"].startswith(f"{API}/api/v1/") for _i, c in fake.made))

    def test_an_odd_asset_listing_page_fails_the_record(self):
        connector, product = self.synced()
        UpstreamRecord.objects.filter(connector=connector).update(vendor_id="62")
        odd = load("assets_page2.json")
        odd["assets"][0] = "not an object"
        op = self.run_operation(connector, OperationType.SYNC, EdgescanFake(
            [assets(), assets(odd, offset=2)]))
        self.assert_nothing_changed(op, product)
        self.assertIn("Edgescan returned an unexpected response from /api/v1/assets.json", op.errors[0])


class EdgescanConfigurationTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SeededBehaviourSettingsMixin,
                                EdgescanWorldMixin, DojoTestCase):

    def form(self, **overrides):
        data = {"secret": TOKEN, "location": f"{API}/", "label": "Edgescan", "minimum_severity": "Info",
                "enabled": "on", "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM", "opened_after": "", **overrides}
        return {k: v for k, v in data.items() if v is not None}

    def test_catalog_offers_edgescan_as_pro_does(self):
        self.client.force_login(self.admin)
        new_url = reverse("pro_connectors_upstream_new", kwargs={"key": "edgescan"})
        listing = self.client.get(reverse("pro_connectors_upstream"))
        new = self.client.get(new_url)

        self.assertEqual((listing.status_code, new.status_code), (200, 200))
        entry = next(s for s in catalog() if s.key == "edgescan")
        self.assertTrue(entry.available)
        self.assertEqual(entry.display_name, "Edgescan")
        self.assertContains(listing, new_url)
        form = new.context["form"]
        # Pro: Location https://live.edgescan.com (or the tenant's host); every asset is a record
        self.assertEqual(form["location"].value(), API)
        spec = get_spec("edgescan")
        self.assertTrue(spec.supports_discovery)
        self.assertTrue(UpstreamConnectorForm(self.form(), spec=spec, user=self.admin).is_valid())
        # Pro's only option is Minimum Severity (owner decision 2026-12-10): no Opened After, no Any date box
        self.assertEqual(spec.import_fields, ())
        self.assertNotIn("opened_after", form.fields)
        self.assertNotIn("opened_after__all", form.fields)
        dated = UpstreamConnectorForm(self.form(opened_after="2026-10-01"), spec=spec, user=self.admin)
        self.assertTrue(dated.is_valid(), dated.errors)
        self.assertEqual(spec.options_for(dated.cleaned_data), {})

    def test_location_is_normalised_and_must_be_a_plain_https_url(self):
        spec = get_spec("edgescan")
        for given, stored in ((f"{API}/", API), (f" {API}// ", API), ("HTTPS://live.edgescan.com", API),
                              ("https://tenant.edgescan.example/", "https://tenant.edgescan.example")):
            with self.subTest(given=given):
                form = UpstreamConnectorForm(self.form(location=given), spec=spec, user=self.admin)
                self.assertTrue(form.is_valid(), form.errors)
                self.assertEqual(form.cleaned_data["location"], stored)
        for location in ("http://live.edgescan.com", "https://live.edgescan.com:99999", "https://live.edgescan.com:0",
                         "https://live.edge scan.com", "https://live.edgescan.com/a\tb", "https://live.edgescan.com/a\x7fb",
                         "https://user:pw@live.edgescan.com", "https://live.edgescan.com/?x=1",
                         "https://live.edgescan.com\\x"):
            with self.subTest(location=location):
                form = UpstreamConnectorForm(self.form(location=location), spec=spec, user=self.admin)
                self.assertFalse(form.is_valid())
                self.assertIn("location", form.errors)

    def test_token_must_be_visible_ascii(self):
        spec = get_spec("edgescan")
        for token in ("with space", "passé", "tab\tx"):
            with self.subTest(token=token):
                form = UpstreamConnectorForm(self.form(secret=token), spec=spec, user=self.admin)
                self.assertFalse(form.is_valid())
                self.assertIn("secret", form.errors)

    def test_secret_is_write_only(self):
        connector = self.make_edgescan()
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

    def test_edgescan_tokens_are_redacted(self):
        for secret in (TOKEN, "EX!$%&*()[]{}<>?.tok~en;x'y,z"):
            for text in (f"X-API-TOKEN: {secret}", f"x-api-token={secret} refused", f'{{"X-API-TOKEN": "{secret}"}}',
                         f"'X-API-TOKEN': '{secret}'"):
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
                connector = self.make_edgescan(label=f"Edgescan rbac={rbac}")
                product = self.mapped(connector, name=f"Alpha rbac={rbac}")
                before = (UpstreamConnector.objects.count(), UpstreamOperation.objects.count())
                data = self.form(label=f"sneaky {rbac}")
                for user in (self.reader, self.outsider):
                    self.client.force_login(user)
                    for url in (reverse("pro_connectors_upstream_new", kwargs={"key": "edgescan"}),
                                reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})):
                        assert_denied(self, self.client.get(url))
                        assert_denied(self, self.client.post(url, data))
                    for operation in ("sync", "discover"):
                        assert_denied(self, self.client.post(reverse(
                            "pro_connectors_upstream_run", kwargs={"cid": connector.id, "operation": operation})))
                self.assertEqual((UpstreamConnector.objects.count(), UpstreamOperation.objects.count()), before)
                connector.refresh_from_db()
                self.assertEqual(connector.label, f"Edgescan rbac={rbac}")
                self.client.force_login(self.admin)
                self.assertEqual(self.client.get(reverse("pro_connectors_upstream_new",
                                                         kwargs={"key": "edgescan"})).status_code, 200)
                # A run attributed to a user who may not import into the asset contacts nobody and imports nothing
                fake = EdgescanFake([])
                op = self.run_operation(connector, OperationType.SYNC, fake, user=self.outsider)
                self.assertEqual(op.errors, [(f"Alpha rbac={rbac}: pro-outsider is not allowed to import findings into "
                                              f"Alpha rbac={rbac}.")])
                self.assertEqual(fake.made, [])
                self.assertEqual(self.findings(product), {})

    def test_page_query_counts_do_not_grow_with_connectors_or_records(self):
        self.client.force_login(self.admin)
        first = self.make_edgescan(label="one")
        self.mapped(first)
        UpstreamRecord.objects.create(connector=first, vendor_id="70", vendor_name="Extra")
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
            other = self.make_edgescan(label=f"more {n}")
            self.mapped(other, name=f"More {n}")
            UpstreamRecord.objects.create(connector=first, vendor_id=f"8{n}", vendor_name=f"Extra {n}")
        self.assertEqual(count(), baseline)


class EdgescanEgressTest(EdgescanWorldMixin, DojoTestCase):

    real_egress = True

    def test_blocked_host_is_refused_by_the_egress_policy(self):
        connector = self.make_edgescan(location="https://10.0.0.5")
        for operation in (OperationType.DISCOVER, OperationType.SYNC):
            with self.subTest(operation=operation):
                if operation == OperationType.SYNC:
                    self.mapped(connector)
                fake = EdgescanFake([])
                op = self.run_operation(connector, operation, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertTrue(op.errors[0].startswith("The location was refused:"), op.errors)
                self.assertEqual(fake.made, [])


class RetiredEdgescanConnectorTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SeededBehaviourSettingsMixin,
                                   EdgescanWorldMixin, DojoTestCase):

    """
    An Edgescan connector saved before upstream 3.6.0, as pro_connectors 0015 left it: label, location and secret
    kept, no options (its Opened After date was in the dropped Tool_Configuration's extras), records without
    attributes keyed by one asset ID or several separated by commas, the OSS scan type "Edgescan Scan" on its test.
    """

    def setUp(self):
        super().setUp()
        self.connector = UpstreamConnector.objects.create(
            connector_key="edgescan", label="Legacy Edgescan", location=API, created_by=self.admin,
            secret=dojo_crypto_encrypt(TOKEN), options={})
        self.product = Product.objects.create(name="Alpha Web", prod_type=self.prod_type, description="a")
        self.engagement = Engagement.objects.create(
            name="Edgescan Connector - Legacy Edgescan", product=self.product, target_start=timezone.now(),
            target_end=timezone.now())
        old_type, _ = Test_Type.objects.get_or_create(name="Edgescan Scan")
        self.old_test = Test.objects.create(engagement=self.engagement, test_type=old_type, scan_type="Edgescan Scan",
                                            title="Alpha Web", target_start=timezone.now(), target_end=timezone.now())
        self.record = UpstreamRecord.objects.create(
            connector=self.connector, vendor_id=ASSET, vendor_name="Alpha Web", state=RecordState.GOOD,
            product=self.product, engagement=self.engagement, mapped_at=timezone.now())
        UpstreamRecordTest.objects.create(record=self.record, subtype="default", test=self.old_test,
                                          imported_at=timezone.now())
        # As the removed OSS importer wrote them: unique_id_from_tool was the vulnerability ID, as now. The name has
        # changed on Edgescan since, so only the ID can match it
        self.kept = self.old_finding(V1, "XSS (old name)", "High")
        self.gone = self.old_finding("99999", "Old open redirect", "Low")

    def old_finding(self, uid, title, severity):
        finding = Finding(test=self.old_test, title=title, severity=severity, unique_id_from_tool=uid,
                          reporter=self.admin, active=True, verified=True, description="d", dynamic_finding=True,
                          static_finding=False)
        finding.save(dedupe_option=False)
        return finding

    def edit_data(self, **overrides):
        return {"location": API, "label": "Legacy Edgescan", "minimum_severity": "Info", "enabled": "on",
                "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM", **overrides}

    def test_sync_runs_without_a_date_choice(self):
        """Pro has no Opened After (owner decision 2026-12-10): a connector saved before 3.6.0 syncs as it is."""
        fake = EdgescanFake(sync_table())
        op = self.run_operation(self.connector, OperationType.SYNC, fake)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.record.refresh_from_db()
        self.assertEqual(self.record.state, RecordState.GOOD)
        self.assertEqual(Finding.objects.filter(test=self.old_test, active=True).count(), 3)

    def test_edit_form_asks_for_nothing_and_saves_without_the_secret(self):
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_edit", kwargs={"cid": self.connector.id})
        UpstreamConnector.objects.filter(pk=self.connector.pk).update(options={"opened_after": "2026-10-01"})
        page_ = self.client.get(url)

        self.assertEqual(page_.status_code, 200)
        form = page_.context["form"]
        self.assertEqual(form["location"].value(), API)
        self.assertNotIn("opened_after", form.fields)
        self.assertNotIn("opened_after__all", form.fields)
        self.assertNotContains(page_, TOKEN)
        self.assertNotContains(page_, "2026-10-01")
        stored = self.connector.secret
        saved = self.client.post(url, self.edit_data(label="Renamed"))
        self.assertEqual(saved.status_code, 302)
        self.connector.refresh_from_db()
        # The stored date goes with the next save; the secret stays
        self.assertEqual((self.connector.label, self.connector.secret, self.connector.options),
                         ("Renamed", stored, {}))

    def test_first_native_sync_continues_the_existing_test(self):
        self.connector.options = {"opened_after": ""}
        self.connector.save()
        op = self.run_operation(self.connector, OperationType.SYNC, EdgescanFake(sync_table()))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(Test.objects.filter(engagement__product=self.product).count(), 1)
        self.assertEqual(UpstreamRecordTest.objects.get(record=self.record).test_id, self.old_test.id)
        self.kept.refresh_from_db()
        self.gone.refresh_from_db()
        # The old scan type matches by unique_id_from_tool, the vulnerability ID both importers set
        self.assertTrue(self.kept.active)
        self.assertFalse(self.gone.active)
        self.assertTrue(self.gone.is_mitigated)
        self.assertEqual(op.findings_new, 2)
        self.assertEqual(Finding.objects.filter(test=self.old_test, active=True).count(), 3)

    def test_a_record_of_several_asset_ids_syncs_each_of_them(self):
        """Before 3.6.0 a record could name several assets ("60,61"): each is looked up, and only theirs import."""
        self.connector.options = {"opened_after": ""}
        self.connector.save()
        UpstreamRecord.objects.filter(pk=self.record.pk).update(vendor_id="60, 61")
        beta = first_item(id=21590, asset_id=61, name="Telnet server")
        page = vuln_page(first_item(), beta)
        op = self.run_operation(self.connector, OperationType.SYNC, EdgescanFake(
            [assets(), get(VULNS, vuln_params(asset="60,61"), page)]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(self.findings(self.product, active=True)), {V1, "21590"})
        # One that is not among them fails the record
        other = vuln_page(first_item(id=21591, asset_id=62))
        op = self.run_operation(self.connector, OperationType.SYNC, EdgescanFake(
            [assets(), get(VULNS, vuln_params(asset="60,61"), other)]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertIn("Edgescan returned a vulnerability of another asset", op.errors[0])

    def test_discovery_keeps_a_record_of_several_assets_while_each_is_listed(self):
        """A record saved before 3.6.0 for "60, 61" is present while Discover lists 60 and 61, missing without one."""
        UpstreamRecord.objects.filter(pk=self.record.pk).update(vendor_id="60, 61")
        partly = UpstreamRecord.objects.create(connector=self.connector, vendor_id="60,63", vendor_name="Partly",
                                               state=RecordState.GOOD)
        back = UpstreamRecord.objects.create(connector=self.connector, vendor_id="61,62", vendor_name="Back",
                                             state=RecordState.MISSING)
        op = self.run_operation(self.connector, OperationType.DISCOVER, EdgescanFake(all_assets()))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        states = dict(self.connector.records.filter(pk__in=[self.record.pk, partly.pk, back.pk])
                      .values_list("vendor_id", "state"))
        self.assertEqual(states, {"60, 61": RecordState.GOOD, "60,63": RecordState.MISSING,
                                  "61,62": RecordState.GOOD})

    def test_moving_the_location_to_another_host_needs_the_secret_again(self):
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_edit", kwargs={"cid": self.connector.id})
        UpstreamConnector.objects.filter(pk=self.connector.pk).update(location="")  # 0015 copied a blank URL
        data = self.edit_data(location="https://tenant.edgescan.example", opened_after="", opened_after__all="on")
        refused = self.client.post(url, data)
        self.assertEqual(refused.status_code, 200)
        self.assertEqual(refused.context["form"].errors["secret"],
                         ["Enter the secret again to send it to a different location host."])
        self.connector.refresh_from_db()
        self.assertEqual(self.connector.location, "")
        self.client.post(url, {**data, "secret": TOKEN + "x"})
        self.connector.refresh_from_db()
        self.assertEqual(self.connector.location, "https://tenant.edgescan.example")


def boundary_body(secret):
    """An error body whose 200-character cut falls inside the echoed secret."""
    head = "X-API-TOKEN: "
    return ("e" * (200 - len(head) - 6) + head + secret).encode()


class EdgescanSecretLeakTest(EdgescanWorldMixin, DojoTestCase):

    """The Bugcrowd review's fix, from the start: no part of the token leaves the fetcher, whatever is echoed."""

    def leaked(self, connector, table):
        stop = keep_logs()
        events_before = set(DiagnosticEvent.objects.values_list("id", flat=True))
        try:
            op = self.run_operation(connector, OperationType.SYNC, EdgescanFake(table))
        finally:
            logged, _records = stop()
        self.assertEqual(op.status, OperationStatus.FAILED)
        events = DiagnosticEvent.objects.exclude(id__in=events_before)
        self.assertTrue(events.exists())
        texts = [json.dumps([op.errors, op.warnings, op.summary]), logged]
        texts += [json.dumps([e.summary, e.detail_message, e.detail]) for e in events]
        return op, "\n".join(texts)

    def test_error_bodies_never_carry_the_token(self):
        connector = self.make_edgescan()
        self.mapped(connector)
        cases = {
            "400 echo cut at 200": [assets(), get(VULNS, vuln_params(), status=400, raw=boundary_body(TOKEN))],
            "500 full echo": [assets(), get(VULNS, vuln_params(), status=500, raw=f"token {TOKEN} refused".encode())],
            "500 bare secret": [assets(), get(VULNS, vuln_params(), {"message": TOKEN}, 500)],
            "proof 400 echo": [assets(status=400, raw=boundary_body(TOKEN))],
            "proof non-JSON echo": [assets(raw=f"<html>{TOKEN}</html>".encode())],
            "redirect off the host": [assets(status=302, headers={"Location": f"https://evil.example.net/{TOKEN}"})],
        }
        for name, table in cases.items():
            with self.subTest(name):
                op, text = self.leaked(connector, table)
                self.assertNotIn(TOKEN[-10:], text)
                self.assertNotIn(TOKEN[:16], text)
                self.assertNotIn("evil.example.net", text)
                self.assertRegex(op.errors[0], r"Edgescan (answered /api/v1/(vulnerabilities|assets)\.json with HTTP "
                                               r"(400|500)|returned an unusable response from /api/v1/assets\.json)\.")

    def test_a_rate_limited_403_on_the_proof_defers_instead_of_refusing_the_token(self):
        connector = self.make_edgescan()
        op = self.run_operation(connector, OperationType.DISCOVER, EdgescanFake([
            assets({"message": "slow down"}, 403, {"X-RateLimit-Remaining": "0", "Retry-After": "120"})]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertNotIn(TOKEN_REFUSED, op.errors)
        self.assertIn("Rate limit exceeded", op.errors[0])
        self.assertFalse(op.summary.get("auth_refused"))


class EdgescanRunWideListingTest(EdgescanWorldMixin, DojoTestCase):

    """
    The Edgescan review's follow-ups: a sync lists the assets once and reuses them across records, and a token
    revoked part-way through still fails the run as refused, never a record as gone.
    """

    def three_records(self, connector, ids=("60", "61", "62"), suffix=""):
        names = {"60": "Alpha Web", "61": "Beta Net", "62": "Gamma App", "63": "Delta Api"}
        return [self.mapped(connector, name=names[i] + suffix, attributes={}, vendor_id=i) for i in ids]

    def test_assets_are_listed_once_per_run(self):
        connector = self.make_edgescan()
        self.three_records(connector)
        fake = EdgescanFake([
            assets(), get(VULNS, vuln_params(asset="60"), "vulnerabilities_empty.json"),
            get(VULNS, vuln_params(asset="61"), "vulnerabilities_empty.json"),
            assets("assets_page2.json", offset=2), get(VULNS, vuln_params(asset="62"), "vulnerabilities_empty.json")])
        op = self.run_operation(connector, OperationType.SYNC, fake)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.records_processed, 3)
        self.assertEqual([c["url"] for _i, c in fake.made], [ASSETS, VULNS, VULNS, ASSETS, VULNS])

    def test_a_403_for_a_later_record_fails_the_run_as_a_refused_token(self):
        cases = {
            "vulnerabilities": (("60", "61"), [get(VULNS, vuln_params(asset="61"), "error_forbidden.json", 403)]),
            "assets": (("60", "62"), [assets("error_forbidden.json", 403, offset=2)]),
        }
        for name, (ids, later) in cases.items():
            with self.subTest(name):
                UpstreamRecord.objects.all().delete()
                connector = self.make_edgescan(label=f"Edgescan {name}")
                self.three_records(connector, ids, suffix=f" ({name})")
                op = self.run_operation(connector, OperationType.SYNC, EdgescanFake([
                    assets(), get(VULNS, vuln_params(asset="60"), "vulnerabilities_empty.json"), *later]))
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(op.errors, [TOKEN_REFUSED])
                self.assertTrue(op.summary["auth_refused"])
                self.assertEqual(set(connector.records.values_list("state", flat=True)), {RecordState.GOOD})

    def test_every_asset_listing_must_prove_the_token_on_its_first_page(self):
        """A listing that broke is listed again from its first page, which must name an asset like the first did."""
        connector = self.make_edgescan()
        self.three_records(connector, ("62", "63"))
        op = self.run_operation(connector, OperationType.SYNC, EdgescanFake([
            assets(), assets(status=500, offset=2), assets("assets_anonymous.json")]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors[-1], TOKEN_REFUSED)
        self.assertTrue(op.summary["auth_refused"])
        self.assertEqual(set(connector.records.values_list("state", flat=True)), {RecordState.GOOD})

    def test_a_zero_cwe_is_no_cwe(self):
        connector = self.make_edgescan()
        product = self.mapped(connector)
        op = self.sync_page(connector, vuln_page(first_item(cwes=["CWE-0", "CWE-000", "CWE-89"]),
                                                 first_item(id=21590, cwes=["CWE-0"])))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        found = self.findings(product, active=True)
        self.assertEqual(found[V1].cwe, 89)
        self.assertEqual(found["21590"].cwe, 0)

    def test_discovery_and_records_agree_on_the_largest_asset_id(self):
        connector = self.make_edgescan()
        largest, too_large = 10**12 - 1, 10**12
        page_ = {"total": 2, "count": 2, "assets": [{"id": largest, "name": "Largest"},
                                                     {"id": too_large, "name": "Too large"}]}
        op = self.run_operation(connector, OperationType.DISCOVER, EdgescanFake([assets(page_)]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(list(connector.records.values_list("vendor_id", flat=True)), [str(largest)])
        product = Product.objects.create(name="Largest", prod_type=self.prod_type, description="l")
        services.map_record(connector.records.get(), product=product)
        op = self.run_operation(connector, OperationType.SYNC, EdgescanFake([
            assets(page_), get(VULNS, vuln_params(asset=str(largest)), "vulnerabilities_empty.json")]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.findings(product), {})

    def test_a_listing_that_breaks_forgets_the_assets_it_named(self):
        """
        Record 62 reads the listing's first page (60, 61), then its second page fails. Record 60 must not rely on what
        the broken listing named: it lists again from the first page, which proves the token again.
        """
        connector = self.make_edgescan()
        self.three_records(connector, ("62", "60"))
        fake = EdgescanFake([assets(), assets(status=500, offset=2), assets(),
                             get(VULNS, vuln_params(asset="60"), "vulnerabilities_empty.json")])
        op = self.run_operation(connector, OperationType.SYNC, fake)
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual([c["url"] for _i, c in fake.made], [ASSETS, ASSETS, ASSETS, VULNS])
        self.assertEqual(op.records_processed, 2)

    def test_a_401_after_the_proof_fails_the_run_as_a_refused_token(self):
        connector = self.make_edgescan()
        self.three_records(connector, ("60", "61"))
        op = self.run_operation(connector, OperationType.SYNC, EdgescanFake([
            assets(), get(VULNS, vuln_params(asset="60"), "vulnerabilities_empty.json"),
            get(VULNS, vuln_params(asset="61"), "error_forbidden.json", 401)]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, [TOKEN_REFUSED])
        self.assertTrue(op.summary["auth_refused"])
        self.assertEqual(set(connector.records.values_list("state", flat=True)), {RecordState.GOOD})


class EdgescanMalformedRecordKeyTest(EdgescanWorldMixin, DojoTestCase):

    """Regression tests (Edgescan review tidy-ups, 2026-12-10): odd multi-asset keys and a second key."""

    def record(self, connector, vendor_id, vendor_key_2=""):
        record = UpstreamRecord.objects.create(connector=connector, vendor_id=vendor_id, vendor_key_2=vendor_key_2,
                                               vendor_name=f"Odd {vendor_id}", state=RecordState.GOOD)
        services.map_record(record, product=Product.objects.create(
            name=f"Odd {vendor_id}|{vendor_key_2}", prod_type=self.prod_type, description="o"))
        return record

    def test_odd_keys_are_gone_without_a_request(self):
        connector = self.make_edgescan()
        for vendor_id, key_2 in (("60,", ""), ("60,,61", ""), (",", ""), ("60", "61"), ("60,61", "x")):
            with self.subTest(vendor_id=vendor_id, key_2=key_2):
                UpstreamRecord.objects.filter(connector=connector).delete()
                record = self.record(connector, vendor_id, key_2)
                fake = EdgescanFake([])
                op = self.run_operation(connector, OperationType.SYNC, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(fake.made, [])
                self.assertIn("The record has no usable Edgescan asset ID.", op.errors[0])
                record.refresh_from_db()
                self.assertEqual(record.state, RecordState.MISSING)

    def test_discovery_never_keeps_odd_keys_present(self):
        connector = self.make_edgescan()
        odd = [self.record(connector, vendor_id, key_2)
               for vendor_id, key_2 in (("60,", ""), ("60,,61", ""), (",", ""), ("60", "61"), ("60,61", "x"))]
        kept = self.record(connector, "60,61")
        op = self.run_operation(connector, OperationType.DISCOVER, EdgescanFake(all_assets()))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        states = {(r.vendor_id, r.vendor_key_2): r.state for r in connector.records.filter(pk__in=[r.pk for r in odd])}
        self.assertEqual(set(states.values()), {RecordState.MISSING}, states)
        kept.refresh_from_db()
        self.assertEqual(kept.state, RecordState.GOOD)
