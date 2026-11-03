"""
Tests for the Cloudflare connector.

The API responses are doc-derived (hand-built from Cloudflare's public API reference,
https://developers.cloudflare.com/api/), not recorded; see unittests/scans/pro/cloudflare/README.md. HTTP is faked only
at requests.Session.request, as a table of expected requests. Every test lists insights at per_page 2, so the
two-page fixture (count 4) is an exact multiple and only the reported total ends the listing.
"""
from __future__ import annotations

import copy
import json
from datetime import time
from pathlib import Path
from unittest.mock import patch

import requests
from django.urls import reverse

from dojo.models import Finding, Product
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import OperationStatus, OperationType, RecordKind, RecordState
from dojo.pro.connectors.fetchers.base import RecordView, paginate_page
from dojo.pro.connectors.fetchers.cloudflare import TOKEN_REFUSED, CloudflareFetcher
from dojo.pro.connectors.models import UpstreamRecord
from dojo.pro.connectors.registry import catalog, get_spec
from dojo.pro.connectors.ui.forms import UpstreamConnectorForm
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_connectors_upstream import SSRF_CHECK, ConnectorWorldMixin

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "scans" / "pro" / "cloudflare"
API = "https://api.cloudflare.com/client/v4"
TOKEN = "mock-cloudflare-api-token-0000000000000000"
ACCOUNT = "00000000000000000000000000acc001"
ZONE_COM, ZONE_ORG = "0000000000000000000000000000f001", "0000000000000000000000000000f002"
INSIGHTS = f"{API}/accounts/{ACCOUNT}/security-center/insights"
INSIGHT_PARAMS = {"dismissed": "false", "per_page": 2}
HTTPS_COM = "Compliance_violation: example.com"  # insight 0001, zone example.com, active; Finding.save capitalizes titles
DNSSEC_ORG = "Insecure_configuration: example.org"  # insight 0002, zone example.org, active
DMARC_COM = "Email_security: example.com"  # insight 0003, zone example.com, resolved
MFA_ACCOUNT = "Weak_authentication: Example Account"  # insight 0004, no zone, active


def load(name):
    with (FIXTURES_DIR / name).open(encoding="utf-8") as f:
        return json.load(f)


def response(data=None, status=200, headers=None):
    resp = requests.Response()
    resp.status_code = status
    resp.headers["Content-Type"] = "application/json"
    resp.headers.update(headers or {})
    resp._content = json.dumps(data).encode("utf-8")
    return resp


def _params(params) -> dict:
    return {k: [str(x) for x in v] if isinstance(v, (list, tuple)) else [str(v)] for k, v in (params or {}).items()}


class CloudflareFake:

    """
    A table of expected requests, each answered once in order of match.

    Every request is checked for method (GET), URL, query parameters, the Bearer token (and no X-Auth-Key /
    X-Auth-Email), no body, and allow_redirects=False. A request not in the table is appended to ``unexpected`` (and
    answered 599) rather than raising, because the runner swallows exceptions.
    """

    def __init__(self, expected):
        self.expected = list(expected)
        self.made = []
        self.unexpected = []

    def __call__(self, session, method, url, **kwargs):
        headers = kwargs.get("headers") or {}
        call = {"method": method.upper(), "url": url, "params": _params(kwargs.get("params")),
                "auth": headers.get("Authorization"),
                "legacy": [h for h in headers if h.lower() in {"x-auth-key", "x-auth-email"}],
                "json": kwargs.get("json"), "data": kwargs.get("data"), "allow_redirects": kwargs.get("allow_redirects")}
        for idx, entry in enumerate(self.expected):
            if idx in {i for i, _c in self.made}:
                continue
            if ((entry["url"], _params(entry.get("params"))) == (call["url"], call["params"])
                    and call["method"] == "GET" and call["auth"] == f"Bearer {TOKEN}" and call["legacy"] == []
                    and call["json"] is None and call["data"] is None and call["allow_redirects"] is False):
                self.made.append((idx, call))
                return response(entry.get("response"), entry.get("status", 200), entry.get("headers"))
        self.unexpected.append(call)
        return response({"success": False, "errors": [{"code": 9999, "message": "unexpected request"}]}, 599)

    def assert_complete(self, test):
        test.assertEqual(self.unexpected, [])
        test.assertEqual(sorted(i for i, _c in self.made), list(range(len(self.expected))))


def get(url, params=None, data="accounts.json", status=200, headers=None):
    return {"url": url, "params": params, "response": load(data) if isinstance(data, str) else data,
            "status": status, "headers": headers}


def verify():
    return get(f"{API}/user/tokens/verify", None, "token_verify.json")


def accounts():
    return get(f"{API}/accounts", {"per_page": 50}, "accounts.json")


def zones():
    return get(f"{API}/zones", {"account.id": ACCOUNT, "per_page": 50}, "zones.json")


def insights(page1="insights_page1.json", page2="insights_page2.json"):
    return [get(INSIGHTS, INSIGHT_PARAMS, page1), get(INSIGHTS, {**INSIGHT_PARAMS, "page": 2}, page2)]


class CloudflareConnectorTest(ConnectorWorldMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        for target, value in ((SSRF_CHECK, None), ("dojo.pro.connectors.fetchers.cloudflare.INSIGHTS_PER_PAGE", 2)):
            patcher = patch(target, value) if value is not None else patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)

    # helpers

    def make_cloudflare(self, **options):
        spec = get_spec("cloudflare")
        data = {"label": "Cloudflare", "location": "", "secret": TOKEN, "minimum_severity": "Info", "enabled": True,
                "sync_interval_hours": 24, "sync_time": time(0, 15), "discovery_interval_hours": 24,
                "discovery_time": time(0, 0), "auto_map": False, **options}
        return services.save_connector(spec, data, user=self.admin)

    def run_operation(self, connector, operation, fake):
        with patch.object(requests.Session, "request", autospec=True, side_effect=fake):
            op = services.request_operation(connector, operation, user=self.admin)
            op = services.execute_operation(op.id)
        fake.assert_complete(self)
        return op

    def discover(self, connector):
        op = self.run_operation(connector, OperationType.DISCOVER,
                                CloudflareFake([verify(), accounts(), *insights(), zones()]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        return op

    def asset(self, name):
        return Product.objects.create(name=name, prod_type=self.prod_type, description=name)

    def map_discovered(self, connector, vendor_id, name):
        product = self.asset(name)
        services.map_record(connector.records.get(vendor_id=vendor_id), product=product)
        return product

    def titles(self, product, *, active=True):
        return set(Finding.objects.filter(test__engagement__product=product, active=active)
                   .values_list("title", flat=True))

    # tests

    def test_discovery_creates_zone_and_account_records(self):
        connector = self.make_cloudflare()
        op = self.discover(connector)

        self.assertEqual(op.summary["visible"], 1)
        records = {r.vendor_id: r for r in connector.records.all()}
        # example.com has insights 0001 (open) and 0003 (resolved), example.org has 0002, 0004 has no zone
        self.assertEqual(set(records), {f"zone:{ZONE_COM}", f"zone:{ZONE_ORG}", f"account:{ACCOUNT}"})
        com = records[f"zone:{ZONE_COM}"]
        self.assertEqual((com.kind, com.vendor_name, com.state), (RecordKind.PROJECT, "example.com", RecordState.NEW))
        self.assertEqual(com.attributes, {"ACCOUNT_ID": ACCOUNT, "ACCOUNT_NAME": "Example Account",
                                          "ZONE_ID": ZONE_COM, "ZONE_NAME": "example.com", "SCOPE": "zone"})
        self.assertEqual(records[f"zone:{ZONE_ORG}"].vendor_name, "example.org")
        account = records[f"account:{ACCOUNT}"]
        self.assertEqual((account.kind, account.vendor_name), (RecordKind.TENANT, "Example Account (account)"))
        self.assertEqual(account.attributes, {"ACCOUNT_ID": ACCOUNT, "ACCOUNT_NAME": "Example Account",
                                              "ZONE_ID": "", "ZONE_NAME": "", "SCOPE": "account"})
        self.assertEqual(set(com.attributes), set(get_spec("cloudflare").custom_attribute_keys))

        # A zone whose only insight is resolved has no record
        page1, page2 = load("insights_page1.json"), load("insights_page2.json")
        page1["result"]["issues"] = [page2["result"]["issues"][0], page1["result"]["issues"][1]]
        connector = self.make_cloudflare(label="Resolved only")
        op = self.run_operation(connector, OperationType.DISCOVER,
                                CloudflareFake([verify(), accounts(), *insights(page1), zones()]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(connector.records.values_list("vendor_id", flat=True)),
                         {f"zone:{ZONE_ORG}", f"account:{ACCOUNT}"})

    def test_listing_pages_until_the_reported_total(self):
        connector = self.make_cloudflare()
        ctx = services.fetch_context(connector, get_spec("cloudflare"))
        headers = {"Authorization": f"Bearer {TOKEN}", "Accept": "application/json"}

        # The insights listing has no result_info: per_page 2, count 4, two full pages, then the total stops it
        fake = CloudflareFake(insights())
        with patch.object(requests.Session, "request", autospec=True, side_effect=fake):
            raw = list(paginate_page(ctx, INSIGHTS, INSIGHT_PARAMS, items_path="result.issues",
                                     total_path="result.count", headers=headers))
        fake.assert_complete(self)
        self.assertEqual(len(fake.made), 2)
        self.assertEqual([i["id"] for i in raw], [f"mock-insight-000{n}" for n in range(1, 5)])

        # The fetcher reads the same way, and keeps the open insights
        fake = CloudflareFake(insights())
        with patch.object(requests.Session, "request", autospec=True, side_effect=fake):
            open_insights = CloudflareFetcher(ctx).insights(ACCOUNT)
        fake.assert_complete(self)
        self.assertEqual(len(fake.made), 2)
        self.assertEqual([i["id"] for i in open_insights],
                         ["mock-insight-0001", "mock-insight-0002", "mock-insight-0004"])

    def test_zone_listing_stops_at_total_pages(self):
        connector = self.make_cloudflare()
        ctx = services.fetch_context(connector, get_spec("cloudflare"))

        def page(number):
            body = load("zones.json")
            zone = body["result"][0]
            body["result"] = [dict(zone, id=f"0000000000000000000000000000f{number}{n:02d}",
                                   name=f"zone{number}{n}.example.com") for n in range(5)]
            # result_info.count is this page's size; no total_count, so only total_pages ends the listing
            body["result_info"] = {"count": 5, "page": number, "per_page": 5, "total_pages": 2}
            return body

        params = {"account.id": ACCOUNT, "per_page": 5}
        fake = CloudflareFake([get(f"{API}/zones", params, page(1)), get(f"{API}/zones", {**params, "page": 2}, page(2))])
        with (patch("dojo.pro.connectors.fetchers.cloudflare.ACCOUNTS_PER_PAGE", 5),
              patch.object(requests.Session, "request", autospec=True, side_effect=fake)):
            names = CloudflareFetcher(ctx).zone_names(ACCOUNT)
        fake.assert_complete(self)
        self.assertEqual(len(fake.made), 2)
        self.assertEqual(len(names), 10)

    def test_dismissed_and_resolved_insights_are_not_imported(self):
        connector = self.make_cloudflare()
        self.discover(connector)
        com = self.map_discovered(connector, f"zone:{ZONE_COM}", "Example COM")

        # The listing asks for dismissed=false (the table refuses any other parameters); 0003 is resolved
        op = self.run_operation(connector, OperationType.SYNC, CloudflareFake(insights()))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.titles(com), {HTTPS_COM})
        self.assertFalse(Finding.objects.filter(title=DMARC_COM).exists())
        finding = Finding.objects.get(title=HTTPS_COM)
        self.assertEqual(finding.severity, "Medium")  # Moderate
        self.assertEqual(finding.mitigation, "Turn on Always Use HTTPS.")

    def test_resolved_insight_is_mitigated_next_sync(self):
        connector = self.make_cloudflare()
        self.discover(connector)
        com = self.map_discovered(connector, f"zone:{ZONE_COM}", "Example COM")
        account = self.map_discovered(connector, f"account:{ACCOUNT}", "Example account")
        op = self.run_operation(connector, OperationType.SYNC, CloudflareFake(insights()))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual((self.titles(com), self.titles(account)), ({HTTPS_COM}, {MFA_ACCOUNT}))

        # Resolved in Cloudflare: example.com has no open insight left, and its finding is mitigated
        page1 = load("insights_page1.json")
        page1["result"]["issues"][0]["status"] = "resolved"
        op = self.run_operation(connector, OperationType.SYNC, CloudflareFake(insights(page1)))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.findings_closed, 1)
        finding = Finding.objects.get(title=HTTPS_COM)
        self.assertFalse(finding.active)
        self.assertTrue(finding.is_mitigated)
        self.assertEqual(self.titles(account), {MFA_ACCOUNT})
        # The zone keeps its record for the 14-day grace period
        discover = self.run_operation(connector, OperationType.DISCOVER,
                                      CloudflareFake([verify(), accounts(), *insights(page1), zones()]))
        self.assertEqual(discover.status, OperationStatus.SUCCESS, discover.errors)
        self.assertEqual(connector.records.get(vendor_id=f"zone:{ZONE_COM}").state, RecordState.GOOD)

    def test_success_false_fails_the_record_and_closes_nothing(self):
        connector = self.make_cloudflare()
        self.discover(connector)
        com = self.map_discovered(connector, f"zone:{ZONE_COM}", "Example COM")
        account = self.map_discovered(connector, f"account:{ACCOUNT}", "Example account")
        self.run_operation(connector, OperationType.SYNC, CloudflareFake(insights()))

        # A 200 whose envelope says success: false; the failed listing is requested once for both records
        op = self.run_operation(connector, OperationType.SYNC,
                                CloudflareFake([get(INSIGHTS, INSIGHT_PARAMS, "error_success_false.json")]))

        self.assertNotEqual(op.status, OperationStatus.SUCCESS)
        refused = "[Cloudflare Insights]: Cloudflare returned an error: Authentication error"
        self.assertEqual(op.errors, [f"example.com {refused}", f"Example Account (account) {refused}"])
        self.assertEqual(op.findings_closed, 0)
        self.assertEqual((self.titles(com), self.titles(account)), ({HTTPS_COM}, {MFA_ACCOUNT}))
        self.assertFalse(Finding.objects.filter(active=False, title__in=[HTTPS_COM, MFA_ACCOUNT]).exists())

    def test_rate_limited_listing_fails_the_record_and_defers_the_rest(self):
        connector = self.make_cloudflare()
        self.discover(connector)
        self.map_discovered(connector, f"zone:{ZONE_COM}", "Example COM")
        self.map_discovered(connector, f"account:{ACCOUNT}", "Example account")

        limited = {"success": False, "errors": [{"code": 10000, "message": "Rate limited"}], "messages": [],
                   "result": None}
        op = self.run_operation(connector, OperationType.SYNC, CloudflareFake(
            [get(INSIGHTS, INSIGHT_PARAMS, limited, 429, {"Retry-After": "30"})]))

        self.assertNotEqual(op.status, OperationStatus.SUCCESS)
        self.assertEqual(len(op.errors), 1)
        self.assertTrue(op.errors[0].endswith("Cloudflare returned an error: Rate limited"), op.errors)
        self.assertEqual(op.summary["deferred"], 1)
        self.assertFalse(Finding.objects.filter(title__in=[HTTPS_COM, MFA_ACCOUNT]).exists())

    def test_global_api_key_style_secret_is_refused(self):
        connector = self.make_cloudflare(secret=TOKEN)
        before = UpstreamRecord.objects.count()
        fake = CloudflareFake([get(f"{API}/user/tokens/verify", None, "error_invalid_token.json", 401),
                               get(f"{API}/accounts", {"per_page": 50}, "error_invalid_token.json", 401)])

        op = self.run_operation(connector, OperationType.DISCOVER, fake)

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, [TOKEN_REFUSED])
        self.assertEqual(UpstreamRecord.objects.count(), before)
        self.assertNotIn(TOKEN, json.dumps(op.errors))

    def test_account_token_is_accepted_when_it_can_list_accounts(self):
        connector = self.make_cloudflare()
        fake = CloudflareFake([get(f"{API}/user/tokens/verify", None, "error_invalid_token.json", 401), accounts(),
                               *insights(), zones()])

        op = self.run_operation(connector, OperationType.DISCOVER, fake)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        warning = "The token did not verify as a user token; it was accepted because it can list accounts."
        self.assertEqual(op.warnings, [warning])
        self.assertEqual(connector.records.count(), 3)

    def test_stored_location_other_than_cloudflare_is_refused(self):
        connector = self.make_cloudflare()
        for location in ("https://api.cloudflare.example.com/client/v4", "https://user:pass@api.cloudflare.com/client/v4",
                         "http://api.cloudflare.com/client/v4", "https://api.cloudflare.com/client/v4?x=1"):
            with self.subTest(location):
                tool = connector.tool_configuration
                tool.url = location
                tool.save()
                fake = CloudflareFake([])
                op = self.run_operation(connector, OperationType.DISCOVER, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(op.errors, [f"The Cloudflare connector only connects to {API}."])
                self.assertEqual(fake.made, [])

    def test_tile_and_form_show_fixed_location_secret_help_and_minimum_severity(self):
        self.client.force_login(self.admin)
        listing = self.client.get(reverse("pro_connectors_upstream"))
        new = self.client.get(reverse("pro_connectors_upstream_new", kwargs={"key": "cloudflare"}))

        self.assertEqual((listing.status_code, new.status_code), (200, 200))
        entry = next(s for s in catalog() if s.key == "cloudflare")
        self.assertTrue(entry.available)
        self.assertEqual((entry.connector_type, entry.icon), ("findings", "fa-brands fa-cloudflare"))
        self.assertContains(listing, reverse("pro_connectors_upstream_new", kwargs={"key": "cloudflare"}))
        self.assertContains(new, "https://api.cloudflare.com/client/v4")
        self.assertContains(new, "A Cloudflare API token (not the Global API Key) with Zone &gt; Zone &gt; Read on all "
                                 "zones and read access to Security Center, or the Read all resources template.")
        self.assertContains(new, 'name="minimum_severity"')

        # The location is fixed: whatever is posted, the form keeps Cloudflare's API
        data = {"secret": TOKEN, "location": "https://attacker.example.com", "label": "Cloudflare",
                "minimum_severity": "Low", "enabled": "on", "discovery_interval_hours": "24", "discovery_hour": "12",
                "discovery_minute": "0", "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12",
                "sync_minute": "15", "sync_ampm": "AM"}
        form = UpstreamConnectorForm(data, spec=get_spec("cloudflare"), user=self.admin)
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(form.cleaned_data["location"], API)
        self.assertTrue(form.fields["location"].disabled)

    def test_fixture_insights_reach_the_parser_unchanged(self):
        connector = self.make_cloudflare()
        ctx = services.fetch_context(connector, get_spec("cloudflare"))
        fetcher = CloudflareFetcher(ctx)
        view = RecordView(vendor_id=f"zone:{ZONE_ORG}", vendor_key_2="", vendor_name="example.org",
                          kind=RecordKind.PROJECT, attributes={})
        # A record added by hand has no ACCOUNT_ID: the fetcher lists the accounts to find it
        fake = CloudflareFake([accounts(), *insights()])
        with patch.object(requests.Session, "request", autospec=True, side_effect=fake):
            report = fetcher.fetch(view, get_spec("cloudflare").subtypes[0])
        fake.assert_complete(self)
        expected = copy.deepcopy(load("insights_page1.json")["result"]["issues"][1])
        self.assertEqual(json.loads(report.content), [expected])
        self.assertEqual(report.file_name, "cloudflare-insights.json")
