"""
Connector Location Inventory (P8 8.5): the cloud resources a connector reports for a mapped record, and the Cloud
Resources rows they become.

The Wiz GraphQL pages are doc-derived (built by hand in the shape of the existing fixtures in unittests/scans/pro/wiz/,
which follow Wiz's issuesV2 and vulnerabilityFindings schema), not recorded. Every HTTP call is faked only at
requests.Session.request, as a table of expected requests; a request not in the table is collected, never raised,
because the sync runner swallows exceptions.
"""
from __future__ import annotations

import copy
import json
from datetime import time, timedelta
from itertools import starmap
from pathlib import Path
from unittest.mock import patch

import requests
from django.db import DatabaseError, connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding, Product
from dojo.pro.connectors import locations, services
from dojo.pro.connectors.constants import (
    LOCATION_VALUE_MAX,
    LocationStatus,
    OperationStatus,
    OperationType,
    RecordKind,
    RecordState,
)
from dojo.pro.connectors.fetchers.base import DiscoveredLocation, LocationInventory
from dojo.pro.connectors.fetchers.wiz import WIZ_TOKEN_URL
from dojo.pro.connectors.models import ConnectorLocation, UpstreamConnector, UpstreamRecord, UpstreamRecordTest
from dojo.pro.connectors.registry import get_spec
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_attack_surface_discovery import DiscoveryWorld
from unittests.pro.test_connectors_gitlab import GitLabFake
from unittests.pro.test_connectors_upstream import SECRET, SSRF_CHECK, ConnectorWorldMixin

WIZ_FIXTURES = Path(__file__).resolve().parent.parent / "scans" / "pro" / "wiz"
WIZ_LOCATION = "https://api.us17.app.wiz.io/graphql"
WIZ_CLIENT_ID = "mock-client-id"
WIZ_TOKEN = "mock-wiz-access-token-12345"
ISSUE_FILTER = {"status": ["OPEN", "IN_PROGRESS"], "project": ["proj-loc"],
                "severity": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]}
VULN_FILTER = {"status": ["OPEN"], "projectId": ["proj-loc"],
               "vendorSeverity": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]}

BUCKET = {"id": "e-bucket", "type": "BUCKET", "name": "loc-bucket", "externalId": "arn:aws:s3:::loc-bucket",
          "region": "us-east-1", "cloudPlatform": "AWS", "status": "Active", "subscriptionExternalId": "111111111111",
          "subscriptionName": "Loc Account", "tags": {}}
GROUP = {"id": "e-sg", "type": "SECURITY_GROUP", "name": "loc-sg",
         "externalId": "arn:aws:ec2:us-east-1:111111111111:security-group/sg-0aaa", "region": "us-east-1",
         "cloudPlatform": "AWS", "status": "Active", "subscriptionExternalId": "111111111111",
         "subscriptionName": "Loc Account", "tags": {}}
NO_ID = {**GROUP, "id": "e-noid", "name": "loc-no-provider-id", "externalId": ""}
VM_ARN = "arn:aws:ec2:us-east-1:111111111111:instance/i-0aaa"
VM = {"id": "a-vm", "type": "VIRTUAL_MACHINE", "name": "loc-vm", "region": "us-east-1", "providerUniqueId": VM_ARN,
      "cloudProviderURL": "https://console.aws.amazon.com/ec2/home", "cloudPlatform": "AWS",
      "subscriptionExternalId": "111111111111", "subscriptionId": "s-1", "subscriptionName": "Loc Account", "tags": {}}
AZURE_ID = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1"
AZURE_VM = {**VM, "id": "a-azvm", "name": "vm1", "region": "westeurope", "providerUniqueId": AZURE_ID,
            "cloudPlatform": "Azure", "subscriptionExternalId": "00000000-0000-0000-0000-000000000000"}
AZURE_ISSUE = {**GROUP, "id": "e-azvm", "type": "VIRTUAL_MACHINE", "name": "vm1", "externalId": AZURE_ID,
               "region": "westeurope", "cloudPlatform": "Azure"}
NEW_BUCKET = {**BUCKET, "id": "e-new", "name": "loc-new-bucket", "externalId": "arn:aws:s3:::loc-new-bucket"}
# The same instance reported by an Issue as well: one location.
VM_ISSUE = {"id": "e-vm", "type": "VIRTUAL_MACHINE", "name": "loc-vm", "externalId": VM_ARN, "region": "us-east-1",
            "cloudPlatform": "AWS", "status": "Active", "subscriptionExternalId": "111111111111",
            "subscriptionName": "Loc Account", "tags": {}}


def load(name):
    with (WIZ_FIXTURES / name).open(encoding="utf-8") as f:
        return json.load(f)


def response(data=None, status=200, headers=None):
    resp = requests.Response()
    resp.status_code = status
    resp.headers["Content-Type"] = "application/json"
    resp.headers.update(headers or {})
    resp._content = json.dumps(data).encode("utf-8")
    return resp


def page(connection_name, nodes, cursor=None):
    return {"data": {connection_name: {"nodes": nodes, "pageInfo": {"hasNextPage": bool(cursor),
                                                                    "endCursor": cursor}}}}


ISSUE_TEMPLATE = load("issues_page1.json")["data"]["issuesV2"]["nodes"][0]
VULN_TEMPLATE = load("vulnerabilities_page1.json")["data"]["vulnerabilityFindings"]["nodes"][0]


def issue(n, resource):
    node = copy.deepcopy(ISSUE_TEMPLATE)
    node.update(id=f"loc-issue-{n}", entitySnapshot=resource, projects=[{"id": "proj-loc", "name": "Loc Project"}])
    return node


def vuln(n, resource):
    node = copy.deepcopy(VULN_TEMPLATE)
    node.update(id=f"loc-vuln-{n}", vulnerableAsset=resource, projects=[{"name": "Loc Project"}])
    return node


class WizFake:

    """
    A table of expected requests, each answered once in order of match. The token request is checked for its form
    body (client credentials, the secret included), no Authorization header and allow_redirects=False; a GraphQL
    request for the Bearer token, its operation name and exact variables, and allow_redirects=False. Anything else is
    appended to ``unexpected`` and answered 599.
    """

    def __init__(self, expected):
        self.expected = list(expected)
        self.made = []
        self.unexpected = []

    def __call__(self, session, method, url, **kwargs):
        headers = kwargs.get("headers") or {}
        body = kwargs.get("json") or {}
        call = {"method": method.upper(), "url": url, "authorization": headers.get("Authorization"),
                "data": kwargs.get("data"), "query": body.get("query", ""), "variables": body.get("variables"),
                "allow_redirects": kwargs.get("allow_redirects")}
        taken = {i for i, _c in self.made}
        for idx, entry in enumerate(self.expected):
            if idx in taken or not self._matches(entry, call):
                continue
            self.made.append((idx, call))
            return response(entry.get("response"), entry.get("status", 200), entry.get("headers"))
        self.unexpected.append(call)
        return response({"error": "unexpected request"}, 599)

    @staticmethod
    def _matches(entry, call):
        if call["allow_redirects"] is not False or call["method"] != "POST":
            return False
        if entry["kind"] == "token":
            return (call["url"] == WIZ_TOKEN_URL and call["authorization"] is None
                    and call["data"] == {"grant_type": "client_credentials", "audience": "wiz-api",
                                         "client_id": WIZ_CLIENT_ID, "client_secret": SECRET})
        return (call["url"] == WIZ_LOCATION and call["authorization"] == f"Bearer {WIZ_TOKEN}"
                and call["data"] is None and f"query {entry['operation']}(" in call["query"]
                and call["variables"] == entry["variables"])

    def assert_complete(self, test):
        test.assertEqual([], self.unexpected)
        test.assertEqual(list(range(len(self.expected))), sorted(i for i, _c in self.made))


def token():
    return {"kind": "token", "response": {"access_token": WIZ_TOKEN, "expires_in": 86400, "token_type": "Bearer"}}


def pages(operation, connection_name, filter_by, node_pages, **last):
    """One expected request per page, chained by cursors; ``last`` overrides the last page's status or response."""
    table = []
    for index, nodes in enumerate(node_pages):
        cursor = f"cursor-{connection_name}-{index + 1}" if index + 1 < len(node_pages) else None
        variables = {"first": 500, "filterBy": filter_by}
        if index:
            variables["after"] = f"cursor-{connection_name}-{index}"
        table.append({"kind": "graphql", "operation": operation, "variables": variables,
                      "response": page(connection_name, nodes, cursor)})
    table[-1].update(last)
    return table


def issues(*node_pages, **last):
    return pages("Issues", "issuesV2", ISSUE_FILTER, node_pages, **last)


def vulns(*node_pages, **last):
    return pages("VulnerabilityFindings", "vulnerabilityFindings", VULN_FILTER, node_pages, **last)


class WizWorldMixin(ConnectorWorldMixin):

    def setUp(self):
        super().setUp()
        self.enterContext(patch(SSRF_CHECK))

    def make_wiz(self, **options):
        data = {"label": "Wiz Loc", "location": WIZ_LOCATION, "secret": SECRET, "minimum_severity": "Info",
                "enabled": True, "sync_interval_hours": 24, "sync_time": time(0, 15), "discovery_interval_hours": 24,
                "discovery_time": time(0, 0), "client_id": WIZ_CLIENT_ID,
                "import_types": ["issues", "vulnerabilities"], **options}
        return services.save_connector(get_spec("wiz"), data, user=self.admin)

    def wiz_record(self, connector, vendor_id="proj-loc", product=None, subtypes=("issues", "vulnerabilities")):
        record = UpstreamRecord.objects.create(
            connector=connector, vendor_id=vendor_id, vendor_name=f"Loc {vendor_id}", state=RecordState.GOOD,
            attributes={"PROJECT_ID": vendor_id, "PROJECT_NAME": f"Loc {vendor_id}", "SCOPE": "project"},
            product=product or self.asset_a)
        for subtype in subtypes:
            UpstreamRecordTest.objects.create(record=record, subtype=subtype, enabled=True)
        return record

    def sync(self, connector, table):
        fake = WizFake(table)
        with patch.object(requests.Session, "request", autospec=True, side_effect=fake):
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op = services.execute_operation(op.id)
        fake.assert_complete(self)
        return op

    @staticmethod
    def locations(record):
        return {loc.value: loc for loc in ConnectorLocation.objects.filter(record=record)}

    def full_sync(self, connector, *, issue_resources=(BUCKET, GROUP, NO_ID, VM_ISSUE), vuln_resources=(VM, AZURE_VM)):
        """One sync whose Issues come on two pages and Vulnerability Findings on two pages."""
        issue_nodes = list(starmap(issue, enumerate(issue_resources)))
        vuln_nodes = list(starmap(vuln, enumerate(vuln_resources)))
        half_i, half_v = (len(issue_nodes) + 1) // 2, (len(vuln_nodes) + 1) // 2
        issue_pages = [issue_nodes[:half_i], issue_nodes[half_i:]] if len(issue_nodes) > 1 else [issue_nodes]
        vuln_pages = [vuln_nodes[:half_v], vuln_nodes[half_v:]] if len(vuln_nodes) > 1 else [vuln_nodes]
        return self.sync(connector, [token(), *issues(*issue_pages), *vulns(*vuln_pages)])


class WizLocationInventoryTest(WizWorldMixin, PinnedMfaClockMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_sync_records_issue_and_vulnerability_resources_on_the_records_asset(self):
        connector = self.make_wiz()
        record = self.wiz_record(connector)
        op = self.full_sync(connector)

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        self.assertTrue(Finding.objects.filter(unique_id_from_tool="loc-vuln-1").exists())
        found = self.locations(record)
        # The resource without a provider ID is left out, and the instance both an Issue and a Vulnerability Finding
        # reported is one location.
        self.assertEqual({BUCKET["externalId"], GROUP["externalId"], VM_ARN, AZURE_ID}, set(found))
        bucket, azure = found[BUCKET["externalId"]], found[AZURE_ID]
        self.assertEqual(("loc-bucket", "BUCKET", "AWS", "us-east-1", "111111111111", LocationStatus.ACTIVE),
                         (bucket.name, bucket.resource_type, bucket.provider, bucket.region, bucket.account,
                          bucket.status))
        self.assertEqual(("vm1", "VIRTUAL_MACHINE", "Azure", "westeurope"),
                         (azure.name, azure.resource_type, azure.provider, azure.region))
        # Attribution: each location belongs to the record, and so to its connector and asset.
        self.assertEqual({("wiz", self.asset_a.id)},
                         set(ConnectorLocation.objects.values_list("record__connector__connector_key",
                                                                   "record__product_id")))
        self.assertIsNotNone(bucket.first_seen)
        self.assertEqual(bucket.first_seen, bucket.last_seen)
        self.assertIsNone(bucket.mitigated_at)
        self.assertEqual({"added": 4, "seen": 0, "mitigated": 0, "reactivated": 0, "skipped": 0}, op.summary["locations"])

    def test_rerun_is_idempotent(self):
        connector = self.make_wiz()
        record = self.wiz_record(connector)
        self.full_sync(connector)
        first = {value: (loc.id, loc.first_seen, loc.last_seen) for value, loc in self.locations(record).items()}

        op = self.full_sync(connector)

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        again = self.locations(record)
        self.assertEqual({value: (row[0], row[1]) for value, row in first.items()},
                         {value: (loc.id, loc.first_seen) for value, loc in again.items()})
        self.assertTrue(all(loc.last_seen > first[value][2] for value, loc in again.items()))
        self.assertEqual({LocationStatus.ACTIVE}, {loc.status for loc in again.values()})
        self.assertEqual({"added": 0, "seen": 4, "mitigated": 0, "reactivated": 0, "skipped": 0}, op.summary["locations"])

    def test_resource_gone_from_a_complete_sync_is_mitigated_and_returns_active(self):
        connector = self.make_wiz()
        record = self.wiz_record(connector)
        self.full_sync(connector)

        op = self.full_sync(connector, issue_resources=(BUCKET, VM_ISSUE))

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        found = self.locations(record)
        self.assertEqual(4, len(found))  # nothing is deleted
        group = found[GROUP["externalId"]]
        self.assertEqual(LocationStatus.MITIGATED, group.status)
        self.assertIsNotNone(group.mitigated_at)
        self.assertEqual({LocationStatus.ACTIVE},
                         {loc.status for value, loc in found.items() if value != GROUP["externalId"]})
        self.assertEqual({"added": 0, "seen": 3, "mitigated": 1, "reactivated": 0, "skipped": 0}, op.summary["locations"])

        op = self.full_sync(connector)

        group = self.locations(record)[GROUP["externalId"]]
        self.assertEqual((LocationStatus.ACTIVE, None), (group.status, group.mitigated_at))
        self.assertEqual({"added": 0, "seen": 4, "mitigated": 0, "reactivated": 1, "skipped": 0}, op.summary["locations"])

    def test_empty_pages_mitigate_everything_the_record_had(self):
        connector = self.make_wiz()
        record = self.wiz_record(connector)
        self.full_sync(connector)

        op = self.sync(connector, [token(), *issues([]), *vulns([])])

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        found = self.locations(record)
        self.assertEqual(4, len(found))
        self.assertEqual({LocationStatus.MITIGATED}, {loc.status for loc in found.values()})

    def test_malformed_page_records_nothing_and_mitigates_nothing(self):
        connector = self.make_wiz()
        record = self.wiz_record(connector)
        self.full_sync(connector)
        before = {value: (loc.status, loc.last_seen) for value, loc in self.locations(record).items()}
        malformed = {"data": {"vulnerabilityFindings": {"nodes": []}}}  # no pageInfo

        # The Issues page read in full carries a resource never seen before; the Vulnerability page is malformed.
        op = self.sync(connector, [token(), *issues([issue(0, NEW_BUCKET)]), *vulns([], response=malformed)])

        self.assertEqual(before, {value: (loc.status, loc.last_seen) for value, loc in self.locations(record).items()})
        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertIn("missing pageInfo", " ".join(op.errors))

    def test_import_failure_after_the_fetch_changes_nothing(self):
        connector = self.make_wiz()
        record = self.wiz_record(connector)
        self.full_sync(connector)
        before = {value: (loc.status, loc.last_seen) for value, loc in self.locations(record).items()}
        undated = vuln(7, {**VM, "id": "a-new", "providerUniqueId": "arn:aws:ec2:us-east-1:111111111111:instance/i-0new"})
        undated["firstDetectedAt"] = "not-a-date"  # the OSS parser cannot read it

        # Both subtypes are fetched in full (two resources gone, one new), then the Vulnerability import fails.
        op = self.sync(connector, [token(), *issues([issue(0, BUCKET), issue(1, VM_ISSUE)]), *vulns([undated])])

        self.assertEqual(before, {value: (loc.status, loc.last_seen) for value, loc in self.locations(record).items()})
        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertIn("Vulnerability Findings", " ".join(op.errors))

    def test_resources_that_are_not_objects_are_ignored(self):
        connector = self.make_wiz()
        record = self.wiz_record(connector)

        op = self.sync(connector, [token(), *issues([issue(0, "not-an-object"), issue(1, BUCKET)]),
                                   *vulns([vuln(0, ["not", "an", "object"]), vuln(1, VM)])])

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        self.assertEqual({BUCKET["externalId"], VM_ARN}, set(self.locations(record)))

    def test_subtype_turned_off_still_completes_the_inventory(self):
        connector = self.make_wiz()
        record = self.wiz_record(connector)
        self.full_sync(connector)
        connector.options = {**connector.options, "import_types": ["issues"]}
        connector.save(update_fields=["options"])

        op = self.sync(connector, [token(), *issues([issue(0, BUCKET)])])

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        found = self.locations(record)
        self.assertEqual(LocationStatus.ACTIVE, found[BUCKET["externalId"]].status)
        self.assertEqual({LocationStatus.MITIGATED},
                         {loc.status for value, loc in found.items() if value != BUCKET["externalId"]})

    def test_rate_limit_changes_nothing(self):
        connector = self.make_wiz()
        record = self.wiz_record(connector)
        self.full_sync(connector)
        before = {value: (loc.status, loc.last_seen) for value, loc in self.locations(record).items()}

        # The Issues are read in full; the Vulnerability Findings hit the rate limit.
        op = self.sync(connector, [token(), *issues([issue(0, BUCKET)]),
                                   *vulns([], status=429, headers={"Retry-After": "60"},
                                          response={"errors": [{"message": "rate limited"}]})])

        self.assertEqual(before, {value: (loc.status, loc.last_seen) for value, loc in self.locations(record).items()})
        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertIn("Rate limit exceeded", " ".join(op.errors))

    def test_auth_error_changes_nothing(self):
        connector = self.make_wiz()
        record = self.wiz_record(connector)
        self.full_sync(connector)
        before = {value: (loc.status, loc.last_seen) for value, loc in self.locations(record).items()}

        # The Issues are read in full; Wiz then refuses the token.
        op = self.sync(connector, [token(), *issues([issue(0, BUCKET)]),
                                   *vulns([], status=401, response={"errors": [{"message": "unauthorized"}]})])

        self.assertEqual(before, {value: (loc.status, loc.last_seen) for value, loc in self.locations(record).items()})
        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertIn("Authentication failed (401).", op.errors)

    def test_over_the_ceiling_fails_only_that_records_location_sync(self):
        connector = self.make_wiz(import_types=["issues"])
        crowded = self.wiz_record(connector, subtypes=("issues",))
        calm = self.wiz_record(connector, vendor_id="proj-calm", product=self.asset_b, subtypes=("issues",))
        calm_filter = {**ISSUE_FILTER, "project": ["proj-calm"]}
        table = [token(), *issues([issue(0, BUCKET), issue(1, GROUP), issue(2, VM_ISSUE)]),
                 *pages("Issues", "issuesV2", calm_filter, [[issue(9, AZURE_ISSUE)]])]

        with patch("dojo.pro.connectors.fetchers.base.MAX_LOCATIONS_PER_RECORD", 2):
            op = self.sync(connector, table)

        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertEqual([(f"{crowded.display_name}: reported more than 2 cloud resources; its locations were left "
                           "unchanged.")], op.errors)
        self.assertEqual({}, self.locations(crowded))
        self.assertEqual({AZURE_ID}, set(self.locations(calm)))
        # The findings themselves were imported for both records.
        self.assertTrue(Finding.objects.filter(unique_id_from_tool="loc-issue-2").exists())
        self.assertTrue(Finding.objects.filter(unique_id_from_tool="loc-issue-9").exists())

    def test_a_record_whose_location_write_fails_does_not_stop_the_next_record(self):
        connector = self.make_wiz(import_types=["issues"])
        broken = self.wiz_record(connector, subtypes=("issues",))
        calm = self.wiz_record(connector, vendor_id="proj-calm", product=self.asset_b, subtypes=("issues",))
        calm_filter = {**ISSUE_FILTER, "project": ["proj-calm"]}
        table = [token(), *issues([issue(0, BUCKET)]), *pages("Issues", "issuesV2", calm_filter, [[issue(9, AZURE_ISSUE)]])]
        refused = []

        def refuse_bucket(execute, sql, params, many, context):
            if 'INSERT INTO "pro_connectors_connectorlocation"' in sql and "arn:aws:s3:::loc-bucket" in str(params):
                refused.append(sql)
                msg = "A string literal cannot contain NUL (0x00) characters."
                raise ValueError(msg)
            return execute(sql, params, many, context)

        with connection.execute_wrapper(refuse_bucket):
            op = self.sync(connector, table)

        self.assertTrue(refused)
        self.assertEqual({AZURE_ID}, set(self.locations(calm)))
        self.assertEqual({}, self.locations(broken))
        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertEqual([f"{broken.display_name}: its cloud resources could not be recorded; they were left unchanged."],
                         op.errors)


class LocationValuesAndLockingTest(PinnedRulesListenerMixin, WizWorldMixin, PinnedMfaClockMixin, DojoTestCase):

    """Untrusted vendor strings, and the record lock that serializes reconciles of one record."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_inventory_drops_nul_and_overlong_values_and_cleans_metadata(self):
        inventory = LocationInventory()
        inventory.add("r", "arn:aws:s3:::nul\x00bucket", name="nul")
        inventory.add("r", "arn:aws:s3:::" + "x" * LOCATION_VALUE_MAX, name="long")
        inventory.add("r", "arn:aws:s3:::ok", name="n" * 700, resource_type="SECURITY\x00_GROUP", provider=None,
                      region=42, account={"subscription": "1"})
        items = inventory.take("r")
        self.assertEqual(["arn:aws:s3:::ok"], [item.value for item in items])
        item = items[0]
        self.assertEqual(("n" * 500, "SECURITY_GROUP", "", "", ""),
                         (item.name, item.resource_type, item.provider, item.region, item.account))
        self.assertEqual(2, items.skipped)

    def test_reconcile_drops_nul_and_overlong_values_and_cleans_metadata(self):
        record = self.wiz_record(self.make_wiz())
        try:
            counts = locations.reconcile(record, [
                DiscoveredLocation(value="arn:aws:s3:::nul\x00bucket"),
                DiscoveredLocation(value="arn:aws:s3:::" + "x" * LOCATION_VALUE_MAX),
                DiscoveredLocation(value="arn:aws:s3:::ok", name="n" * 700, resource_type="SECURITY\x00_GROUP",
                                   provider=7, region="r" * 300, account="a\x00b"),
            ], complete=True)
        except DatabaseError as exc:  # PostgreSQL refuses NUL bytes: reconcile must never send one
            self.fail(f"reconcile wrote a value PostgreSQL refuses: {exc}")
        self.assertEqual({"added": 1, "seen": 0, "mitigated": 0, "reactivated": 0, "skipped": 2}, counts)
        row = ConnectorLocation.objects.get(record=record)
        self.assertEqual(("arn:aws:s3:::ok", "n" * 500, "SECURITY_GROUP", "", "r" * 200, "ab"),
                         (row.value, row.name, row.resource_type, row.provider, row.region, row.account))

    def test_reconcile_on_a_deleted_record_records_nothing(self):
        record = self.wiz_record(self.make_wiz())
        record_id = record.pk
        UpstreamRecord.objects.filter(pk=record_id).delete()

        counts = locations.reconcile(record, [DiscoveredLocation(value="arn:aws:s3:::gone")], complete=True)

        self.assertEqual({"added": 0, "seen": 0, "mitigated": 0, "reactivated": 0, "skipped": 0}, counts)
        self.assertFalse(ConnectorLocation.objects.filter(record_id=record_id).exists())

    def test_reconcile_locks_the_record_before_reading_its_locations(self):
        record = self.wiz_record(self.make_wiz())
        with CaptureQueriesContext(connection) as ctx:
            locations.reconcile(record, [DiscoveredLocation(value="arn:aws:s3:::locked")], complete=True)
        sqls = [query["sql"] for query in ctx.captured_queries]
        lock = next((i for i, sql in enumerate(sqls)
                     if 'FROM "pro_connectors_upstreamrecord"' in sql and "FOR UPDATE" in sql), None)
        first_read = next(i for i, sql in enumerate(sqls) if 'FROM "pro_connectors_connectorlocation"' in sql)
        self.assertIsNotNone(lock, sqls)
        self.assertLess(lock, first_read)


class AssetConnectorsRecordNoLocationsTest(ConnectorWorldMixin, PinnedMfaClockMixin, DojoTestCase):

    """GitHub and GitLab records are repositories and projects: Pro records no locations for them, nor does the fork."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.enterContext(patch(SSRF_CHECK))

    def run_sync(self, connector, fake):
        with patch.object(requests.Session, "request", autospec=True, side_effect=fake):
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            return services.execute_operation(op.id)

    def mapped(self, connector, vendor_id):
        return UpstreamRecord.objects.create(connector=connector, vendor_id=vendor_id, vendor_name="loc-repo",
                                             kind=RecordKind.ASSET, state=RecordState.GOOD, product=self.asset_a)

    def test_gitlab_sync_records_no_location(self):
        from unittests.pro.test_connectors_gitlab import (  # noqa: PLC0415 -- test-only import
            API,
            LOCATION,
            PROJECT_PARAMS,
            TOKEN,
        )
        from unittests.pro.test_connectors_gitlab import load as gitlab_load  # noqa: PLC0415 -- test-only import

        connector = services.save_connector(get_spec("gitlab"), {
            "label": "GitLab Loc", "location": LOCATION, "secret": TOKEN, "enabled": True, "sync_interval_hours": 24,
            "sync_time": time(0, 15), "discovery_interval_hours": 24, "discovery_time": time(0, 0),
            "auto_map": False, "exclude_archived": False}, user=self.admin)
        projects = gitlab_load("projects_page2.json")
        record = self.mapped(connector, str(projects[0]["id"]))
        fake = GitLabFake([{"url": f"{API}/user", "response": gitlab_load("user.json")},
                           {"url": f"{API}/projects", "params": PROJECT_PARAMS, "response": projects},
                           {"url": f"{API}/projects", "params": PROJECT_PARAMS, "response": projects}])

        op = self.run_sync(connector, fake)

        fake.assert_complete(self)
        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        record.refresh_from_db()
        self.assertEqual(RecordState.GOOD, record.state)
        self.assertFalse(ConnectorLocation.objects.exists())
        self.assertNotIn("locations", op.summary)

    def test_github_sync_records_no_location(self):
        connector = services.save_connector(get_spec("github"), {
            "label": "GitHub Loc", "location": "https://api.github.com", "secret": SECRET, "enabled": True,
            "sync_interval_hours": 24, "sync_time": time(0, 15), "discovery_interval_hours": 24,
            "discovery_time": time(0, 0), "auto_map": False}, user=self.admin)
        repo = {"id": 4242, "name": "loc-repo", "full_name": "loc-user/loc-repo", "description": "",
                "html_url": "https://github.com/loc-user/loc-repo", "private": True, "archived": False,
                "owner": {"login": "loc-user", "id": 7, "type": "User"}}
        record = self.mapped(connector, "4242")
        repos_params = {"per_page": 100, "affiliation": "owner,collaborator,organization_member"}
        expected = [("GET", "https://api.github.com/user", None, {"login": "loc-user", "id": 7}),
                    ("GET", "https://api.github.com/user/repos", repos_params, [repo]),
                    ("GET", "https://api.github.com/user/repos", repos_params, [repo])]
        made, unexpected = [], []

        def fake(session, method, url, **kwargs):
            headers = kwargs.get("headers") or {}
            for idx, (exp_method, exp_url, exp_params, body) in enumerate(expected):
                if (idx not in made and (method, url, kwargs.get("params")) == (exp_method, exp_url, exp_params)
                        and headers.get("Authorization") == f"Bearer {SECRET}" and kwargs.get("json") is None):
                    made.append(idx)
                    return response(body)
            unexpected.append((method, url, kwargs.get("params")))
            return response({"message": "unexpected"}, 599)

        op = self.run_sync(connector, fake)

        self.assertEqual([], unexpected)
        self.assertEqual([0, 1, 2], sorted(made))
        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        record.refresh_from_db()
        self.assertEqual(RecordState.GOOD, record.state)
        self.assertFalse(ConnectorLocation.objects.exists())
        self.assertNotIn("locations", op.summary)


class CloudResourcesInventoryTest(DiscoveryWorld, PinnedMfaClockMixin, PinnedRulesListenerMixin, DojoTestCase):

    """Cloud Resources rows from connector locations, beside the Google projects of DiscoveryWorld."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.wiz = UpstreamConnector.objects.get(connector_key="wiz")
        cls.wiz_alpha = cls.wiz_record("as85-alpha", cls.alpha)
        cls.wiz_hidden = cls.wiz_record("as85-hidden", cls.hidden)
        cls.wiz_unmapped = cls.wiz_record("as85-unmapped", None)
        cls.earlier = timezone.now() - timedelta(days=3)
        cls.location(cls.wiz_alpha, "arn:aws:s3:::as85-bucket", first_seen=cls.earlier)
        cls.location(cls.wiz_alpha, "arn:aws:ec2:us-east-1:1:instance/i-as85-gone", status=LocationStatus.MITIGATED,
                     resource_type="VIRTUAL_MACHINE")
        # Shared by Alpha and the hidden asset, whose reference is mitigated.
        cls.location(cls.wiz_alpha, "arn:aws:s3:::as85-shared")
        cls.location(cls.wiz_hidden, "arn:aws:s3:::as85-shared", status=LocationStatus.MITIGATED)
        cls.location(cls.wiz_hidden, "arn:aws:s3:::as85-hidden-secret-bucket")
        cls.location(cls.wiz_unmapped, "arn:aws:s3:::as85-unmapped-bucket")

    @classmethod
    def wiz_record(cls, vendor_id, product):
        return UpstreamRecord.objects.create(connector=cls.wiz, vendor_id=vendor_id, vendor_name=vendor_id,
                                             attributes={"PROJECT_ID": vendor_id}, product=product)

    @classmethod
    def location(cls, record, value, *, status=LocationStatus.ACTIVE, resource_type="BUCKET", first_seen=None):
        now = timezone.now()
        return ConnectorLocation.objects.create(
            record=record, value=value, value_hash=ConnectorLocation.hash_value(value), name=value.rsplit(":", 1)[-1],
            resource_type=resource_type, provider="AWS", region="us-east-1", account="1", status=status,
            first_seen=first_seen or now, last_seen=now,
            mitigated_at=now if status == LocationStatus.MITIGATED else None)

    def test_resources_are_rows_for_viewers_of_the_asset_only(self):
        owner = self.cloud(self.owner)
        self.assertTrue({"arn:aws:s3:::as85-bucket", "arn:aws:ec2:us-east-1:1:instance/i-as85-gone",
                         "arn:aws:s3:::as85-shared"} <= set(owner))
        self.assertFalse({"arn:aws:s3:::as85-hidden-secret-bucket", "arn:aws:s3:::as85-unmapped-bucket"} & set(owner))
        # A Wiz project record is not a Google Cloud project row.
        self.assertNotIn("as85-alpha", owner)
        teammate = self.cloud(self.teammate)
        self.assertTrue({"arn:aws:s3:::as85-hidden-secret-bucket", "arn:aws:s3:::as85-shared"} <= set(teammate))
        self.assertNotIn("arn:aws:s3:::as85-bucket", teammate)
        self.assertEqual({}, self.cloud(self.outsider))
        self.assertNotIn("as85-hidden-secret", self.get(self.owner, "pro_cloud_resources").content.decode())
        self.assertTrue({"arn:aws:s3:::as85-bucket", "arn:aws:s3:::as85-hidden-secret-bucket"} <= set(self.cloud(self.admin)))

    def test_location_row_columns(self):
        rows = self.cloud(self.owner)
        bucket, gone, shared = (rows["arn:aws:s3:::as85-bucket"], rows["arn:aws:ec2:us-east-1:1:instance/i-as85-gone"],
                                rows["arn:aws:s3:::as85-shared"])
        self.assertEqual(("AWS", "BUCKET", "wiz", "AS4 Alpha", 1, 1, "Active", None, None, None),
                         (bucket["provider"], bucket["resource_type"], bucket["sources"], bucket["asset_names"],
                          bucket["total_assets"], bucket["active_assets"], bucket["overall_status"],
                          bucket["total_findings"], bucket["active_findings"], bucket["mitigated_findings"]))
        self.assertEqual(self.earlier, bucket["first_seen"])
        self.assertEqual((1, 0, "Mitigated", "VIRTUAL_MACHINE"), (gone["total_assets"], gone["active_assets"],
                                                                  gone["overall_status"], gone["resource_type"]))
        # The hidden asset's mitigated reference to the shared bucket is not the owner's.
        self.assertEqual((1, 1, "AS4 Alpha"), (shared["total_assets"], shared["active_assets"], shared["asset_names"]))
        every = self.cloud(self.admin)["arn:aws:s3:::as85-shared"]
        self.assertEqual((2, 1), (every["total_assets"], every["active_assets"]))
        # The Google rows keep their provider and resource type.
        self.assertEqual(("Google Cloud", "Project"), (rows["as4-prod"]["provider"], rows["as4-prod"]["resource_type"]))
        response = self.get(self.owner, "pro_cloud_resources")
        self.assertEqual(["Wiz"], next(row["source_labels"] for row in response.context["page"].object_list
                                       if row["project"] == "arn:aws:s3:::as85-bucket"))

    def test_filters_sort_and_search_cover_location_rows(self):
        self.assertEqual({"arn:aws:s3:::as85-bucket"}, set(self.cloud(self.owner, search="as85-BUCKET")))
        self.assertEqual({"as4-gone", "arn:aws:ec2:us-east-1:1:instance/i-as85-gone"},
                         set(self.cloud(self.owner, overall_status="Mitigated")))
        self.assertEqual({"as4-prod"}, set(self.cloud(self.owner, total_findings="1", total_findings_op="gt")))
        response = self.get(self.owner, "pro_cloud_resources", data={"o": "-value"})
        self.assertEqual(["as4-prod", "as4-named", "as4-gone", "arn:aws:s3:::as85-shared", "arn:aws:s3:::as85-bucket",
                          "arn:aws:ec2:us-east-1:1:instance/i-as85-gone"],
                         [row["project"] for row in response.context["page"].object_list])
        self.assertEqual(6, response.context["total"])

    def test_query_count_does_not_grow_with_locations(self):
        def queries():
            self.client.force_login(self.owner)
            self.client.get(reverse("pro_cloud_resources"))
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(reverse("pro_cloud_resources")).status_code)
            return len(ctx.captured_queries)

        before = queries()
        for i in range(12):
            self.location(self.wiz_alpha, f"arn:aws:s3:::as85-many-{i}")
        self.assertEqual(before, queries())
        self.assertEqual(18, self.get(self.owner, "pro_cloud_resources").context["total"])

    def test_archived_deleted_and_remapped_assets(self):
        archived = Product.objects.create(name="AS85 Archived", prod_type=self.org1, description="x")
        deleted = Product.objects.create(name="AS85 Deleted", prod_type=self.org1, description="x")
        moving = Product.objects.create(name="AS85 Moving", prod_type=self.org1, description="x")
        for product in (archived, deleted, moving):
            product.authorized_users.add(self.owner)
        self.location(self.wiz_record("as85-archived", archived), "arn:aws:s3:::as85-on-archived")
        self.location(self.wiz_record("as85-deleted", deleted), "arn:aws:s3:::as85-on-deleted")
        moved = self.wiz_record("as85-moving", moving)
        self.location(moved, "arn:aws:s3:::as85-moved")
        self.assertTrue({"arn:aws:s3:::as85-on-archived", "arn:aws:s3:::as85-on-deleted", "arn:aws:s3:::as85-moved"}
                        <= set(self.cloud(self.owner)))

        Product.objects.filter(pk=archived.pk).update(archived_at=timezone.now())
        deleted.delete()
        UpstreamRecord.objects.filter(pk=moved.pk).update(product=self.hidden)

        owner, teammate, admin = self.cloud(self.owner), self.cloud(self.teammate), self.cloud(self.admin)
        self.assertFalse({"arn:aws:s3:::as85-on-archived", "arn:aws:s3:::as85-on-deleted", "arn:aws:s3:::as85-moved"}
                         & set(owner))
        self.assertFalse({"arn:aws:s3:::as85-on-archived", "arn:aws:s3:::as85-on-deleted"} & set(admin))
        self.assertEqual("AS4 Hidden Secret", teammate["arn:aws:s3:::as85-moved"]["asset_names"])

    def test_vendor_strings_are_escaped(self):
        script = "arn:aws:s3:::<script>alert(1)</script>"
        row = self.location(self.wiz_alpha, script, resource_type="<b>bold</b>")
        ConnectorLocation.objects.filter(pk=row.pk).update(provider="<img src=x onerror=alert(2)>")

        content = self.get(self.owner, "pro_cloud_resources").content.decode()

        self.assertIn("arn:aws:s3:::&lt;script&gt;alert(1)&lt;/script&gt;", content)
        self.assertIn("&lt;b&gt;bold&lt;/b&gt;", content)
        self.assertIn("&lt;img src=x onerror=alert(2)&gt;", content)
        self.assertNotIn("<script>alert(1)", content)
        self.assertNotIn("<b>bold</b>", content)
        self.assertNotIn("<img src=x", content)


class CloudResourcesInventoryRbacOnTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, RbacShadowMixin, RbacWorld,
                                        DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world("as85rbac")
        connector = DiscoveryWorld.connector("wiz")
        now = timezone.now()
        for product, value in ((cls.a1, "arn:aws:s3:::as85rbac-a1"), (cls.b1, "arn:aws:s3:::as85rbac-b1-secret")):
            record = UpstreamRecord.objects.create(connector=connector, vendor_id=f"{product.id}", product=product)
            ConnectorLocation.objects.create(record=record, value=value, value_hash=ConnectorLocation.hash_value(value),
                                             status=LocationStatus.ACTIVE, first_seen=now, last_seen=now)

    def rows(self, user):
        self.client.force_login(user)
        response = self.client.get(reverse("pro_cloud_resources"))
        self.assertEqual(200, response.status_code)
        return [row["project"] for row in response.context["page"].object_list]

    def test_role_holders_see_only_their_assets_resources(self):
        for user in (self.direct["Reader"], self.group_pt):
            with self.subTest(user=user.username):
                self.assertEqual(["arn:aws:s3:::as85rbac-a1"], self.rows(user))
        self.assertEqual([], self.rows(self.outsider))
        both = {"arn:aws:s3:::as85rbac-a1", "arn:aws:s3:::as85rbac-b1-secret"}
        self.assertEqual(both, set(self.rows(self.admin)))
        self.assertEqual(both, set(self.rows(self.global_reader)))
