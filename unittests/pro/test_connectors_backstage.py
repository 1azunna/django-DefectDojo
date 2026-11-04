"""
Tests for the Backstage asset connector.

The catalog responses are doc-derived (hand-built from the Backstage Software Catalog API reference,
https://backstage.io/docs/features/software-catalog/software-catalog-api/), not recorded; see
unittests/scans/pro/backstage/README.md. HTTP is faked only at requests.Session.request, as a table of expected
requests.
"""
from __future__ import annotations

import copy
import json
from datetime import time
from pathlib import Path
from unittest.mock import patch

import requests
from django.urls import reverse

from dojo.models import Dojo_User, Finding, Product, Product_Type
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import ATTRIBUTES_MAX_BYTES, OperationStatus, OperationType, RecordState
from dojo.pro.connectors.models import UpstreamRecord
from dojo.pro.connectors.registry import catalog, get_spec, validate_backstage_discovery
from dojo.pro.connectors.ui.forms import UpstreamConnectorForm
from dojo.product_attributes.models import Product_Lifecycle
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_authorization_add_organization import grant_add_product_type
from unittests.pro.test_connectors_upstream import SSRF_CHECK, ConnectorWorldMixin

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "scans" / "pro" / "backstage"
LOCATION = "https://backstage.example.com"
QUERY_URL = f"{LOCATION}/api/catalog/entities/by-query"
REFS_URL = f"{LOCATION}/api/catalog/entities/by-refs"
TOKEN = "mock-backstage-static-token"
UID_API, UID_DOCS, UID_BATCH = "mock-uid-0001", "mock-uid-0002", "mock-uid-0003"
LOST_MESSAGE = ("Creating organizations from Backstage systems needs the Add Organization permission, which "
                "bs-creator no longer has.")


def load(name):
    with (FIXTURES_DIR / name).open(encoding="utf-8") as f:
        return json.load(f)


def json_response(data, status=200):
    response = requests.Response()
    response.status_code = status
    response.headers["Content-Type"] = "application/json"
    response._content = json.dumps(data).encode("utf-8")
    return response


def _params(params) -> dict:
    return {k: [str(x) for x in v] if isinstance(v, (list, tuple)) else [str(v)] for k, v in (params or {}).items()}


class CatalogFake:

    """
    A table of expected requests, each answered once in order of match.

    Every request is checked for method, URL, query parameters, bearer token and body. A request not in the table
    is appended to ``unexpected`` (and answered 599) rather than raising, because the runner swallows exceptions.
    """

    def __init__(self, expected, entities=None):
        self.expected = list(expected)
        self.entities = entities or {}
        self.made = []
        self.unexpected = []
        self.verify = []

    def __call__(self, session, method, url, **kwargs):
        self.verify.append(session.verify)
        call = {"method": method.upper(), "url": url, "params": _params(kwargs.get("params")),
                "auth": (kwargs.get("headers") or {}).get("Authorization"), "json": kwargs.get("json")}
        for idx, entry in enumerate(self.expected):
            if idx in {i for i, _c in self.made}:
                continue
            if (entry["method"], entry["url"], _params(entry.get("params")), entry.get("json")) == (
                    call["method"], call["url"], call["params"], call["json"]) and call["auth"] == f"Bearer {TOKEN}":
                self.made.append((idx, call))
                if entry.get("by_refs"):
                    refs = call["json"]["entityRefs"]
                    return json_response({"items": [copy.deepcopy(self.entities.get(r)) for r in refs]})
                return json_response(entry["response"], entry.get("status", 200))
        self.unexpected.append(call)
        return json_response({"error": "unexpected request"}, 599)

    def assert_complete(self, test):
        test.assertEqual(self.unexpected, [])
        test.assertEqual(sorted(i for i, _c in self.made), list(range(len(self.expected))))


class BackstageConnectorTest(ConnectorWorldMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.creator = Dojo_User.objects.create(username="bs-creator", email="bs-creator@example.com", is_staff=True)
        cls.asset_a.authorized_users.add(cls.creator)
        for value, name in (("construction", "Construction"), ("production", "Production"),
                            ("retirement", "Retirement")):
            Product_Lifecycle.objects.get_or_create(value=value, defaults={"name": name})

    def setUp(self):
        super().setUp()
        patcher = patch(SSRF_CHECK)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.check_page = load("entities_check.json")
        self.page1 = load("entities_page1.json")
        self.page2 = load("entities_page2.json")
        self.entities = {
            f"{e['kind'].lower()}:{e['metadata']['namespace']}/{e['metadata']['name']}": e
            for e in load("entities_by_refs.json")["items"]}

    # helpers

    def make_backstage(self, *, user=None, **options):
        spec = get_spec("backstage")
        data = {"label": "Catalog", "location": LOCATION, "secret": TOKEN, "enabled": True,
                "sync_interval_hours": 24, "sync_time": time(0, 15), "discovery_interval_hours": 24,
                "discovery_time": time(0, 0), "auto_map": False, "tls_verify": True,
                "create_organizations": False, **options}
        return services.save_connector(spec, data, user=user or self.admin)

    def catalog_requests(self, pages=None, filters=("kind=component",), limit=250, refs=None):
        pages = [self.page1, self.page2] if pages is None else pages
        table = [{"method": "GET", "url": QUERY_URL, "params": {"filter": "kind=component", "limit": 1},
                  "response": self.check_page}]
        for idx, page in enumerate(pages):
            params = ({"filter": list(filters), "limit": limit} if idx == 0
                      else {"cursor": pages[idx - 1]["pageInfo"]["nextCursor"], "limit": limit})
            table.append({"method": "GET", "url": QUERY_URL, "params": params, "response": page})
        if refs is None:
            refs = ["group:default/team-payments", "system:default/payments", "user:default/jane.doe"]
        if refs:
            table.append({"method": "POST", "url": REFS_URL, "json": {"entityRefs": refs}, "by_refs": True})
        return table

    def run_operation(self, connector, operation, fake, *, user="admin"):
        requester = self.admin if user == "admin" else user
        with patch.object(requests.Session, "request", autospec=True, side_effect=fake):
            op = services.request_operation(connector, operation, user=requester)
            return services.execute_operation(op.id)

    def discover(self, connector, fake=None, **kwargs):
        fake = fake or CatalogFake(self.catalog_requests(), self.entities)
        op = self.run_operation(connector, OperationType.DISCOVER, fake, **kwargs)
        fake.assert_complete(self)
        return op

    def sync(self, connector, fake=None, **kwargs):
        fake = fake or CatalogFake(self.catalog_requests(), self.entities)
        op = self.run_operation(connector, OperationType.SYNC, fake, **kwargs)
        fake.assert_complete(self)
        return op

    def record(self, connector, uid):
        return connector.records.select_related("product__prod_type").get(vendor_id=uid)

    def tags(self, product):
        return {t.name for t in Product.objects.get(pk=product.pk).tags.all()}

    def entity(self, page, uid):
        return next(e for e in page["items"] if e["metadata"]["uid"] == uid)

    # tests

    def test_discover_pages_with_cursor_and_filters(self):
        connector = self.make_backstage(namespaces="default, payments", component_types="service", page_size=2)
        filters = ("kind=component,metadata.namespace=default,spec.type=service",
                   "kind=component,metadata.namespace=payments,spec.type=service")
        fake = CatalogFake(self.catalog_requests(filters=filters, limit=2), self.entities)

        op = self.discover(connector, fake)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.summary["visible"], 3)
        self.assertEqual(fake.verify, [True] * 4)
        records = {r.vendor_id: r for r in connector.records.all()}
        # The orphaned component is left out
        self.assertEqual(set(records), {UID_API, UID_DOCS})
        api = records[UID_API]
        self.assertEqual(api.state, RecordState.NEW)
        self.assertIsNone(api.product_id)
        self.assertEqual(api.vendor_name, "Payments API")
        self.assertEqual(records[UID_DOCS].vendor_name, "docs-site")
        self.assertEqual(api.attributes["ENTITY_REF"], "component:default/payments-api")
        self.assertEqual(api.attributes["SYSTEM"], "payments")
        self.assertEqual(api.attributes["DOMAIN"], "commerce")
        self.assertEqual(api.attributes["OWNER"], "group:default/team-payments")
        self.assertEqual(records[UID_DOCS].attributes["OWNER_EMAIL"], "jane.doe@example.com")
        self.assertEqual(set(api.attributes), set(get_spec("backstage").custom_attribute_keys))

        # TLS Verification off reaches the session
        connector = self.make_backstage(label="Catalog 2", tls_verify=False)
        fake = CatalogFake(self.catalog_requests(), self.entities)
        self.discover(connector, fake)
        self.assertEqual(fake.verify, [False] * 4)

    def test_auto_map_builds_organizations_and_assets_option_off(self):
        Product_Type.objects.create(name="Payments Platform")
        organizations = Product_Type.objects.count()
        connector = self.make_backstage(auto_map=True, auto_map_organization=self.prod_type)

        op = self.discover(connector)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(Product_Type.objects.count(), organizations)
        api, docs = self.record(connector, UID_API), self.record(connector, UID_DOCS)
        self.assertEqual(api.state, RecordState.GOOD)
        self.assertEqual(api.product.name, "Payments API")
        self.assertEqual(api.product.prod_type, self.prod_type)
        self.assertEqual(docs.product.prod_type, self.prod_type)

        op = self.sync(connector)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.tags(api.product), {
            "backstage:java", "backstage:pci", "backstage:type:service", "backstage:lifecycle:production",
            "backstage:namespace:default", "backstage:system:payments", "backstage:domain:commerce",
            "backstage:owner:team-payments"})
        self.assertEqual(Product.objects.get(pk=api.product_id).description, "Takes card payments.")

    def test_auto_map_builds_organizations_and_assets_option_on(self):
        connector = self.make_backstage(auto_map=True, auto_map_organization=self.prod_type, create_organizations=True)

        op = self.discover(connector)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        api, docs = self.record(connector, UID_API), self.record(connector, UID_DOCS)
        self.assertEqual(api.product.prod_type.name, "Payments Platform")
        self.assertEqual(docs.product.prod_type.name, "Backstage / Uncategorized")
        self.assertEqual(op.summary["created"], 2)

        # A second discovery reuses the organizations
        organizations = Product_Type.objects.count()
        self.discover(connector)
        self.assertEqual(Product_Type.objects.count(), organizations)

    def test_component_without_system_goes_to_uncategorized_option_off(self):
        Product_Type.objects.create(name="Backstage / Uncategorized")
        Product_Type.objects.create(name="Unowned Components")
        connector = self.make_backstage(auto_map=True, auto_map_organization=self.prod_type,
                                        uncategorized_organization="Unowned Components")

        op = self.discover(connector)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.record(connector, UID_DOCS).product.prod_type, self.prod_type)

    def test_component_without_system_goes_to_uncategorized_option_on(self):
        connector = self.make_backstage(auto_map=True, auto_map_organization=self.prod_type,
                                        create_organizations=True, uncategorized_organization="Unowned Components")

        op = self.discover(connector)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.record(connector, UID_DOCS).product.prod_type.name, "Unowned Components")
        self.assertEqual(self.record(connector, UID_API).product.prod_type.name, "Payments Platform")
        self.assertFalse(Product_Type.objects.filter(name="Backstage / Uncategorized").exists())

    def test_sync_renames_retags_and_sets_lifecycle_once(self):
        Dojo_User.objects.create(username="bs-jane", email="jane.doe@example.com")
        connector = self.make_backstage(auto_map=True, auto_map_organization=self.prod_type)
        self.discover(connector)
        docs = self.record(connector, UID_DOCS)
        Product.objects.filter(pk=docs.product_id).update(name="Renamed In DefectDojo")

        op = self.sync(connector)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        product = Product.objects.get(pk=docs.product_id)
        self.assertEqual(product.name, "docs-site")  # names follow the catalog
        self.assertEqual(product.lifecycle.value, "construction")
        self.assertIn("backstage:owner:jane.doe", self.tags(product))
        self.assertEqual(list(product.authorized_users.values_list("username", flat=True)), ["bs-jane"])
        self.assertEqual(op.summary["assets_updated"], 2)

        # Nothing changed in the catalog: nothing is written again
        op = self.sync(connector)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertNotIn("assets_updated", op.summary)

        # The catalog renames the component, retires it and hands it to a team
        page1 = copy.deepcopy(self.page1)
        entity = self.entity(page1, UID_DOCS)
        entity["metadata"]["title"] = "Docs Portal"
        entity["spec"].update(lifecycle="deprecated", owner="team-payments")
        entity["relations"] = [{"type": "ownedBy", "targetRef": "group:default/team-payments"}]
        refs = ["group:default/team-payments", "system:default/payments"]
        op = self.sync(connector, CatalogFake(self.catalog_requests(pages=[page1, self.page2], refs=refs),
                                              self.entities))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        product = Product.objects.get(pk=docs.product_id)
        self.assertEqual(product.name, "Docs Portal")
        self.assertEqual(product.lifecycle.value, "retirement")
        tags = self.tags(product)
        self.assertIn("backstage:owner:team-payments", tags)
        self.assertIn("backstage:lifecycle:deprecated", tags)
        self.assertNotIn("backstage:owner:jane.doe", tags)
        self.assertNotIn("backstage:lifecycle:experimental", tags)
        # Authorized users are never removed
        self.assertEqual(list(product.authorized_users.values_list("username", flat=True)), ["bs-jane"])

    def test_manual_lifecycle_is_not_overwritten(self):
        connector = self.make_backstage(auto_map=True, auto_map_organization=self.prod_type)
        self.discover(connector)
        self.sync(connector)
        api = self.record(connector, UID_API)
        self.assertEqual(Product.objects.get(pk=api.product_id).lifecycle.value, "production")

        Product.objects.filter(pk=api.product_id).update(
            lifecycle=Product_Lifecycle.objects.get(value="construction"))
        page1 = copy.deepcopy(self.page1)
        self.entity(page1, UID_API)["spec"]["lifecycle"] = "deprecated"
        op = self.sync(connector, CatalogFake(self.catalog_requests(pages=[page1, self.page2]), self.entities))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(Product.objects.get(pk=api.product_id).lifecycle.value, "construction")

    def test_owner_email_adds_existing_user_only(self):
        connector = self.make_backstage(auto_map=True, auto_map_organization=self.prod_type)
        self.discover(connector)
        docs = self.record(connector, UID_DOCS)
        users = Dojo_User.objects.count()

        self.sync(connector)
        self.assertEqual(Dojo_User.objects.count(), users)
        self.assertFalse(Product.objects.get(pk=docs.product_id).authorized_users.exists())

        jane = Dojo_User.objects.create(username="bs-jane", email="jane.doe@example.com")
        # The owning group's profile email names no user, even when one matches
        Dojo_User.objects.create(username="bs-team", email="payments-team@example.com")
        op = self.sync(connector)

        self.assertEqual(op.summary["members_added"], 1)
        self.assertEqual(list(Product.objects.get(pk=docs.product_id).authorized_users.all()), [jane])
        api = self.record(connector, UID_API)
        self.assertFalse(Product.objects.get(pk=api.product_id).authorized_users.exists())

    def test_orphan_and_removed_components_become_missing(self):
        connector = self.make_backstage(auto_map=True, auto_map_organization=self.prod_type)
        page2 = copy.deepcopy(self.page2)
        self.entity(page2, UID_BATCH)["metadata"]["annotations"] = {}
        self.discover(connector, CatalogFake(self.catalog_requests(pages=[self.page1, page2]), self.entities))
        self.assertEqual(connector.records.filter(state=RecordState.GOOD).count(), 3)
        products = Product.objects.count()

        # docs-site leaves the catalog and legacy-batch is orphaned
        page1 = copy.deepcopy(self.page1)
        page1["items"] = [e for e in page1["items"] if e["metadata"]["uid"] != UID_DOCS]
        refs = ["group:default/team-payments", "system:default/payments"]
        op = self.discover(connector, CatalogFake(self.catalog_requests(pages=[page1, self.page2], refs=refs),
                                                  self.entities))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.record(connector, UID_DOCS).state, RecordState.MISSING)
        self.assertEqual(self.record(connector, UID_BATCH).state, RecordState.MISSING)
        self.assertEqual(self.record(connector, UID_API).state, RecordState.GOOD)
        self.assertEqual(Product.objects.count(), products)

    def test_sync_refuses_assets_the_user_cannot_edit(self):
        connector = self.make_backstage()
        record = UpstreamRecord.objects.create(connector=connector, vendor_id=UID_API, vendor_name="Payments API",
                                               state=RecordState.NEW)
        services.map_record(record, product=self.asset_b)

        op = self.sync(connector, user=self.reader)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertIn(f"Payments API: pro-reader cannot edit asset {self.asset_b.name}", op.warnings)
        asset = Product.objects.get(pk=self.asset_b.pk)
        self.assertEqual(asset.name, "Pro Asset B")
        self.assertEqual(self.tags(asset), set())

    def test_asset_record_is_never_stale(self):
        connector = self.make_backstage(auto_map=True, auto_map_organization=self.prod_type)
        self.discover(connector)
        api = self.record(connector, UID_API)
        self.assertEqual(api.effective_state, RecordState.GOOD)

        api.product.delete()
        api.refresh_from_db()

        self.assertIsNone(api.product_id)
        self.assertEqual(api.effective_state, RecordState.NEW)

    def test_annotation_mappings_become_attributes_and_tags(self):
        mappings = '{"github.com/project-slug": "GITHUB_PROJECT", "example.com/tier": "tag"}'
        connector = self.make_backstage(auto_map=True, auto_map_organization=self.prod_type,
                                        annotation_mappings=mappings)
        page1 = copy.deepcopy(self.page1)
        # Large annotations are cut, never the record
        self.entity(page1, UID_API)["metadata"]["annotations"].update(
            {f"example.com/big-{i}": "x" * 5000 for i in range(40)})
        fake = CatalogFake(self.catalog_requests(pages=[page1, self.page2]), self.entities)

        self.discover(connector, fake)

        api = self.record(connector, UID_API)
        self.assertEqual(api.attributes["GITHUB_PROJECT"], "example-org/payments-api")
        self.assertEqual(api.attributes["ANNOTATIONS"]["github.com/project-slug"], "example-org/payments-api")
        self.assertTrue(api.attributes["ANNOTATIONS"]["_truncated"])
        self.assertLessEqual(len(json.dumps(api.attributes)), ATTRIBUTES_MAX_BYTES)
        self.assertEqual(api.attributes["ENTITY_UID"], UID_API)

        self.sync(connector, CatalogFake(self.catalog_requests(pages=[page1, self.page2]), self.entities))
        self.assertIn("backstage:example.com/tier:gold", self.tags(api.product))

        for bad in ('{"github.com/project-slug": "lower"}', "[1, 2]", '{"a": 1}'):
            form = UpstreamConnectorForm(self.form_data(annotation_mappings=bad), spec=get_spec("backstage"),
                                         user=self.admin)
            self.assertFalse(form.is_valid(), bad)
            self.assertIn("annotation_mappings", form.errors, bad)

    def test_secret_never_rendered(self):
        connector = self.make_backstage()
        self.client.force_login(self.admin)

        edit = self.client.get(reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id}))
        new = self.client.get(reverse("pro_connectors_upstream_new", kwargs={"key": "backstage"}))
        listing = self.client.get(reverse("pro_connectors_upstream"))

        for response in (edit, new, listing):
            self.assertEqual(response.status_code, 200)
            self.assertNotContains(response, TOKEN)
        self.assertContains(new, "This edition&#x27;s authorization has no roles; owners are added as authorized "
                                 "users of the asset.")
        self.assertContains(new, "Backstage / Uncategorized")
        self.assertContains(listing, reverse("pro_connectors_upstream_new", kwargs={"key": "backstage"}))
        entry = next(s for s in catalog() if s.key == "backstage")
        self.assertTrue(entry.available)
        self.assertEqual(entry.connector_type, "assets")

    def form_data(self, **overrides):
        data = {"secret": TOKEN, "location": LOCATION, "label": "Catalog", "enabled": "on", "tls_verify": "on",
                "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM"}
        data.update(overrides)
        return {k: v for k, v in data.items() if v is not None}

    def test_form_refuses_create_organizations_without_add_organization(self):
        spec = get_spec("backstage")
        plain = Dojo_User.objects.create(username="bs-plain")

        form = UpstreamConnectorForm(self.form_data(create_organizations="on"), spec=spec, user=plain)
        self.assertFalse(form.is_valid())
        self.assertEqual(list(form.errors), ["create_organizations"])

        self.assertTrue(UpstreamConnectorForm(self.form_data(), spec=spec, user=plain).is_valid())
        form = UpstreamConnectorForm(self.form_data(create_organizations="on"), spec=spec, user=self.creator)
        self.assertTrue(form.is_valid(), form.errors)
        self.assertTrue(form.cleaned_data["create_organizations"])

    def test_create_organizations_with_django_add_product_type(self):
        """A non-staff user holding only dojo.add_product_type may turn on and run organization creation."""
        spec = get_spec("backstage")
        granted = grant_add_product_type(Dojo_User.objects.create(username="bs-granted"))
        self.assertFalse(granted.is_staff or granted.is_superuser)

        form = UpstreamConnectorForm(self.form_data(create_organizations="on"), spec=spec, user=granted)
        self.assertTrue(form.is_valid(), form.errors)
        self.assertTrue(form.cleaned_data["create_organizations"])
        connector = self.make_backstage(auto_map=True, auto_map_organization=self.prod_type, create_organizations=True)
        validate_backstage_discovery(connector, granted)  # does not raise

        plain = Dojo_User.objects.create(username="bs-plain-2")
        form = UpstreamConnectorForm(self.form_data(create_organizations="on"), spec=spec, user=plain)
        self.assertEqual(["create_organizations"], list(form.errors))
        with self.assertRaises(services.ConnectorError):
            validate_backstage_discovery(connector, plain)

    def _lose_add_organization(self, connector):
        Dojo_User.objects.filter(pk=self.creator.pk).update(is_staff=False)
        connector.refresh_from_db()

    def test_discover_fails_when_creator_lost_add_organization(self):
        connector = self.make_backstage(user=self.creator, auto_map=True, auto_map_organization=self.prod_type,
                                        create_organizations=True)
        self._lose_add_organization(connector)
        before = (UpstreamRecord.objects.count(), Product.objects.count(), Product_Type.objects.count())
        fake = CatalogFake([])

        op = self.run_operation(connector, OperationType.DISCOVER, fake, user=None)

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors[0], LOST_MESSAGE)
        self.assertEqual(fake.made, [])
        self.assertEqual(fake.unexpected, [])
        self.assertEqual((UpstreamRecord.objects.count(), Product.objects.count(), Product_Type.objects.count()),
                         before)

    def test_sync_still_runs_when_creator_lost_add_organization(self):
        connector = self.make_backstage(user=self.creator, auto_map=True, auto_map_organization=self.prod_type,
                                        create_organizations=True)
        record = UpstreamRecord.objects.create(connector=connector, vendor_id=UID_API, vendor_name="Payments API",
                                               state=RecordState.NEW)
        services.map_record(record, product=self.asset_a)
        self._lose_add_organization(connector)
        findings = Finding.objects.count()

        op = self.sync(connector, user=None)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        asset = Product.objects.get(pk=self.asset_a.pk)
        self.assertEqual(asset.name, "Payments API")
        self.assertIn("backstage:system:payments", self.tags(asset))
        self.assertEqual(Finding.objects.count(), findings)
