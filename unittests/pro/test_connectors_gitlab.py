"""
Tests for the GitLab asset connector.

The REST responses are doc-derived (hand-built from the GitLab REST API reference, https://docs.gitlab.com/api/projects/
and https://docs.gitlab.com/api/rest/#keyset-based-pagination), not recorded; see unittests/scans/pro/gitlab/README.md.
HTTP is faked only at requests.Session.request, as a table of expected requests.
"""
from __future__ import annotations

import copy
import json
import socket
from datetime import time
from pathlib import Path
from unittest.mock import patch

import requests
from django.test import override_settings
from django.urls import reverse

from dojo.models import Product, Product_Type
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import OperationStatus, OperationType, RecordKind, RecordState
from dojo.pro.connectors.registry import catalog, get_spec
from dojo.pro.connectors.ui.forms import UpstreamConnectorForm
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_connectors_upstream import SSRF_CHECK, ConnectorWorldMixin

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "scans" / "pro" / "gitlab"
LOCATION = "https://gitlab.example.com"
API = f"{LOCATION}/api/v4"
TOKEN = "mock-glpat-0000000000000000"
PROJECT_PARAMS = {"membership": "true", "per_page": 100, "pagination": "keyset", "order_by": "id", "sort": "asc"}
NEXT_URL = (f"{API}/projects?id_after=103&membership=true&order_by=id&pagination=keyset&per_page=100&sort=asc")
NEXT_URL_UNARCHIVED = (f"{API}/projects?archived=false&id_after=103&membership=true&order_by=id&pagination=keyset"
                       "&per_page=100&sort=asc")

HTTPS_REFUSED = "The Location URL must use https: the token would otherwise be sent in cleartext."
USERINFO_REFUSED = "The Location URL must not contain a user name or password; put the token in the Secret field."
QUERY_REFUSED = "The Location URL must not contain a query string or fragment."
BACKSLASH_REFUSED = "The Location URL must not contain a backslash."
FOREIGN_LINK_ERROR = "GitLab returned links for https://gitlab.corp.example; set the Location URL to that address."


def load(name):
    with (FIXTURES_DIR / name).open(encoding="utf-8") as f:
        return json.load(f)


def response(data=None, status=200, headers=None, text=None):
    resp = requests.Response()
    resp.status_code = status
    resp.headers["Content-Type"] = "text/plain" if text is not None else "application/json"
    resp.headers.update(headers or {})
    resp._content = (text if text is not None else json.dumps(data)).encode("utf-8")
    return resp


def _params(params) -> dict:
    return {k: [str(x) for x in v] if isinstance(v, (list, tuple)) else [str(v)] for k, v in (params or {}).items()}


class GitLabFake:

    """
    A table of expected requests, each answered once in order of match.

    Every request is checked for method, URL, query parameters, the PRIVATE-TOKEN header (and no Authorization
    header), no body, and allow_redirects=False. A request not in the table is appended to ``unexpected`` (and
    answered 599) rather than raising, because the runner swallows exceptions.
    """

    def __init__(self, expected):
        self.expected = list(expected)
        self.made = []
        self.unexpected = []

    def __call__(self, session, method, url, **kwargs):
        headers = kwargs.get("headers") or {}
        call = {"method": method.upper(), "url": url, "params": _params(kwargs.get("params")),
                "token": headers.get("PRIVATE-TOKEN"), "authorization": headers.get("Authorization"),
                "json": kwargs.get("json"), "allow_redirects": kwargs.get("allow_redirects")}
        for idx, entry in enumerate(self.expected):
            if idx in {i for i, _c in self.made}:
                continue
            if ((entry.get("method", "GET"), entry["url"], _params(entry.get("params"))) ==
                    (call["method"], call["url"], call["params"])
                    and call["token"] == TOKEN and call["authorization"] is None and call["json"] is None
                    and call["allow_redirects"] is False):
                self.made.append((idx, call))
                return response(entry.get("response"), entry.get("status", 200), entry.get("headers"),
                                entry.get("text"))
        self.unexpected.append(call)
        return response({"error": "unexpected request"}, 599)

    def assert_complete(self, test):
        test.assertEqual(self.unexpected, [])
        test.assertEqual(sorted(i for i, _c in self.made), list(range(len(self.expected))))


class GitLabConnectorTest(ConnectorWorldMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.ssrf_patcher = patch(SSRF_CHECK)
        self.ssrf_patcher.start()
        self.addCleanup(self.ssrf_patcher.stop)
        self.user = load("user.json")
        self.page1 = load("projects_page1.json")
        self.page2 = load("projects_page2.json")

    # helpers

    def make_gitlab(self, **options):
        spec = get_spec("gitlab")
        data = {"label": "GitLab", "location": LOCATION, "secret": TOKEN, "enabled": True,
                "sync_interval_hours": 24, "sync_time": time(0, 15), "discovery_interval_hours": 24,
                "discovery_time": time(0, 0), "auto_map": False, "exclude_archived": False, **options}
        return services.save_connector(spec, data, user=self.admin)

    def listing(self, pages=None, *, exclude_archived=False):
        """The check (current user, first page) and the keyset listing, page 2 reached through Link: next only."""
        pages = [self.page1, self.page2] if pages is None else pages
        params = dict(PROJECT_PARAMS, archived="false") if exclude_archived else PROJECT_PARAMS
        next_url = NEXT_URL_UNARCHIVED if exclude_archived else NEXT_URL
        link = {"Link": f'<{next_url}>; rel="next"'} if len(pages) > 1 else {}
        table = [{"url": f"{API}/user", "response": self.user},
                 {"url": f"{API}/projects", "params": params, "response": pages[0], "headers": link},
                 {"url": f"{API}/projects", "params": params, "response": pages[0], "headers": link}]
        if len(pages) > 1:
            table.append({"url": next_url, "response": pages[1]})
        return table

    def unarchived(self):
        return [[p for p in page if not p["archived"]] for page in (self.page1, self.page2)]

    def run_operation(self, connector, operation, fake):
        with patch.object(requests.Session, "request", autospec=True, side_effect=fake):
            op = services.request_operation(connector, operation, user=self.admin)
            return services.execute_operation(op.id)

    def discover(self, connector, fake=None):
        fake = fake or GitLabFake(self.listing())
        op = self.run_operation(connector, OperationType.DISCOVER, fake)
        fake.assert_complete(self)
        return op

    def sync(self, connector, fake=None):
        fake = fake or GitLabFake(self.listing())
        op = self.run_operation(connector, OperationType.SYNC, fake)
        fake.assert_complete(self)
        return op

    def states(self, connector):
        return dict(connector.records.values_list("vendor_id", "state"))

    def record(self, connector, vendor_id):
        return connector.records.select_related("product__prod_type").get(vendor_id=vendor_id)

    def tags(self, product):
        return {t.name for t in Product.objects.get(pk=product.pk).tags.all()}

    # tests

    def test_discovery_follows_keyset_pagination(self):
        connector = self.make_gitlab()
        fake = GitLabFake(self.listing())

        op = self.discover(connector, fake)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        # The next page is the Link: next URL as given, with no parameters added
        self.assertEqual(fake.made[-1][1]["url"], NEXT_URL)
        self.assertEqual(fake.made[-1][1]["params"], {})
        self.assertEqual(op.summary["visible"], 2)
        self.assertEqual(self.states(connector), {"101": RecordState.NEW, "102": RecordState.NEW,
                                                  "104": RecordState.NEW, "105": RecordState.NEW})
        record = self.record(connector, "101")
        self.assertEqual(record.vendor_name, "payments-api")
        self.assertEqual(record.kind, RecordKind.ASSET)
        self.assertIsNone(record.product_id)
        self.assertEqual(record.attributes, {
            "PROJECT_ID": "101", "PATH_WITH_NAMESPACE": "example-group/payments/payments-api",
            "NAMESPACE": "example-group/payments", "NAMESPACE_KIND": "group",
            "WEB_URL": "https://gitlab.example.com/example-group/payments/payments-api",
            "DESCRIPTION": "Takes card payments.", "DEFAULT_BRANCH": "main", "ARCHIVED": False, "TOPICS": "java,pci"})
        self.assertEqual(set(record.attributes), set(get_spec("gitlab").custom_attribute_keys))
        archived = self.record(connector, "105").attributes["ARCHIVED"]
        self.assertIsInstance(archived, bool)
        self.assertTrue(archived)
        self.assertEqual(self.record(connector, "104").attributes["NAMESPACE_KIND"], "user")

    def test_pending_deletion_projects_are_left_out(self):
        connector = self.make_gitlab(auto_map=True, auto_map_organization=self.prod_type)
        page1, page2 = copy.deepcopy(self.page1), copy.deepcopy(self.page2)
        for page in (page1, page2):
            for project in page:
                project.pop("marked_for_deletion_at", None)
                project.pop("marked_for_deletion_on", None)
        page1[2]["name"] = "legacy-app"
        page2[2]["name"] = "docs"
        self.discover(connector, GitLabFake(self.listing([page1, page2])))
        legacy = self.record(connector, "103")
        self.assertEqual(legacy.product.name, "legacy-app")

        # GitLab schedules legacy-app (marked_for_deletion_at) and docs (marked_for_deletion_on) for deletion
        op = self.sync(connector)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.record(connector, "103").state, RecordState.MISSING)
        self.assertEqual(self.record(connector, "106").state, RecordState.MISSING)
        self.assertEqual(Product.objects.get(pk=self.record(connector, "106").product_id).name, "docs")
        # The asset keeps its name instead of taking GitLab's -deletion_scheduled- name
        self.assertEqual(Product.objects.get(pk=legacy.product_id).name, "legacy-app")
        self.assertFalse(Product.objects.filter(name__contains="deletion_scheduled").exists())

        # A fresh connector never creates a record for a project pending deletion
        fresh = self.make_gitlab(label="GitLab 2")
        self.discover(fresh)
        self.assertEqual(set(self.states(fresh)), {"101", "102", "104", "105"})

    def test_namespace_becomes_organization(self):
        connector = self.make_gitlab(auto_map=True, auto_map_organization=self.prod_type)

        op = self.discover(connector)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        organizations = {vid: self.record(connector, vid).product.prod_type.name for vid in ("101", "102", "104")}
        self.assertEqual(organizations, {"101": "example-group/payments", "102": "example-group/platform",
                                         "104": "jane.doe"})
        self.assertNotEqual(self.record(connector, "101").product.prod_type, self.prod_type)

        # A second discovery reuses the organizations
        count = Product_Type.objects.count()
        self.discover(connector)
        self.assertEqual(Product_Type.objects.count(), count)

        # Sync tags the topics and keeps the description and name in step with GitLab
        payments = self.record(connector, "101").product
        Product.objects.filter(pk=payments.pk).update(name="Renamed In DefectDojo")
        op = self.sync(connector)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        product = Product.objects.get(pk=payments.pk)
        self.assertEqual(product.name, "payments-api")
        self.assertEqual(product.description, "Takes card payments.")
        self.assertEqual(self.tags(product), {"gitlab:java", "gitlab:pci"})

    def test_exclude_archived_marks_mapped_missing_and_prunes_unmapped(self):
        connector = self.make_gitlab()
        self.discover(connector)
        services.map_record(self.record(connector, "105"), product=self.asset_a)
        # old-tools is archived; a second archived project was never mapped
        page2 = copy.deepcopy(self.page2)
        page2.append(dict(copy.deepcopy(page2[1]), id=107, name="old-scripts", path="old-scripts",
                          path_with_namespace="example-group/platform/old-scripts"))
        self.discover(connector, GitLabFake(self.listing([self.page1, page2])))
        self.assertEqual(self.record(connector, "107").state, RecordState.NEW)
        connector.options = dict(connector.options or {}, exclude_archived=True)
        connector.save(update_fields=["options"])

        op = self.discover(connector, GitLabFake(self.listing(self.unarchived(), exclude_archived=True)))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.summary["visible"], 2)
        archived = self.record(connector, "105")
        self.assertEqual(archived.state, RecordState.MISSING)
        self.assertEqual(archived.product_id, self.asset_a.pk)
        self.assertFalse(connector.records.filter(vendor_id="107").exists())
        self.assertEqual(self.states(connector), {"101": RecordState.NEW, "102": RecordState.NEW,
                                                  "104": RecordState.NEW, "105": RecordState.MISSING})

        # Sync leaves archived projects out as well: the mapping stays, the asset is untouched
        connector.records.filter(vendor_id="105").update(state=RecordState.GOOD)
        op = self.sync(connector, GitLabFake(self.listing(self.unarchived(), exclude_archived=True)))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.record(connector, "105").state, RecordState.MISSING)
        self.assertEqual(Product.objects.get(pk=self.asset_a.pk).name, self.asset_a.name)

    def test_turning_exclude_off_restores_good_and_new(self):
        connector = self.make_gitlab(exclude_archived=True)
        self.discover(connector, GitLabFake(self.listing(self.unarchived(), exclude_archived=True)))
        self.assertNotIn("105", self.states(connector))
        services.map_record(self.record(connector, "102"), product=self.asset_a)
        connector.records.filter(vendor_id="102").update(state=RecordState.MISSING)

        connector.options = dict(connector.options or {}, exclude_archived=False)
        connector.save(update_fields=["options"])
        op = self.discover(connector)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.record(connector, "102").state, RecordState.GOOD)
        self.assertEqual(self.record(connector, "102").product_id, self.asset_a.pk)
        self.assertEqual(self.record(connector, "105").state, RecordState.NEW)

    def test_deleted_project_becomes_missing(self):
        connector = self.make_gitlab(auto_map=True, auto_map_organization=self.prod_type)
        self.discover(connector)
        api = self.record(connector, "102")
        products = Product.objects.count()

        # The platform api project is deleted: it is no longer listed, and its ID is never reused for another name
        page1 = [p for p in self.page1 if p["id"] != 102]
        op = self.sync(connector, GitLabFake(self.listing([page1, self.page2])))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.record(connector, "102").state, RecordState.MISSING)
        self.assertEqual(Product.objects.get(pk=api.product_id).name, "api")
        self.assertEqual(Product.objects.count(), products)

        op = self.discover(connector, GitLabFake(self.listing([page1, self.page2])))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.record(connector, "102").state, RecordState.MISSING)
        self.assertEqual(self.record(connector, "102").product_id, api.product_id)

    def test_name_collision_falls_back_to_path_with_namespace(self):
        connector = self.make_gitlab(auto_map=True, auto_map_organization=self.prod_type)

        op = self.discover(connector)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        # Two projects are named "api": the first by ID gets the name, the second its path with namespace
        self.assertEqual(self.record(connector, "102").product.name, "api")
        self.assertEqual(self.record(connector, "104").product.name, "jane.doe/api")
        self.assertEqual(self.record(connector, "104").product.prod_type.name, "jane.doe")

        # Sync keeps the fallback name: the plain name is still taken
        op = self.sync(connector)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(Product.objects.get(pk=self.record(connector, "104").product_id).name, "jane.doe/api")

    def test_private_token_not_sent_on_redirect(self):
        connector = self.make_gitlab()
        moved = "https://gitlab-new.example.net/api/v4/user"
        fake = GitLabFake([{"url": f"{API}/user", "status": 302, "response": {}, "headers": {"Location": moved}}])

        op = self.run_operation(connector, OperationType.DISCOVER, fake)

        fake.assert_complete(self)
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, [f"Cross-host redirect to {moved} is refused."])
        self.assertEqual([c["url"] for _i, c in fake.made], [f"{API}/user"])
        self.assertFalse(connector.records.exists())

    def test_foreign_next_link_names_the_gitlab_host(self):
        # A self-managed instance reached by IP builds its Link headers from its external_url
        connector = self.make_gitlab(location="https://10.20.30.40")
        api = "https://10.20.30.40/api/v4"
        foreign = NEXT_URL.replace(LOCATION, "https://gitlab.corp.example")
        link = {"Link": f'<{foreign}>; rel="next"'}
        fake = GitLabFake([{"url": f"{api}/user", "response": self.user},
                           {"url": f"{api}/projects", "params": PROJECT_PARAMS, "response": self.page1,
                            "headers": link},
                           {"url": f"{api}/projects", "params": PROJECT_PARAMS, "response": self.page1,
                            "headers": link}])

        op = self.run_operation(connector, OperationType.DISCOVER, fake)

        fake.assert_complete(self)
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, [FOREIGN_LINK_ERROR])
        self.assertFalse(connector.records.exists())

    def test_rate_limit_and_unauthorized_fail_the_run_and_change_no_record(self):
        connector = self.make_gitlab()
        self.discover(connector)
        services.map_record(self.record(connector, "101"), product=self.asset_a)
        before = self.states(connector)
        retry = {"Retry-After": "60", "RateLimit-Limit": "2000", "RateLimit-Observed": "2001",
                 "RateLimit-Remaining": "0", "RateLimit-Reset": "1793664060"}
        table = [*self.listing()[:3], {"url": NEXT_URL, "status": 429, "text": "Retry later\n", "headers": retry}]

        op = self.discover(connector, GitLabFake(table))

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, ["Rate limit exceeded. Retry after 60."])
        self.assertEqual(self.states(connector), before)

        fake = GitLabFake([{"url": f"{API}/user", "status": 401, "response": load("error_unauthorized.json")}])
        op = self.sync(connector, fake)
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, ["Authentication failed (401)."])
        self.assertEqual(self.states(connector), before)

    def test_location_must_be_https(self):
        spec = get_spec("gitlab")
        self.assertEqual(spec.normalize_location(" https://gitlab.example.com/api/v4/ "), LOCATION)
        self.assertEqual(spec.normalize_location("https://example.com/gitlab/"), "https://example.com/gitlab")

        form = UpstreamConnectorForm(self.form_data(location="http://gitlab.example.com"), spec=spec, user=self.admin)
        self.assertFalse(form.is_valid())
        self.assertEqual(form.errors["location"], [HTTPS_REFUSED])
        form = UpstreamConnectorForm(self.form_data(location=f"{LOCATION}/api/v4"), spec=spec, user=self.admin)
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(form.cleaned_data["location"], LOCATION)

        # A stored http location is refused before any request carries the token
        connector = self.make_gitlab(location="http://gitlab.example.com")
        fake = GitLabFake([])
        op = self.run_operation(connector, OperationType.DISCOVER, fake)
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, [HTTPS_REFUSED])
        self.assertEqual((fake.made, fake.unexpected), ([], []))

    def test_location_with_credentials_query_or_backslash_is_refused(self):
        spec = get_spec("gitlab")
        generic = "Do not put credentials in the URL; use the Secret field."
        cases = {
            # location: (the form's error, the fetcher's error)
            "https://user@gitlab.example.com": (generic, USERINFO_REFUSED),
            "https://user:pass@gitlab.example.com": (generic, USERINFO_REFUSED),
            "https://@gitlab.example.com": (USERINFO_REFUSED, USERINFO_REFUSED),
            "https://:@gitlab.example.com/api/v4": (USERINFO_REFUSED, USERINFO_REFUSED),
            "https://gitlab.example.com?private_token=x": (QUERY_REFUSED, QUERY_REFUSED),
            "https://gitlab.example.com/?": (QUERY_REFUSED, QUERY_REFUSED),
            "https://gitlab.example.com#api": (QUERY_REFUSED, QUERY_REFUSED),
            "https://gitlab.example.com\\path": (BACKSLASH_REFUSED, BACKSLASH_REFUSED),
            "https://gitlab.example.com\\@evil.example": (generic, BACKSLASH_REFUSED),
        }
        for location, (form_error, fetch_error) in cases.items():
            with self.subTest(location):
                form = UpstreamConnectorForm(self.form_data(location=location), spec=spec, user=self.admin)
                self.assertFalse(form.is_valid())
                self.assertEqual(form.errors["location"], [form_error])

                # A stored location of that shape fails the run before any request carries the token
                connector = self.make_gitlab(location=location)
                fake = GitLabFake([])
                op = self.run_operation(connector, OperationType.DISCOVER, fake)
                self.assertEqual(op.status, OperationStatus.FAILED)
                self.assertEqual(op.errors, [fetch_error])
                self.assertEqual((fake.made, fake.unexpected), ([], []))

    def test_self_managed_private_host_needs_the_allowlist(self):
        self.ssrf_patcher.stop()  # the real egress check, with name resolution faked
        self.addCleanup(self.ssrf_patcher.start)
        private = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 443))]
        connector = self.make_gitlab()

        with patch("socket.getaddrinfo", return_value=private):
            fake = GitLabFake([])
            op = self.run_operation(connector, OperationType.DISCOVER, fake)
            self.assertEqual(op.status, OperationStatus.FAILED)
            self.assertTrue(op.errors[0].startswith("The location was refused: "), op.errors)
            self.assertEqual((fake.made, fake.unexpected), ([], []))

            with override_settings(PRO_CONNECTORS_ALLOWED_PRIVATE_HOSTS=["gitlab.example.com"]):
                op = self.discover(connector)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(len(self.states(connector)), 4)

    def form_data(self, **overrides):
        data = {"secret": TOKEN, "location": LOCATION, "label": "GitLab", "enabled": "on",
                "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM"}
        data.update(overrides)
        return {k: v for k, v in data.items() if v is not None}

    def test_tile_and_form_show_exclude_archived(self):
        connector = self.make_gitlab()
        self.client.force_login(self.admin)

        listing = self.client.get(reverse("pro_connectors_upstream"))
        new = self.client.get(reverse("pro_connectors_upstream_new", kwargs={"key": "gitlab"}))
        edit = self.client.get(reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id}))

        for page in (listing, new, edit):
            self.assertEqual(page.status_code, 200)
            self.assertNotContains(page, TOKEN)
        self.assertContains(listing, reverse("pro_connectors_upstream_new", kwargs={"key": "gitlab"}))
        self.assertContains(new, "Exclude Archived Projects")
        self.assertContains(new, 'name="exclude_archived"')
        self.assertContains(new, "https://gitlab.com")
        entry = next(s for s in catalog() if s.key == "gitlab")
        self.assertTrue(entry.available)
        self.assertEqual(entry.connector_type, "assets")
