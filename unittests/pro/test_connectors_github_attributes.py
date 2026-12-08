"""GitHub connectors store Pro's record attribute names, with OWNER kept as an alias (owner decision 2026-11-15)."""
from __future__ import annotations

import json
from contextlib import ExitStack
from datetime import time
from importlib import import_module
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlparse

from django.apps import apps as django_apps

from dojo.models import Finding, Product
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import OperationStatus, OperationType
from dojo.pro.connectors.models import UpstreamRecord
from dojo.pro.connectors.registry import get_spec
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_connectors_upstream import SECRET, SSRF_CHECK, ConnectorWorldMixin

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "scans" / "pro" / "github"
MIGRATION = import_module("dojo.pro.connectors.migrations.0009_github_pro_attribute_names")

USER_REPO = {"id": 401, "name": "my-tool", "full_name": "alice/my-tool", "description": "A tool",
             "html_url": "https://github.com/alice/my-tool", "visibility": "public", "archived": False,
             "owner": {"login": "alice", "id": 5001, "type": "User"}}
ORG_REPO = {"id": 201, "name": "service-x", "full_name": "corp-org/service-x", "description": "",
            "html_url": "https://github.com/corp-org/service-x", "visibility": "private", "archived": False,
            "owner": {"login": "corp-org", "id": 9001, "type": "Organization"}}
GHAS_REPO = {"id": 101, "name": "repo-1", "full_name": "test-org/repo-1",
             "html_url": "https://github.com/test-org/repo-1", "default_branch": "main", "visibility": "internal",
             "has_issues": True, "archived": False, "owner": {"login": "test-org", "id": 7001, "type": "Organization"}}


class FakeResponse:

    def __init__(self, data, status_code=200):
        self._data = data
        self.status_code = status_code
        self.headers = {}
        self.text = json.dumps(data)
        self.links = {}

    def json(self):
        return self._data


def refuse_connection(*args, **kwargs):
    msg = "a test opened a real network connection"
    raise AssertionError(msg)


class GitHubAttributeNamesTest(ConnectorWorldMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch(SSRF_CHECK))
        # Socket guard: only the faked transport below may answer a request
        stack.enter_context(patch("socket.socket.connect", side_effect=refuse_connection))
        stack.enter_context(patch("socket.create_connection", side_effect=refuse_connection))
        self.paths = []

    def _connector(self, key, **extra):
        data = {"label": f"{key} connector", "location": "https://api.github.com", "secret": SECRET,
                "minimum_severity": "Info", "enabled": True, "sync_interval_hours": 24, "sync_time": time(0, 15),
                "discovery_interval_hours": 24, "discovery_time": time(0, 0), **extra}
        return services.save_connector(get_spec(key), data, user=self.admin)

    def _transport(self, routes):
        def transport(_session, method, url, **kwargs):
            path = urlparse(url).path
            self.paths.append(path)
            if path in routes:
                return FakeResponse(routes[path])
            return FakeResponse({"message": f"unexpected {path}"}, status_code=500)
        return transport

    def _run(self, connector, operation, routes):
        with patch("requests.Session.request", autospec=True, side_effect=self._transport(routes)):
            op = services.request_operation(connector, operation, user=self.admin)
            return services.execute_operation(op.id)

    # Discovery ----------------------------------------------------------------------------------------------------

    def test_asset_discovery_stores_pro_keys_and_the_owner_alias(self):
        connector = self._connector("github", auto_map=False)
        routes = {"/user": {"login": "alice"}, "/user/repos": [USER_REPO, ORG_REPO],
                  "/orgs/corp-org": {"login": "corp-org", "name": "Corporate Engineering"}}

        op = self._run(connector, OperationType.DISCOVER, routes)

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        user_owned = connector.records.get(vendor_id="401")
        self.assertEqual({
            "ORGANIZATION_NAME": "", "OWNER_ID": "5001", "REPOSITORY_ID": "401", "USER_NAME": "alice",
            "REPO_URL": "https://github.com/alice/my-tool", "REPO_FULL_NAME": "alice/my-tool", "OWNER": "alice",
            "DESCRIPTION": "A tool", "OWNER_TYPE": "User", "VISIBILITY": "public", "ARCHIVED": False,
        }, user_owned.attributes)
        org_owned = connector.records.get(vendor_id="201")
        self.assertEqual({
            "ORGANIZATION_NAME": "corp-org", "OWNER_ID": "9001", "REPOSITORY_ID": "201", "USER_NAME": "corp-org",
            "REPO_URL": "https://github.com/corp-org/service-x", "REPO_FULL_NAME": "corp-org/service-x",
            "OWNER": "corp-org", "DESCRIPTION": "", "OWNER_TYPE": "Organization", "VISIBILITY": "private",
            "ARCHIVED": False,
        }, org_owned.attributes)
        # Every key Pro's catalog lists for the GitHub connector is stored
        self.assertLessEqual({"ORGANIZATION_NAME", "OWNER_ID", "REPOSITORY_ID", "USER_NAME", "REPO_URL",
                              "REPO_FULL_NAME"}, set(org_owned.attributes))

    def test_ghas_discovery_stores_pro_keys_and_the_owner_alias(self):
        connector = self._connector("github-security", organization="test-org", issue_labels="security",
                                    default_issue_severity="Medium")
        routes = {"/orgs/test-org": {"login": "test-org"}, "/orgs/test-org/repos": [GHAS_REPO]}

        op = self._run(connector, OperationType.DISCOVER, routes)

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        self.assertEqual({
            "REPO_NAME": "repo-1", "REPO_FULL_NAME": "test-org/repo-1", "REPO_URL": "https://github.com/test-org/repo-1",
            "OWNER": "test-org", "REPO_ID": "101", "DEFAULT_BRANCH": "main", "VISIBILITY": "internal",
            "ORGANIZATION": "test-org", "HAS_ISSUES": True,
        }, connector.records.get(vendor_id="101").attributes)

    # Readers ------------------------------------------------------------------------------------------------------

    def test_ghas_sync_calls_github_with_the_repo_full_name(self):
        connector = self._connector("github-security", organization="test-org", issue_labels="security",
                                    default_issue_severity="Medium")
        alerts = json.loads((FIXTURES_DIR / "code_scanning.json").read_text(encoding="utf-8"))
        routes = {"/orgs/test-org": {"login": "test-org"}, "/orgs/test-org/repos": [GHAS_REPO],
                  "/repos/test-org/repo-1/code-scanning/alerts": alerts}
        self.assertEqual(OperationStatus.SUCCESS, self._run(connector, OperationType.DISCOVER, routes).status)
        record = connector.records.get(vendor_id="101")
        services.map_record(record, product=self.asset_a)
        record.tests.exclude(subtype="code_scanning").update(enabled=False)
        self.paths.clear()

        op = self._run(connector, OperationType.SYNC, routes)

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        self.assertEqual(["/repos/test-org/repo-1/code-scanning/alerts"], self.paths)
        self.assertTrue(Finding.objects.filter(test=op.imports.get(subtype="code_scanning").test).exists())

    def test_asset_auto_map_still_names_assets_and_organizations(self):
        connector = self._connector("github", auto_map=True)
        same_name = {**USER_REPO, "id": 402, "name": "service-x", "full_name": "alice/service-x"}
        routes = {"/user": {"login": "alice"}, "/user/repos": [ORG_REPO, same_name],
                  "/orgs/corp-org": {"login": "corp-org", "name": "Corporate Engineering"}}

        op = self._run(connector, OperationType.DISCOVER, routes)

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        self.assertEqual("Corporate Engineering", Product.objects.get(name="service-x").prod_type.name)
        self.assertEqual("GitHub Connector", Product.objects.get(name="alice/service-x").prod_type.name)
        self.assertEqual(Product.objects.get(name="alice/service-x"), connector.records.get(vendor_id="402").product)

    # Data migration -----------------------------------------------------------------------------------------------

    def _stored_records(self):
        """GitHub and GHAS records as the previous discovery stored them, and a record of another connector."""
        github = self._connector("github", auto_map=False)
        ghas = self._connector("github-security", organization="test-org", issue_labels="security",
                               default_issue_severity="Medium")
        other_connector = self.make_connector()
        user_attrs = {"REPO_ID": "401", "FULL_NAME": "alice/my-tool", "DESCRIPTION": "A tool",
                      "HTML_URL": "https://github.com/alice/my-tool", "OWNER": "alice", "OWNER_TYPE": "User",
                      "VISIBILITY": "public", "ARCHIVED": False, "_lifecycle": "production"}
        org_attrs = {"REPO_ID": "201", "FULL_NAME": "corp-org/service-x", "DESCRIPTION": "",
                     "HTML_URL": "https://github.com/corp-org/service-x", "OWNER": "corp-org",
                     "OWNER_TYPE": "Organization", "VISIBILITY": "private", "ARCHIVED": False}
        ghas_attrs = {"REPO_ID": "101", "FULL_NAME": "test-org/repo-1", "HTML_URL": "https://github.com/test-org/repo-1",
                      "DEFAULT_BRANCH": "main", "VISIBILITY": "internal", "ORGANIZATION": "test-org",
                      "HAS_ISSUES": False}
        other_attrs = {"FULL_NAME": "not/github", "OWNER": "someone"}
        records = {
            "user": UpstreamRecord.objects.create(connector=github, vendor_id="401", vendor_name="my-tool",
                                                  attributes=user_attrs),
            "org": UpstreamRecord.objects.create(connector=github, vendor_id="201", vendor_name="service-x",
                                                 attributes=org_attrs),
            "ghas": UpstreamRecord.objects.create(connector=ghas, vendor_id="101", vendor_name="repo-1",
                                                  attributes=ghas_attrs),
            "other": UpstreamRecord.objects.create(connector=other_connector, vendor_id="x-1", vendor_name="x",
                                                   attributes=other_attrs),
        }
        originals = {key: dict(record.attributes) for key, record in records.items()}
        return records, originals

    @staticmethod
    def _attributes(records):
        return {key: UpstreamRecord.objects.get(pk=record.pk).attributes for key, record in records.items()}

    def test_migration_adds_pro_names_from_the_stored_values(self):
        records, originals = self._stored_records()

        MIGRATION.add_pro_attribute_names(django_apps, None)

        after = self._attributes(records)
        self.assertEqual({**originals["user"], "REPOSITORY_ID": "401", "REPO_FULL_NAME": "alice/my-tool",
                          "REPO_URL": "https://github.com/alice/my-tool", "USER_NAME": "alice",
                          "ORGANIZATION_NAME": ""}, after["user"])
        self.assertEqual({**originals["org"], "REPOSITORY_ID": "201", "REPO_FULL_NAME": "corp-org/service-x",
                          "REPO_URL": "https://github.com/corp-org/service-x", "USER_NAME": "corp-org",
                          "ORGANIZATION_NAME": "corp-org"}, after["org"])
        self.assertEqual({**originals["ghas"], "REPO_NAME": "repo-1", "REPO_FULL_NAME": "test-org/repo-1",
                          "REPO_URL": "https://github.com/test-org/repo-1", "OWNER": "test-org"}, after["ghas"])
        # OWNER_ID was never stored, so it is not invented; the next discovery fills it
        self.assertNotIn("OWNER_ID", after["user"])
        self.assertNotIn("OWNER_ID", after["org"])
        self.assertEqual(originals["other"], after["other"])

    def test_migration_is_idempotent_and_keeps_a_value_discovery_already_wrote(self):
        records, _originals = self._stored_records()
        UpstreamRecord.objects.filter(pk=records["org"].pk).update(
            attributes={**records["org"].attributes, "USER_NAME": "renamed-org"})

        MIGRATION.add_pro_attribute_names(django_apps, None)
        once = self._attributes(records)
        MIGRATION.add_pro_attribute_names(django_apps, None)

        self.assertEqual(once, self._attributes(records))
        self.assertEqual("renamed-org", once["org"]["USER_NAME"])

    def test_migration_backward_keeps_every_key_and_restores_the_legacy_keys(self):
        records, originals = self._stored_records()

        MIGRATION.add_pro_attribute_names(django_apps, None)
        forward = self._attributes(records)
        MIGRATION.restore_legacy_attribute_names(django_apps, None)
        # Every legacy key is back with its original value, and nothing is deleted
        self.assertEqual(forward, self._attributes(records))
        for key, original in originals.items():
            self.assertEqual(original, {k: v for k, v in self._attributes(records)[key].items() if k in original})
        MIGRATION.restore_legacy_attribute_names(django_apps, None)
        self.assertEqual(forward, self._attributes(records))

        # Records a later discovery rewrote with Pro's names get the legacy keys the 0008-era code reads
        rediscovered = {
            "ghas": {"REPO_NAME": "repo-1", "REPO_FULL_NAME": "test-org/repo-1", "OWNER": "test-org",
                     "REPO_URL": "https://github.com/test-org/repo-1", "REPO_ID": "101", "HAS_ISSUES": True},
            "user": {"REPOSITORY_ID": "401", "REPO_FULL_NAME": "alice/my-tool", "USER_NAME": "alice",
                     "REPO_URL": "https://github.com/alice/my-tool", "OWNER_ID": "5001", "OWNER_TYPE": "User",
                     "ORGANIZATION_NAME": ""},
        }
        for key, attributes in rediscovered.items():
            UpstreamRecord.objects.filter(pk=records[key].pk).update(attributes=attributes)
        MIGRATION.restore_legacy_attribute_names(django_apps, None)
        after = self._attributes(records)
        self.assertEqual({**rediscovered["ghas"], "FULL_NAME": "test-org/repo-1",
                          "HTML_URL": "https://github.com/test-org/repo-1"}, after["ghas"])
        self.assertEqual({**rediscovered["user"], "REPO_ID": "401", "FULL_NAME": "alice/my-tool",
                          "HTML_URL": "https://github.com/alice/my-tool", "OWNER": "alice"}, after["user"])

    def test_migration_rollback_keeps_a_pro_key_that_predates_it(self):
        records, originals = self._stored_records()
        # USER_NAME and REPO_FULL_NAME were already stored, with the same values as OWNER and FULL_NAME
        before = {**originals["org"], "USER_NAME": "corp-org", "REPO_FULL_NAME": "corp-org/service-x"}
        UpstreamRecord.objects.filter(pk=records["org"].pk).update(attributes=before)
        # A Pro key that differs from its legacy key: neither is overwritten
        differing = {**originals["user"], "USER_NAME": "alice-renamed"}
        UpstreamRecord.objects.filter(pk=records["user"].pk).update(attributes=differing)

        MIGRATION.add_pro_attribute_names(django_apps, None)
        MIGRATION.add_pro_attribute_names(django_apps, None)
        MIGRATION.restore_legacy_attribute_names(django_apps, None)

        after = UpstreamRecord.objects.get(pk=records["org"].pk).attributes
        self.assertEqual("corp-org", after["USER_NAME"])
        self.assertEqual("corp-org/service-x", after["REPO_FULL_NAME"])
        self.assertEqual(before, {key: value for key, value in after.items() if key in before})
        user_after = UpstreamRecord.objects.get(pk=records["user"].pk).attributes
        self.assertEqual(("alice", "alice-renamed"), (user_after["OWNER"], user_after["USER_NAME"]))
