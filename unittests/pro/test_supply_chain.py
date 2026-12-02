"""
Supply Chain Security (P7 7.6; spec: dojo/pro/guide/ai-sensei.md "Supply Chain Security").

The network is faked at its edges only: name resolution (``socket.getaddrinfo``, through ``fake_dns``) and the
transport (``requests.Session.request``, an expected-request table). Findings go through the real OSS importer.
"""
import gzip
import io
import json
import re
import zipfile
from unittest.mock import patch

import requests
from django.core.cache import cache
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, Engagement, Finding, Product, Product_Type, System_Settings, Test, Test_Type
from dojo.pro.attack_surface.models import Dependency, DependencyAsset
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.shell import services as shell_services
from dojo.pro.supply_chain import feed, licenses, matching, tasks
from dojo.pro.supply_chain.constants import OSV_BASE_URL, SCAN_TYPE
from dojo.pro.supply_chain.models import LicensePolicy, MaliciousPackage, MalwareFeedState, SupplyChainSettings
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.sensei_fakes import fake_dns
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_read_only_mcp import set_read_only_mode

WRITES = re.compile(r"\b(INSERT|UPDATE|DELETE)\b")
OSV_HOST = "osv-vulnerabilities.storage.googleapis.com"
PUBLIC_DNS = {OSV_HOST: "142.250.180.27"}


def osv(osv_id, ecosystem, name, *, versions=None, ranges=None, withdrawn=None, aliases=(), summary=None,
        modified="2026-11-01T00:00:00Z", details="Details."):
    affected = {"package": {"ecosystem": ecosystem, "name": name}}
    if versions is not None:
        affected["versions"] = list(versions)
    if ranges is not None:
        affected["ranges"] = list(ranges)
    record = {"schema_version": "1.6.0", "id": osv_id, "modified": modified, "published": "2026-10-01T00:00:00Z",
              "summary": summary or f"Malicious code in {name} ({ecosystem})", "details": details,
              "aliases": list(aliases), "affected": [affected]}
    if withdrawn:
        record["withdrawn"] = withdrawn
    return record


def everything(introduced="0"):
    return {"type": "ECOSYSTEM", "events": [{"introduced": introduced}]}


def zip_of(records, extra=()):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for record in records:
            archive.writestr(f"{record['id']}.json", json.dumps(record))
        for name, data in extra:
            archive.writestr(name, data)
    return buffer.getvalue()


def response(status=200, body=b"", headers=None):
    answer = requests.Response()
    answer.status_code = status
    answer.raw = io.BytesIO(body)
    answer.headers.update(headers or {})
    answer.url = "https://example.invalid/"
    return answer


class FeedTransport:

    """An expected-request table installed at ``requests.Session.request``; anything else is recorded, not raised."""

    def __init__(self, test, expected):
        self.test = test
        self.expected = list(expected)  # (method, url, {header: value or None for absent}, response)
        self.unexpected = []
        self.calls = []

    def request(self, session, method, url, *args, **kwargs):
        self.calls.append((method, url, dict(kwargs.get("headers") or {})))
        for index, (want_method, want_url, want_headers, answer) in enumerate(self.expected):
            if (want_method, want_url) == (method, url):
                headers = dict(kwargs.get("headers") or {})
                if all(headers.get(key) == value for key, value in want_headers.items()):
                    self.expected.pop(index)
                    return answer
        self.unexpected.append((method, url, kwargs.get("headers")))
        return response(599)

    def __enter__(self):
        transport = self

        def fake(session, method, url, *args, **kwargs):
            return transport.request(session, method, url, *args, **kwargs)

        self._patch = patch("requests.Session.request", autospec=True, side_effect=fake)
        self._dns = fake_dns(PUBLIC_DNS)
        self._dns.__enter__()
        self._patch.__enter__()
        return self

    def __exit__(self, *exc):
        self._patch.__exit__(*exc)
        self._dns.__exit__(*exc)

    def assert_complete(self):
        self.test.assertEqual([], self.unexpected, "requests outside the expected table")
        self.test.assertEqual([], self.expected, "expected requests that were never made")


def archive_url(ecosystem):
    return f"{OSV_BASE_URL}/{ecosystem}/all.zip"


def stored(ecosystem=None):
    rows = MaliciousPackage.objects.all() if ecosystem is None else MaliciousPackage.objects.filter(ecosystem=ecosystem)
    return {(row.ecosystem, row.osv_id, row.normalized_name) for row in rows}


class SupplyChainWorld(DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.create(username="sc-admin", is_superuser=True, is_staff=True)
        cls.viewer = Dojo_User.objects.create(username="sc-viewer")
        cls.outsider = Dojo_User.objects.create(username="sc-outsider")
        cls.org = Product_Type.objects.create(name="SC Org")
        cls.alpha = Product.objects.create(name="SC Alpha", prod_type=cls.org, description="a")
        cls.beta = Product.objects.create(name="SC Beta", prod_type=cls.org, description="b")
        cls.alpha.authorized_users.add(cls.viewer)
        cls.npm_type, _ = Test_Type.objects.get_or_create(name="NPM Audit Scan")
        cls.generic_type, _ = Test_Type.objects.get_or_create(name="SC Generic Scan")

    @classmethod
    def make_test(cls, product, test_type):
        engagement = Engagement.objects.create(name=f"Eng {product.name} {test_type.name}", product=product,
                                               target_start=timezone.now(), target_end=timezone.now())
        return Test.objects.create(engagement=engagement, test_type=test_type, scan_type=test_type.name,
                                   target_start=timezone.now(), target_end=timezone.now())

    @classmethod
    def make_finding(cls, test, component, version, *, file_path=None, active=True, title=None):
        finding = Finding(test=test, title=title or f"Vuln in {component}", severity="High", reporter=cls.admin,
                          active=active, verified=True, description="d", mitigation="m", impact="i",
                          component_name=component, component_version=version, file_path=file_path)
        finding.save_no_options()
        return finding

    def setUp(self):
        super().setUp()
        System_Settings.objects.update(read_only_mode=False)
        cache.clear()
        reset_l1_cache()

    @staticmethod
    def turn_on(ecosystems=None):
        settings = SupplyChainSettings.load()
        settings.enabled = True
        if ecosystems is not None:
            settings.ecosystems = ecosystems
        settings.save()
        return settings

    @staticmethod
    def synced(ecosystem, count=0):
        return MalwareFeedState.objects.create(ecosystem=ecosystem, last_synced_at=timezone.now(), record_count=count)

    @staticmethod
    def malicious(osv_id, ecosystem, name, *, versions=(), ranges=(), all_versions=False, aliases=(), summary="Bad"):
        return MaliciousPackage.objects.create(
            osv_id=osv_id, ecosystem=ecosystem, purl_type=ecosystem.lower(), package_name=name,
            normalized_name=matching.normalize(ecosystem, name), affected_versions=list(versions),
            affected_ranges=list(ranges), all_versions=all_versions, aliases=list(aliases), summary=summary)


# --------------------------------------------------------------------------------------------------
# Feed sync
# --------------------------------------------------------------------------------------------------

class FeedSyncTest(PinnedRulesListenerMixin, SupplyChainWorld):

    def sync(self, ecosystem, expected, **kwargs):
        with FeedTransport(self, expected) as transport:
            result = feed.sync_ecosystem(ecosystem, **kwargs)
        return result, transport

    def test_zip_archive_reads_only_malicious_members_through_the_ssrf_session(self):
        payload = zip_of([
            osv("MAL-2026-1", "npm", "Evil-Pkg", versions=["1.0.0", "1.0.1"], aliases=["GHSA-aaaa-bbbb-cccc"]),
            osv("MAL-2026-2", "npm", "@scope/stealer", ranges=[everything()]),
            osv("GHSA-xxxx-yyyy-zzzz", "npm", "lodash", ranges=[everything()]),
        ], extra=[("MAL-2026-3.json", b"{not json")])
        result, transport = self.sync("npm", [("GET", archive_url("npm"), {"If-None-Match": None}, response(
            200, payload, {"ETag": '"e1"', "Last-Modified": "Mon, 23 Nov 2026 00:48:48 GMT"}))])
        transport.assert_complete()
        self.assertTrue(result["ok"], result)
        self.assertEqual({("npm", "MAL-2026-1", "evil-pkg"), ("npm", "MAL-2026-2", "@scope/stealer")}, stored())
        evil = MaliciousPackage.objects.get(osv_id="MAL-2026-1")
        self.assertEqual(("Evil-Pkg", "npm", ["1.0.0", "1.0.1"], False, ["GHSA-aaaa-bbbb-cccc"]),
                         (evil.package_name, evil.purl_type, evil.affected_versions, evil.all_versions, evil.aliases))
        self.assertTrue(MaliciousPackage.objects.get(osv_id="MAL-2026-2").all_versions)
        state = MalwareFeedState.objects.get(ecosystem="npm")
        self.assertEqual(('"e1"', "Mon, 23 Nov 2026 00:48:48 GMT", 2, 1, ""),
                         (state.etag, state.last_modified, state.record_count, state.skipped, state.last_error))
        self.assertIsNotNone(state.last_synced_at)

    def test_gzip_and_plain_json_documents(self):
        gz = gzip.compress(json.dumps([osv("MAL-2026-10", "PyPI", "Django_REST.framework", ranges=[everything()]),
                                       osv("PYSEC-2026-1", "PyPI", "requests", ranges=[everything()])]).encode())
        result, _transport = self.sync("PyPI", [("GET", archive_url("PyPI"), {}, response(200, gz))])
        self.assertTrue(result["ok"], result)
        plain = json.dumps(osv("MAL-2026-11", "Go", "github.com/Evil/mod", versions=["v1.2.3"])).encode()
        result, _transport = self.sync("Go", [("GET", archive_url("Go"), {}, response(200, plain))])
        self.assertTrue(result["ok"], result)
        self.assertEqual({("PyPI", "MAL-2026-10", "django-rest-framework"), ("Go", "MAL-2026-11", "github.com/Evil/mod")},
                         stored())

    def test_not_modified_sends_the_conditional_headers_and_changes_nothing(self):
        self.malicious("MAL-2026-1", "npm", "evil", all_versions=True)
        MalwareFeedState.objects.create(ecosystem="npm", etag='"e1"', last_modified="Mon, 23 Nov 2026 00:48:48 GMT",
                                        record_count=1, last_error="old error")
        result, transport = self.sync("npm", [("GET", archive_url("npm"), {
            "If-None-Match": '"e1"', "If-Modified-Since": "Mon, 23 Nov 2026 00:48:48 GMT"}, response(304))])
        transport.assert_complete()
        self.assertEqual((True, True), (result["ok"], result["not_modified"]))
        self.assertEqual({("npm", "MAL-2026-1", "evil")}, stored())
        state = MalwareFeedState.objects.get(ecosystem="npm")
        self.assertEqual(('"e1"', 1, ""), (state.etag, state.record_count, state.last_error))
        self.assertIsNotNone(state.last_synced_at)

    def assert_failed_and_unchanged(self, result, ecosystem, text):
        self.assertFalse(result["ok"], result)
        self.assertIn(text, result["error"])
        self.assertEqual({(ecosystem, "MAL-2026-1", "evil")}, stored(ecosystem))
        state = MalwareFeedState.objects.get(ecosystem=ecosystem)
        self.assertIn(text, state.last_error)
        self.assertIsNone(state.last_synced_at)
        event = DiagnosticEvent.objects.filter(operation="supply_chain_sync").latest("id")
        self.assertEqual("failed", event.status)
        self.assertIn(ecosystem, event.summary)

    def test_caps_exceeded_write_nothing(self):
        new = zip_of([osv("MAL-2026-5", "npm", "other", ranges=[everything()])])
        cases = (
            ("download", {"MAX_DOWNLOAD_BYTES": 100}, new, "exceeds"),
            ("member", {"MAX_MEMBER_BYTES": 50}, new, "MAL-2026-5"),
            ("decompressed", {"MAX_DECOMPRESSED_BYTES": 50}, new, "decompress"),
            ("records", {"MAX_RECORDS": 1}, zip_of([osv("MAL-2026-5", "npm", "a", ranges=[everything()]),
                                                    osv("MAL-2026-6", "npm", "b", ranges=[everything()])]),
             "records"),
        )
        for label, caps, payload, text in cases:
            with self.subTest(cap=label):
                MaliciousPackage.objects.all().delete()
                MalwareFeedState.objects.all().delete()
                self.malicious("MAL-2026-1", "npm", "evil", all_versions=True)
                with patch.multiple(feed, **caps):
                    result, _transport = self.sync("npm", [("GET", archive_url("npm"), {}, response(200, payload))])
                self.assert_failed_and_unchanged(result, "npm", text)

    def test_deadline_passed_writes_nothing(self):
        self.malicious("MAL-2026-1", "npm", "evil", all_versions=True)
        payload = zip_of([osv("MAL-2026-5", "npm", "other", ranges=[everything()])])
        result, _transport = self.sync("npm", [("GET", archive_url("npm"), {}, response(200, payload))],
                                       deadline=timezone.now().timestamp() - 1)
        self.assert_failed_and_unchanged(result, "npm", "time")

    def test_malformed_feeds_write_nothing(self):
        cases = (
            ("not an archive", response(200, b"<html>maintenance</html>"), "format"),
            ("broken zip", response(200, b"PK\x03\x04garbage"), "zip"),
            ("http error", response(503, b""), "HTTP 503"),
            ("no malicious record", response(200, zip_of([osv("GHSA-1", "npm", "x", ranges=[everything()])])),
             "no MAL-"),
        )
        for label, answer, text in cases:
            with self.subTest(case=label):
                MaliciousPackage.objects.all().delete()
                MalwareFeedState.objects.all().delete()
                self.malicious("MAL-2026-1", "npm", "evil", all_versions=True)
                result, _transport = self.sync("npm", [("GET", archive_url("npm"), {}, answer)])
                self.assert_failed_and_unchanged(result, "npm", text)

    def test_private_address_is_refused_before_any_request(self):
        self.malicious("MAL-2026-1", "npm", "evil", all_versions=True)
        with patch("requests.Session.request", autospec=True) as transport, fake_dns({OSV_HOST: "10.0.0.7"}):
            result = feed.sync_ecosystem("npm")
        transport.assert_not_called()
        self.assert_failed_and_unchanged(result, "npm", "10.0.0.7")

    def test_withdrawn_and_vanished_records_are_deleted_and_changed_ones_updated(self):
        self.malicious("MAL-2026-1", "npm", "evil", all_versions=True, summary="Old summary")
        self.malicious("MAL-2026-2", "npm", "gone-withdrawn", all_versions=True)
        self.malicious("MAL-2026-3", "npm", "gone-vanished", all_versions=True)
        self.malicious("MAL-2026-9", "PyPI", "other-ecosystem", all_versions=True)
        kept_id = MaliciousPackage.objects.get(osv_id="MAL-2026-1").id
        payload = zip_of([osv("MAL-2026-1", "npm", "evil", ranges=[everything()], summary="New summary"),
                          osv("MAL-2026-2", "npm", "gone-withdrawn", ranges=[everything()],
                              withdrawn="2026-11-20T00:00:00Z")])
        result, _transport = self.sync("npm", [("GET", archive_url("npm"), {}, response(200, payload))])
        self.assertTrue(result["ok"], result)
        self.assertEqual({("npm", "MAL-2026-1", "evil"), ("PyPI", "MAL-2026-9", "other-ecosystem")}, stored())
        row = MaliciousPackage.objects.get(osv_id="MAL-2026-1")
        self.assertEqual((kept_id, "New summary"), (row.id, row.summary))
        self.assertEqual((0, 1, 2), (result["created"], result["updated"], result["deleted"]))

    def test_rerun_with_the_same_archive_changes_nothing(self):
        payload = zip_of([osv("MAL-2026-1", "npm", "evil", versions=["1.0.0"]),
                          osv("MAL-2026-2", "npm", "worse", ranges=[everything()])])
        first, _transport = self.sync("npm", [("GET", archive_url("npm"), {}, response(200, payload))])
        ids = dict(MaliciousPackage.objects.values_list("osv_id", "id"))
        second, _transport = self.sync("npm", [("GET", archive_url("npm"), {}, response(200, payload))])
        self.assertEqual((2, 0, 0), (first["created"], first["updated"], first["deleted"]))
        self.assertEqual((0, 0, 0), (second["created"], second["updated"], second["deleted"]))
        self.assertEqual(ids, dict(MaliciousPackage.objects.values_list("osv_id", "id")))

    def test_a_too_deeply_nested_member_is_skipped_and_counted(self):
        # json.loads raises RecursionError (not JSONDecodeError) on a document nested past the interpreter's limit.
        nested = b"[" * 100_000 + b"]" * 100_000
        payload = zip_of([osv("MAL-2026-1", "npm", "evil", ranges=[everything()])], extra=[("MAL-2026-2.json", nested)])
        result, _transport = self.sync("npm", [("GET", archive_url("npm"), {}, response(200, payload))])
        self.assertTrue(result["ok"], result)
        self.assertEqual(1, result["skipped"])
        self.assertEqual({("npm", "MAL-2026-1", "evil")}, stored())

    def test_a_too_deeply_nested_document_fails_the_ecosystem(self):
        self.malicious("MAL-2026-1", "npm", "evil", all_versions=True)
        nested = b"[" * 100_000 + b"]" * 100_000
        for label, body in (("json", nested), ("gzip", gzip.compress(nested))):
            with self.subTest(format=label):
                result, _transport = self.sync("npm", [("GET", archive_url("npm"), {}, response(200, body))])
                self.assert_failed_and_unchanged(result, "npm", "not valid JSON")

    def test_apply_reads_keys_and_hashes_only_in_bounded_chunks(self):
        payload = zip_of([osv(f"MAL-2026-{n}", "npm", f"pkg-{n}", ranges=[everything()], details="D" * 3000)
                          for n in range(30)])
        first, _transport = self.sync("npm", [("GET", archive_url("npm"), {}, response(200, payload))])
        before = {(row["osv_id"], row["id"], row["summary"], row["details"])
                  for row in MaliciousPackage.objects.values("osv_id", "id", "summary", "details")}
        changed = zip_of([osv(f"MAL-2026-{n}", "npm", f"pkg-{n}", ranges=[everything()], details="D" * 3000,
                              summary="Changed" if n == 7 else None) for n in range(30)])
        table = MaliciousPackage._meta.db_table
        with patch.object(feed, "APPLY_BATCH", 10), CaptureQueriesContext(connection) as ctx:
            second, _transport = self.sync("npm", [("GET", archive_url("npm"), {}, response(200, changed))])
        self.assertEqual((30, 0, 0), (first["created"], first["updated"], first["deleted"]))
        self.assertEqual((0, 1, 0), (second["created"], second["updated"], second["deleted"]))
        after = {(row["osv_id"], row["id"], row["summary"], row["details"])
                 for row in MaliciousPackage.objects.values("osv_id", "id", "summary", "details")}
        self.assertEqual({row for row in before if row[0] != "MAL-2026-7"},
                         {row for row in after if row[0] != "MAL-2026-7"})
        self.assertEqual("Changed", MaliciousPackage.objects.get(osv_id="MAL-2026-7").summary)
        reads = [q["sql"] for q in ctx.captured_queries if q["sql"].startswith("SELECT") and f'"{table}"' in q["sql"]]
        self.assertTrue(reads)
        for sql in reads:
            # Only the identity and the content hash of existing rows are read, never their content, and in chunks.
            self.assertNotIn(f'"{table}"."details"', sql)
            self.assertNotIn(f'"{table}"."summary"', sql)
            self.assertIn("LIMIT 10", sql)
        self.assertLessEqual(len(reads), 4)
        self.assertLessEqual(len(ctx.captured_queries), 16)

    def test_rows_stored_before_the_content_hash_are_compared_field_by_field_once(self):
        payload = zip_of([osv("MAL-2026-1", "npm", "evil", versions=["1.0.0"]),
                          osv("MAL-2026-2", "npm", "worse", ranges=[everything()])])
        self.sync("npm", [("GET", archive_url("npm"), {}, response(200, payload))])
        MaliciousPackage.objects.update(content_hash="")  # rows written before pro_supply_chain 0002
        same, _transport = self.sync("npm", [("GET", archive_url("npm"), {}, response(200, payload))])
        self.assertEqual((0, 0, 0), (same["created"], same["updated"], same["deleted"]))
        self.assertEqual({64}, {len(value) for value in MaliciousPackage.objects.values_list("content_hash", flat=True)})
        MaliciousPackage.objects.update(content_hash="")
        changed = zip_of([osv("MAL-2026-1", "npm", "evil", versions=["1.0.0"], summary="Changed"),
                          osv("MAL-2026-2", "npm", "worse", ranges=[everything()])])
        result, _transport = self.sync("npm", [("GET", archive_url("npm"), {}, response(200, changed))])
        self.assertEqual((0, 1, 0), (result["created"], result["updated"], result["deleted"]))
        self.assertEqual("Changed", MaliciousPackage.objects.get(osv_id="MAL-2026-1").summary)


class SyncTaskTest(SupplyChainWorld):

    def test_off_by_default_syncs_nothing(self):
        with patch("requests.Session.request", autospec=True) as transport, fake_dns(PUBLIC_DNS), \
                patch("dojo.pro.supply_chain.tasks.dojo_dispatch_task") as dispatch:
            tasks.sync_supply_chain_feed()
        transport.assert_not_called()
        dispatch.assert_not_called()
        self.assertFalse(MalwareFeedState.objects.exists())

    def test_read_only_mode_skips_the_sync(self):
        self.turn_on(["npm"])
        set_read_only_mode(enabled=True)
        with patch("requests.Session.request", autospec=True) as transport, fake_dns(PUBLIC_DNS), \
                patch("dojo.pro.supply_chain.tasks.dojo_dispatch_task") as dispatch:
            self.assertIsNone(tasks.sync_supply_chain_feed())
        transport.assert_not_called()
        dispatch.assert_not_called()
        self.assertTrue(DiagnosticEvent.objects.filter(status="skipped",
                                                       operation="dojo.pro.supply_chain.tasks.sync_supply_chain_feed")
                        .exists())

    def test_syncs_the_chosen_ecosystems_then_dispatches_the_evaluation(self):
        self.turn_on(["npm", "PyPI"])
        expected = [("GET", archive_url("npm"), {}, response(200, zip_of([osv("MAL-1", "npm", "a", versions=["1"])]))),
                    ("GET", archive_url("PyPI"), {}, response(200, zip_of([osv("MAL-2", "PyPI", "b",
                                                                               versions=["1"])])))]
        with FeedTransport(self, expected) as transport, \
                patch("dojo.pro.supply_chain.tasks.dojo_dispatch_task") as dispatch:
            outcome = tasks.sync_supply_chain_feed()
        transport.assert_complete()
        self.assertEqual({"npm": True, "PyPI": True}, {key: value["ok"] for key, value in outcome.items()})
        self.assertEqual([((tasks.evaluate_supply_chain,), {"user_id": None, "force_async": True})],
                         [(c.args, c.kwargs) for c in dispatch.call_args_list])

    def test_evaluation_fans_out_in_batches_with_force_async(self):
        self.turn_on()
        test_type = self.npm_type
        products = [Product.objects.create(name=f"SC Batch {index:02d}", prod_type=self.org, description="x")
                    for index in range(27)]
        for product in products:
            self.make_finding(self.make_test(product, test_type), "left-pad", "1.0.0")
        with patch("dojo.pro.supply_chain.tasks.dojo_dispatch_task") as dispatch:
            self.assertEqual(27, tasks.evaluate_supply_chain(user_id=self.admin.id))
        ids = sorted(product.id for product in products)
        self.assertEqual([((tasks.evaluate_supply_chain_assets, ids[:25], self.admin.id), {"force_async": True}),
                          ((tasks.evaluate_supply_chain_assets, ids[25:], self.admin.id), {"force_async": True})],
                         [(c.args, c.kwargs) for c in dispatch.call_args_list])

    def test_evaluation_does_nothing_while_off(self):
        self.make_finding(self.make_test(self.alpha, self.npm_type), "left-pad", "1.0.0")
        with patch("dojo.pro.supply_chain.tasks.dojo_dispatch_task") as dispatch:
            self.assertEqual(0, tasks.evaluate_supply_chain())
        dispatch.assert_not_called()


# --------------------------------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------------------------------

class MatchingTest(SupplyChainWorld):

    def row(self, ecosystem="npm", *, versions=(), ranges=(), all_versions=False):
        return MaliciousPackage(osv_id="MAL-X", ecosystem=ecosystem, package_name="x", normalized_name="x",
                                affected_versions=list(versions), affected_ranges=list(ranges),
                                all_versions=all_versions)

    def test_names_are_compared_the_way_each_registry_compares_them(self):
        cases = (
            ("PyPI", "Django_REST.framework", "django-rest-framework"),
            ("PyPI", "zope..Interface__x", "zope-interface-x"),
            ("npm", "@Scope/Left-Pad", "@scope/left-pad"),
            ("crates.io", "Serde_JSON", "serde-json"),
            ("NuGet", "Newtonsoft.Json", "newtonsoft.json"),
            ("RubyGems", "Rails", "rails"),
            ("Packagist", "Symfony/Console", "symfony/console"),
            ("Go", "github.com/Sirupsen/logrus", "github.com/Sirupsen/logrus"),
            ("Maven", "org.Apache:Commons", "org.Apache:Commons"),
        )
        for ecosystem, name, expected in cases:
            with self.subTest(ecosystem=ecosystem, name=name):
                self.assertEqual(expected, matching.normalize(ecosystem, name))

    def test_listed_versions_and_ranges(self):
        semver = {"type": "SEMVER", "events": [{"introduced": "1.2.0"}, {"fixed": "1.4.0"}]}
        last = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "2.0.0"}]}
        pep = {"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "1.0.post2"}]}
        cases = (
            (self.row(versions=["1.0.0"]), "1.0.0", True),
            (self.row(versions=["1.0.0"]), "1.0.1", False),
            (self.row("PyPI", versions=["1.0"]), "1.0.0", True),  # PEP 440: 1.0 == 1.0.0
            (self.row(ranges=[semver]), "1.3.9", True),
            (self.row(ranges=[semver]), "v1.2.0", True),
            (self.row(ranges=[semver]), "1.4.0", False),
            (self.row(ranges=[semver]), "1.1.9", False),
            (self.row(ranges=[semver]), "1.4.0-rc.1", True),  # a pre-release of the fix is still before it
            (self.row(ranges=[last]), "2.0.0", True),
            (self.row(ranges=[last]), "2.0.1", False),
            (self.row("PyPI", ranges=[pep]), "1.0.post1", True),
            (self.row("PyPI", ranges=[pep]), "1.0.post2", False),
            (self.row(ranges=[semver]), "latest-build", True),  # cannot be compared: affected (Pro's rule)
            (self.row(ranges=[{"type": "GIT", "repo": "https://example.com/r", "events": [{"introduced": "abc"}]}]),
             "1.0.0", True),
            (self.row(all_versions=True), "9.9.9", True),
        )
        for row, version, expected in cases:
            with self.subTest(ranges=row.affected_ranges, versions=row.affected_versions, version=version):
                self.assertEqual(expected, matching.record_affects(row, version))

    def test_a_component_without_a_version_matches_only_a_record_for_every_version(self):
        self.assertTrue(matching.record_affects(self.row(all_versions=True), ""))
        self.assertFalse(matching.record_affects(self.row(versions=["1.0.0"]), ""))
        self.assertFalse(matching.record_affects(
            self.row(ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]), ""))

    def test_ecosystem_from_the_scan_type_or_the_manifest(self):
        cases = (
            ("NPM Audit Scan", None, "npm"),
            ("pip-audit Scan", "", "PyPI"),
            ("Govulncheck Scanner", None, "Go"),
            ("Trivy Scan", "app/package-lock.json", "npm"),
            ("Trivy Scan", "/src/requirements-dev.txt", "PyPI"),
            ("Trivy Scan", "services/api/go.sum", "Go"),
            ("Dependency Check Scan", "pom.xml", "Maven"),
            ("Trivy Scan", "Cargo.lock", "crates.io"),
            ("Trivy Scan", "x/my.gemspec", "RubyGems"),
            ("Trivy Scan", "Web/Web.csproj", "NuGet"),
            ("Trivy Scan", "composer.lock", "Packagist"),
            ("Trivy Scan", "src/main.py", None),
            ("Trivy Scan", None, None),
        )
        for scan_type, file_path, expected in cases:
            with self.subTest(scan_type=scan_type, file_path=file_path):
                self.assertEqual(expected, matching.component_ecosystem(scan_type, file_path))

    def test_components_of_an_asset(self):
        npm_test = self.make_test(self.alpha, self.npm_type)
        generic_test = self.make_test(self.alpha, self.generic_type)
        self.make_finding(npm_test, "Left_Pad", "1.3.0")
        self.make_finding(npm_test, "left_pad", "1.3.0", title="Second finding")  # the same component
        self.make_finding(npm_test, "closed-one", "1.0.0", active=False)
        self.make_finding(generic_test, "requests", "2.0.0", file_path="requirements.txt")
        self.make_finding(generic_test, "mystery", "1.0")  # no ecosystem: not checked
        self.make_finding(generic_test, "mystery2", "")  # no ecosystem: not checked
        own = self.make_test(self.alpha, Test_Type.objects.get_or_create(name=SCAN_TYPE)[0])
        self.make_finding(own, "evil", "1.0.0", title="Malicious Package: pkg:npm/evil@1.0.0")
        record = Dependency.objects.create(organization=self.org, purl_type="maven", namespace="org.example",
                                           name="lib", version="2.0")
        DependencyAsset.objects.create(dependency=record, product=self.alpha)
        Dependency.objects.create(organization=self.org, purl_type="npm", name="beta-only", version="1")
        components, not_checked = matching.components_of(self.alpha.id)
        self.assertEqual({("npm", "left_pad", "1.3.0"), ("PyPI", "requests", "2.0.0"),
                          ("Maven", "org.example:lib", "2.0")},
                         {(c.ecosystem, c.name.lower(), c.version) for c in components})
        self.assertEqual(2, not_checked)

    def test_matches_need_the_ecosystem_the_name_and_the_version(self):
        self.malicious("MAL-1", "npm", "requests", all_versions=True)
        self.malicious("MAL-2", "PyPI", "Evil_Pkg", versions=["1.0.0"])
        components = {matching.Component("PyPI", "requests", "2.0.0"),  # npm's record never matches PyPI
                      matching.Component("PyPI", "evil-pkg", "1.0.0"),
                      matching.Component("PyPI", "evil.pkg", "2.0.0"),  # another version
                      matching.Component("PyPI", "EVIL_PKG", ""),  # no version, record names versions
                      matching.Component("npm", "Requests", "")}  # no version, record covers every version
        found = matching.find_matches(components)
        self.assertEqual({("PyPI", "evil-pkg", "1.0.0"): ["MAL-2"], ("npm", "Requests", ""): ["MAL-1"]},
                         {(c.ecosystem, c.name, c.version): [row.osv_id for row in rows]
                          for c, rows in found.items()})


# --------------------------------------------------------------------------------------------------
# Findings through the importer
# --------------------------------------------------------------------------------------------------

class FindingsTest(PinnedRulesListenerMixin, SupplyChainWorld):

    def setUp(self):
        super().setUp()
        self.turn_on()
        self.npm_test = self.make_test(self.alpha, self.npm_type)
        self.component = self.make_finding(self.npm_test, "evil-pkg", "1.0.0")
        self.make_finding(self.npm_test, "left-pad", "1.3.0")
        self.malicious("MAL-2026-1", "npm", "Evil-Pkg", versions=["1.0.0"], aliases=["GHSA-aaaa-bbbb-cccc"],
                       summary="Malicious code in evil-pkg (npm)")

    @staticmethod
    def supply_chain_findings(product):
        return Finding.objects.filter(test__engagement__product=product, test__test_type__name=SCAN_TYPE)

    def test_import_raises_one_critical_finding_with_the_record(self):
        result = tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id)
        finding = self.supply_chain_findings(self.alpha).get()
        self.assertEqual(("Malicious Package: pkg:npm/evil-pkg@1.0.0", "Critical", True, "evil-pkg", "1.0.0",
                          "supply-chain:malicious:npm:evil-pkg@1.0.0"),
                         (finding.title, finding.severity, finding.active, finding.component_name,
                          finding.component_version, finding.unique_id_from_tool))
        self.assertIn("MAL-2026-1", finding.description)
        self.assertIn("Malicious code in evil-pkg (npm)", finding.description)
        self.assertIn("https://osv.dev/vulnerability/MAL-2026-1", finding.description)
        self.assertEqual({"MAL-2026-1", "GHSA-aaaa-bbbb-cccc"},
                         {ref.vulnerability.vulnerability_id for ref in finding.vulnerability_references.all()})
        self.assertEqual((SCAN_TYPE, SCAN_TYPE, self.admin), (finding.test.engagement.name, finding.test.title,
                                                              finding.reporter))
        self.assertEqual({self.alpha.id: {"new": 1, "closed": 0, "untouched": 0}}, result)
        self.assertFalse(self.supply_chain_findings(self.beta).exists())

    def test_rerun_creates_no_duplicate(self):
        tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id)
        first = self.supply_chain_findings(self.alpha).get()
        result = tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id)
        self.assertEqual({self.alpha.id: {"new": 0, "closed": 0, "untouched": 1}}, result)
        self.assertEqual([first.id], list(self.supply_chain_findings(self.alpha).values_list("id", flat=True)))
        self.assertEqual(1, Engagement.objects.filter(product=self.alpha, name=SCAN_TYPE).count())

    def test_a_changed_record_keeps_the_same_finding(self):
        tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id)
        first = self.supply_chain_findings(self.alpha).get()
        self.malicious("MAL-2026-7", "npm", "evil-pkg", all_versions=True, summary="A second report")
        tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id)
        self.assertEqual([(first.id, True)], list(self.supply_chain_findings(self.alpha).values_list("id", "active")))

    def test_a_respelled_component_keeps_the_same_finding(self):
        # PyPI compares names by PEP 503: Evil_Lib is evil.lib. The title changes with the spelling (beyond case, so the
        # importer's legacy title match would close the finding and open another), the unique_id_from_tool does not, and
        # the importers match on it (no OSS deduplication setting involved).
        pip_test = self.make_test(self.alpha, Test_Type.objects.get_or_create(name="pip-audit Scan")[0])
        component = self.make_finding(pip_test, "Evil_Lib", "2.0")
        self.malicious("MAL-2026-3", "PyPI", "evil-lib", all_versions=True)
        tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id)
        first = self.supply_chain_findings(self.alpha).get(component_name="Evil_Lib")
        Finding.objects.filter(id=component.id).update(component_name="evil.lib")
        result = tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id)
        self.assertEqual({self.alpha.id: {"new": 0, "closed": 0, "untouched": 2}}, result)
        self.assertEqual([(first.id, True)], list(self.supply_chain_findings(self.alpha)
                                                  .filter(unique_id_from_tool__startswith="supply-chain:malicious:PyPI:")
                                                  .values_list("id", "active")))

    def test_reimport_closes_the_finding_when_the_component_is_upgraded(self):
        tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id)
        finding = self.supply_chain_findings(self.alpha).get()
        Finding.objects.filter(id=self.component.id).update(component_version="1.0.2")
        result = tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id)
        finding.refresh_from_db()
        self.assertEqual((False, True), (finding.active, finding.is_mitigated))
        self.assertEqual({self.alpha.id: {"new": 0, "closed": 1, "untouched": 0}}, result)

    def test_reimport_closes_the_finding_when_the_record_is_withdrawn(self):
        tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id)
        finding = self.supply_chain_findings(self.alpha).get()
        MaliciousPackage.objects.all().delete()
        tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id)
        finding.refresh_from_db()
        self.assertEqual((False, True), (finding.active, finding.is_mitigated))

    def test_nothing_to_report_creates_no_engagement(self):
        MaliciousPackage.objects.all().delete()
        self.assertEqual({self.alpha.id: None}, tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id))
        self.assertFalse(Engagement.objects.filter(product=self.alpha, name=SCAN_TYPE).exists())

    def test_the_oldest_supply_chain_engagement_is_used(self):
        now = timezone.now()
        older = Engagement.objects.create(name=SCAN_TYPE, product=self.alpha, target_start=now, target_end=now)
        Engagement.objects.create(name=SCAN_TYPE, product=self.alpha, target_start=now, target_end=now)
        tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id)
        self.assertEqual(older.id, self.supply_chain_findings(self.alpha).get().test.engagement_id)

    def test_engagement_creation_is_serialised_per_asset(self):
        """
        Two concurrent evaluations of one asset serialise on a per-asset transaction lock taken before the
        engagement is looked for, so the first-time get-or-create makes one engagement and one test. (Two live
        transactions would need a TransactionTestCase, whose flush would empty the shared --keepdb test database;
        this asserts the lock order instead, as test_hierarchy does.)
        """
        with CaptureQueriesContext(connection) as ctx:
            tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id)
        statements = [q["sql"] for q in ctx.captured_queries]
        lock = next((i for i, sql in enumerate(statements) if "pg_advisory_xact_lock" in sql), None)
        self.assertIsNotNone(lock, "no per-asset lock is taken")
        first_engagement_read = next(i for i, sql in enumerate(statements)
                                     if sql.startswith("SELECT") and 'FROM "dojo_engagement"' in sql)
        self.assertLess(lock, first_engagement_read)
        self.assertEqual(1, Engagement.objects.filter(product=self.alpha, name=SCAN_TYPE).count())

    def test_off_raises_nothing(self):
        SupplyChainSettings.objects.update(enabled=False)
        self.assertEqual({}, tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id))
        self.assertFalse(self.supply_chain_findings(self.alpha).exists())

    def test_read_only_mode_skips_the_evaluation(self):
        set_read_only_mode(enabled=True)
        self.assertIsNone(tasks.evaluate_supply_chain_assets([self.alpha.id], self.admin.id))
        self.assertFalse(self.supply_chain_findings(self.alpha).exists())


# --------------------------------------------------------------------------------------------------
# Licence policy
# --------------------------------------------------------------------------------------------------

class LicenseTest(SupplyChainWorld):

    def test_expressions(self):
        policy = LicensePolicy(name="P", denied_licenses=["AGPL-*", "SSPL-1.0"], review_licenses=["GPL-*"],
                               flag_unknown=True)
        cases = (
            ("MIT", "allowed"),
            ("mit", "allowed"),
            ("AGPL-3.0-only", "denied"),
            ("AGPL-3.0", "denied"),  # deprecated id, current form AGPL-3.0-only
            ("GPL-2.0+", "review"),
            ("MIT OR GPL-3.0-only", "allowed"),
            ("MIT AND GPL-3.0-only", "review"),
            ("(MIT OR AGPL-3.0-only) AND SSPL-1.0", "denied"),
            ("GPL-2.0-only WITH Classpath-exception-2.0", "review"),
            ("Apache-2.0 AND (MIT OR BSD-3-Clause)", "allowed"),
            ("", "review"),
            ("NOASSERTION", "review"),
            ("MIT AND (", "review"),
        )
        for expression, expected in cases:
            with self.subTest(expression=expression):
                verdict, reasons = licenses.evaluate(policy, expression)
                self.assertEqual(expected, verdict)
                self.assertEqual(expected != "allowed", bool(reasons))

    def test_deprecated_identifiers_match_their_current_form(self):
        policy = LicensePolicy(name="P", denied_licenses=["GPL-3.0-only"], review_licenses=["lgpl-2.1-or-later"])
        self.assertEqual("denied", licenses.evaluate(policy, "GPL-3.0")[0])
        self.assertEqual("review", licenses.evaluate(policy, "LGPL-2.1+")[0])
        self.assertEqual("allowed", licenses.evaluate(policy, "GPL-3.0-or-later")[0])

    def test_allowed_list_and_unknown_switch(self):
        policy = LicensePolicy(name="P", allowed_licenses=["MIT", "Apache-2.0"], flag_unknown=False)
        self.assertEqual("allowed", licenses.evaluate(policy, "MIT")[0])
        self.assertEqual("review", licenses.evaluate(policy, "BSD-3-Clause")[0])
        self.assertEqual("allowed", licenses.evaluate(policy, "NOASSERTION")[0])

    def test_an_asset_policy_replaces_the_default_and_a_disabled_one_opts_out(self):
        default = LicensePolicy.objects.create(name="Default")
        self.assertEqual(default, licenses.policy_for(self.alpha))
        self.assertEqual(default, licenses.policy_for(None))
        own = LicensePolicy.objects.create(name="Alpha", product=self.alpha)
        self.assertEqual(own, licenses.policy_for(self.alpha))
        self.assertEqual(default, licenses.policy_for(self.beta))
        LicensePolicy.objects.filter(id=own.id).update(enabled=False)
        self.assertIsNone(licenses.policy_for(self.alpha))
        LicensePolicy.objects.filter(id=default.id).update(enabled=False)
        self.assertIsNone(licenses.policy_for(self.beta))


# --------------------------------------------------------------------------------------------------
# REST API
# --------------------------------------------------------------------------------------------------

EVALUATE = "/api/v2/supply_chain_evaluate/"


class EvaluateApiTest(PinnedRulesListenerMixin, SupplyChainWorld):

    def setUp(self):
        super().setUp()
        self.turn_on()
        self.synced("npm")
        self.synced("PyPI")
        self.malicious("MAL-2026-1", "npm", "evil-pkg", versions=["1.0.0"], aliases=["GHSA-aaaa"], summary="Evil")
        self.client_for = {}

    def api(self, user):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Token {Token.objects.get_or_create(user=user)[0].key}")
        return client

    def post(self, user, body):
        return self.api(user).post(EVALUATE, body, format="json")

    def test_authentication_is_required_and_a_token_works(self):
        self.assertEqual(401, APIClient().post(EVALUATE, {"components": []}, format="json").status_code)
        bad = APIClient()
        bad.credentials(HTTP_AUTHORIZATION="Token not-a-token")
        self.assertEqual(401, bad.post(EVALUATE, {"components": [{"purl": "pkg:npm/a@1"}]}, format="json")
                         .status_code)
        response = self.post(self.viewer, {"components": [{"purl": "pkg:npm/left-pad@1.3.0"}]})
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual(405, self.api(self.viewer).get(EVALUATE).status_code)

    def test_decisions_come_from_the_local_tables_without_outbound_http(self):
        LicensePolicy.objects.create(name="Default", denied_licenses=["AGPL-*"], review_licenses=["GPL-*"])
        body = {"components": [
            {"purl": "pkg:npm/Evil-Pkg@1.0.0"},
            {"purl": "pkg:npm/evil-pkg@1.0.1", "license_expression": "MIT"},
            {"purl": "pkg:npm/left-pad@1.3.0", "license_expression": "AGPL-3.0-only"},
            {"purl": "pkg:pypi/requests@2.0.0", "license_expression": "GPL-3.0-only"},
            {"purl": "pkg:cargo/serde@1.0.0"},
            {"purl": "pkg:generic/thing@1.0"},
        ]}
        with patch("requests.Session.request", autospec=True) as transport, \
                patch("socket.getaddrinfo") as resolver:
            response = self.post(self.viewer, body)
        transport.assert_not_called()
        resolver.assert_not_called()
        self.assertEqual(200, response.status_code, response.content)
        results = response.json()["results"]
        self.assertEqual([("pkg:npm/Evil-Pkg@1.0.0", "block", "synced"), ("pkg:npm/evil-pkg@1.0.1", "allow", "synced"),
                          ("pkg:npm/left-pad@1.3.0", "block", "synced"), ("pkg:pypi/requests@2.0.0", "warn", "synced"),
                          ("pkg:cargo/serde@1.0.0", "warn", "not_synced"),
                          ("pkg:generic/thing@1.0", "warn", "unsupported")],
                         [(r["purl"], r["decision"], r["malware_feed"]) for r in results])
        self.assertEqual([{"osv_id": "MAL-2026-1", "summary": "Evil", "aliases": ["GHSA-aaaa"]}], results[0]["malware"])
        self.assertIsNone(results[0]["license"])
        self.assertEqual("allowed", results[1]["license"]["verdict"])
        self.assertEqual(("denied", "AGPL-3.0-only"), (results[2]["license"]["verdict"],
                                                       results[2]["license"]["expression"]))
        self.assertEqual(("off", []), (results[0]["analysis"], results[0]["alerts"]))
        self.assertEqual(LicensePolicy.objects.get().id, response.json()["policy"])

    def test_product_resolves_among_the_assets_the_caller_can_view(self):
        LicensePolicy.objects.create(name="Default")
        beta_policy = LicensePolicy.objects.create(name="Beta", product=self.beta, denied_licenses=["MIT"])
        own = LicensePolicy.objects.create(name="Alpha", product=self.alpha, denied_licenses=["MIT"])
        body = {"components": [{"purl": "pkg:npm/a@1", "license_expression": "MIT"}]}
        for product in (self.beta.id, 999999):
            with self.subTest(product=product):
                response = self.post(self.viewer, {**body, "product": product})
                self.assertEqual(400, response.status_code)
                self.assertEqual([f'Invalid pk "{product}" - object does not exist.'],
                                 response.json()["product"])
        response = self.post(self.viewer, {**body, "product": self.alpha.id})
        self.assertEqual((own.id, "block"), (response.json()["policy"], response.json()["results"][0]["decision"]))
        response = self.post(self.admin, {**body, "product": self.beta.id})
        self.assertEqual(beta_policy.id, response.json()["policy"])

    def test_bounds(self):
        cases = (
            {"components": []},
            {"components": [{"purl": "pkg:npm/a@1"}] * 501},
            {"components": [{"purl": "pkg:npm/" + "a" * 2050}]},
            {"components": [{"purl": "not-a-purl"}]},
            {"components": [{"license_expression": "MIT"}]},
            {"components": "pkg:npm/a@1"},
        )
        for body in cases:
            with self.subTest(body=str(body)[:60]):
                self.assertEqual(400, self.post(self.viewer, body).status_code)
        self.assertEqual(200, self.post(self.viewer, {"components": [{"purl": "pkg:npm/a@1"}] * 500}).status_code)

    def test_disabled_answers_403(self):
        SupplyChainSettings.objects.update(enabled=False)
        response = self.post(self.viewer, {"components": [{"purl": "pkg:npm/a@1"}]})
        self.assertEqual(403, response.status_code)
        self.assertEqual("Supply Chain Security is not enabled.", response.json()["detail"])
        with override_settings(V3_FEATURE_LOCATIONS=False):
            SupplyChainSettings.objects.update(enabled=True)
            self.assertEqual(403, self.post(self.viewer, {"components": [{"purl": "pkg:npm/a@1"}]}).status_code)

    def test_writes_nothing_and_query_count_does_not_grow_with_components(self):
        LicensePolicy.objects.create(name="Default", denied_licenses=["AGPL-*"])
        client = self.api(self.viewer)
        client.post(EVALUATE, {"components": [{"purl": "pkg:npm/a@1"}]}, format="json")

        def run(count):
            body = {"product": self.alpha.id,
                    "components": [{"purl": f"pkg:npm/p{index}@1.0.{index}", "license_expression": "MIT"}
                                   for index in range(count)]}
            with CaptureQueriesContext(connection) as queries:
                response = client.post(EVALUATE, body, format="json")
            self.assertEqual(200, response.status_code)
            return queries

        small, large = run(3), run(300)
        self.assertEqual(len(small.captured_queries), len(large.captured_queries))
        self.assertEqual([], [q["sql"][:80] for q in large.captured_queries if WRITES.search(q["sql"])])

    def test_records_and_feed_state_are_readable_by_signed_in_users(self):
        client = self.api(self.viewer)
        response = client.get("/api/v2/supply_chain_malicious_packages/", {"ecosystem": "npm", "package": "Evil-Pkg"})
        self.assertEqual(200, response.status_code, response.content)
        body = response.json()
        self.assertEqual((1, "MAL-2026-1", "https://osv.dev/vulnerability/MAL-2026-1"),
                         (body["count"], body["results"][0]["osv_id"], body["results"][0]["source_url"]))
        self.assertEqual(0, client.get("/api/v2/supply_chain_malicious_packages/", {"ecosystem": "PyPI"})
                         .json()["count"])
        row = MaliciousPackage.objects.get()
        self.assertEqual("evil-pkg", client.get(f"/api/v2/supply_chain_malicious_packages/{row.id}/")
                         .json()["package_name"])
        feeds = client.get("/api/v2/supply_chain_malware_feed/").json()
        self.assertEqual(["PyPI", "npm"], sorted(item["ecosystem"] for item in feeds["results"]))
        self.assertEqual("npm", client.get("/api/v2/supply_chain_malware_feed/npm/").json()["ecosystem"])
        self.assertEqual(404, client.get("/api/v2/supply_chain_malware_feed/Nope/").status_code)
        self.assertEqual(401, APIClient().get("/api/v2/supply_chain_malware_feed/").status_code)


POLICIES = "/api/v2/supply_chain_license_policies/"


class LicensePolicyApiTest(SupplyChainWorld):

    def setUp(self):
        super().setUp()
        self.turn_on()
        self.editor = self.viewer  # an authorized user of Alpha: with RBAC off, OSS grants edit with view
        self.default = LicensePolicy.objects.create(name="Default")
        self.beta_policy = LicensePolicy.objects.create(name="Beta", product=self.beta)

    def api(self, user):
        client = APIClient()
        client.force_authenticate(user)
        return client

    def test_list_shows_the_default_and_viewable_assets_policies(self):
        names = [row["name"] for row in self.api(self.outsider).get(POLICIES).json()["results"]]
        self.assertEqual(["Default"], names)
        self.assertEqual(["Beta", "Default"], sorted(row["name"] for row in self.api(self.admin).get(POLICIES)
                                                     .json()["results"]))
        self.assertEqual(404, self.api(self.outsider).get(f"{POLICIES}{self.beta_policy.id}/").status_code)

    def test_who_changes_what(self):
        body = {"name": "Alpha", "product": self.alpha.id, "denied_licenses": ["AGPL-*"]}
        self.assertEqual(400, self.api(self.outsider).post(POLICIES, body, format="json").status_code)
        response = self.api(self.editor).post(POLICIES, body, format="json")
        self.assertEqual(201, response.status_code, response.content)
        alpha = LicensePolicy.objects.get(name="Alpha")
        self.assertEqual((self.editor.id, ["AGPL-*"]), (alpha.created_by_id, alpha.denied_licenses))
        self.assertEqual(403, self.api(self.editor).patch(f"{POLICIES}{self.default.id}/", {"name": "x"},
                                                          format="json").status_code)
        self.assertEqual(403, self.api(self.editor).post(POLICIES, {"name": "Default 2"}, format="json").status_code)
        response = self.api(self.editor).post(POLICIES, {"name": "B", "product": self.beta.id}, format="json")
        self.assertEqual(400, response.status_code)
        self.assertEqual(200, self.api(self.admin).patch(f"{POLICIES}{self.default.id}/", {"review_licenses": ["GPL-*"]},
                                                         format="json").status_code)
        response = self.api(self.admin).post(POLICIES, {"name": "Second default"}, format="json")
        self.assertEqual(400, response.status_code)
        self.assertEqual(204, self.api(self.editor).delete(f"{POLICIES}{alpha.id}/").status_code)

    def test_entries_are_validated(self):
        for entries in (["a" * 101], ["x"] * 201, ["MIT AND GPL-2.0"]):
            with self.subTest(entries=str(entries)[:40]):
                response = self.api(self.admin).patch(f"{POLICIES}{self.default.id}/", {"denied_licenses": entries},
                                                      format="json")
                self.assertEqual(400, response.status_code)

    def test_policies_need_locations_not_the_switch(self):
        SupplyChainSettings.objects.update(enabled=False)
        self.assertEqual(200, self.api(self.admin).get(POLICIES).status_code)
        with override_settings(V3_FEATURE_LOCATIONS=False):
            response = self.api(self.admin).get(POLICIES)
        self.assertEqual(403, response.status_code)
        self.assertEqual("Supply Chain Security is not enabled.", response.json()["detail"])


# --------------------------------------------------------------------------------------------------
# Pages and navigation
# --------------------------------------------------------------------------------------------------

class PagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SupplyChainWorld):

    def test_settings_page_is_for_superusers_and_needs_locations(self):
        url = reverse("pro_supply_chain_settings")
        for user in (self.viewer, self.outsider):
            self.client.force_login(user)
            self.assertEqual(404, self.client.get(url).status_code)
            self.assertEqual(404, self.client.post(url, {"enabled": "on"}).status_code)
            self.assertEqual(404, self.client.post(reverse("pro_supply_chain_sync")).status_code)
        self.assertFalse(SupplyChainSettings.objects.exists())
        self.client.force_login(self.admin)
        response = self.client.get(url)
        self.assertEqual(200, response.status_code)
        self.assertFalse(response.context["settings"].enabled)
        with override_settings(V3_FEATURE_LOCATIONS=False):
            self.assertEqual(404, self.client.get(url).status_code)

    def test_saving_the_switch_and_sync_now_dispatch_on_commit(self):
        self.client.force_login(self.admin)
        with patch("dojo.pro.supply_chain.ui.views.dojo_dispatch_task") as dispatch:
            with self.captureOnCommitCallbacks(execute=False) as callbacks:
                response = self.client.post(reverse("pro_supply_chain_settings"),
                                            {"enabled": "on", "ecosystems": ["npm", "PyPI"]})
                self.assertEqual(302, response.status_code)
                self.client.post(reverse("pro_supply_chain_sync"))
                self.client.post(reverse("pro_supply_chain_evaluate"))
            dispatch.assert_not_called()
            for callback in callbacks:
                callback()
        saved = SupplyChainSettings.load()
        self.assertEqual((True, ["npm", "PyPI"], self.admin.id), (saved.enabled, saved.ecosystems, saved.updated_by_id))
        self.assertEqual([((tasks.sync_supply_chain_feed,), {"force_async": True}),
                          ((tasks.evaluate_supply_chain,), {"user_id": self.admin.id, "force_async": True})],
                         [(c.args, c.kwargs) for c in dispatch.call_args_list])

    def test_settings_page_shows_feed_state_and_unchecked_components(self):
        self.turn_on()
        MalwareFeedState.objects.create(ecosystem="npm", record_count=12, last_error="HTTP 503",
                                        last_synced_at=timezone.now())
        self.make_finding(self.make_test(self.alpha, self.generic_type), "mystery", "1.0")
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_supply_chain_settings"))
        rows = {row["ecosystem"]: row for row in response.context["feeds"]}
        self.assertEqual((12, "HTTP 503"), (rows["npm"]["state"].record_count, rows["npm"]["state"].last_error))
        self.assertIsNone(rows["PyPI"]["state"])
        self.assertEqual(1, response.context["not_checked"])

    def test_license_policy_pages_need_locations_and_follow_the_scope(self):
        list_url = reverse("pro_supply_chain_license_policies")
        self.client.force_login(self.outsider)
        with override_settings(V3_FEATURE_LOCATIONS=False):
            self.assertEqual(404, self.client.get(list_url).status_code)
        default = LicensePolicy.objects.create(name="Default")
        beta = LicensePolicy.objects.create(name="Beta", product=self.beta)
        response = self.client.get(list_url)
        self.assertEqual(200, response.status_code)
        self.assertEqual([("Default", False)], [(row["policy"].name, row["editable"]) for row in response.context["rows"]])
        assert_denied(self, self.client.get(reverse("pro_supply_chain_license_policy_edit", args=[default.id])))
        self.assertEqual(404, self.client.get(reverse("pro_supply_chain_license_policy_edit", args=[beta.id]))
                         .status_code)
        response = self.client.post(reverse("pro_supply_chain_license_policy_add"),
                                    {"name": "Mine", "product": self.alpha.id, "denied_severity": "High",
                                     "review_severity": "Low", "denied_licenses": "AGPL-*"})
        self.assertEqual(200, response.status_code)
        self.assertIn("product", response.context["form"].errors)
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_supply_chain_license_policy_add"),
                                    {"name": "Alpha", "product": self.alpha.id, "denied_severity": "High",
                                     "review_severity": "Low", "denied_licenses": "AGPL-*, SSPL-1.0",
                                     "enabled": "on", "flag_unknown": "on"})
        self.assertEqual(302, response.status_code, response.content[:300])
        self.assertEqual(["AGPL-*", "SSPL-1.0"], LicensePolicy.objects.get(name="Alpha").denied_licenses)
        self.client.post(reverse("pro_supply_chain_license_policy_delete", args=[beta.id]))
        self.assertFalse(LicensePolicy.objects.filter(id=beta.id).exists())

    def test_get_writes_nothing_and_query_count_does_not_grow_with_policies(self):
        self.turn_on()
        self.client.force_login(self.admin)
        url = reverse("pro_supply_chain_license_policies")
        self.client.get(url)
        with CaptureQueriesContext(connection) as before:
            self.client.get(url)
        for index in range(12):
            product = Product.objects.create(name=f"SC Q {index}", prod_type=self.org, description="q")
            LicensePolicy.objects.create(name=f"P{index}", product=product)
        with CaptureQueriesContext(connection) as after:
            response = self.client.get(url)
        self.assertEqual(12, len(response.context["rows"]))
        self.assertEqual(len(before.captured_queries), len(after.captured_queries))
        self.assertEqual([], [q["sql"][:80] for q in after.captured_queries
                              if WRITES.search(q["sql"]) and "django_session" not in q["sql"]])

    def test_nav_items(self):
        def keys(user):
            nav = shell_services.build_nav(user=Dojo_User.objects.get(pk=user.pk))
            return {node["key"] for _section, node in shell_services.iter_leaves(nav)}

        self.assertIn("configuration.supply_chain", keys(self.admin))
        self.assertNotIn("configuration.supply_chain", keys(self.viewer))
        self.assertIn("configuration.license_policies", keys(self.viewer))
        with override_settings(V3_FEATURE_LOCATIONS=False):
            self.assertNotIn("configuration.supply_chain", keys(self.admin))
            self.assertNotIn("configuration.license_policies", keys(self.viewer))


@override_settings(PRO_RBAC_ENABLED=True)
class RbacOnTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world("scrbac")

    def test_asset_policies_need_edit_on_the_asset(self):
        SupplyChainSettings.objects.create(enabled=True)
        add = reverse("pro_supply_chain_license_policy_add")
        body = {"name": "A1", "product": self.a1.pk, "denied_severity": "High", "review_severity": "Low"}
        for user in (self.direct["Reader"], self.direct["Writer"]):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                response = self.client.post(add, body)
                self.assertEqual(200, response.status_code)
                self.assertIn("product", response.context["form"].errors)
        self.client.force_login(self.direct["Maintainer"])
        self.assertEqual(302, self.client.post(add, body).status_code)
        policy = LicensePolicy.objects.get(name="A1")
        self.client.force_login(self.direct["Reader"])
        self.assertEqual(["A1"], [row["policy"].name for row in
                                  self.client.get(reverse("pro_supply_chain_license_policies")).context["rows"]])
        assert_denied(self, self.client.post(reverse("pro_supply_chain_license_policy_delete", args=[policy.pk])))
        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.get(reverse("pro_supply_chain_license_policy_edit", args=[policy.pk]))
                         .status_code)
        self.assertTrue(LicensePolicy.objects.filter(pk=policy.pk).exists())

    def test_api_writes_need_edit_on_the_asset(self):
        SupplyChainSettings.objects.create(enabled=True)
        body = {"name": "A1 API", "product": self.a1.pk}
        for user in (self.direct["Reader"], self.direct["Writer"]):
            with self.subTest(user=user.username):
                client = APIClient()
                client.force_authenticate(user)
                self.assertEqual(403, client.post(POLICIES, body, format="json").status_code)
        client = APIClient()
        client.force_authenticate(self.direct["Maintainer"])
        self.assertEqual(201, client.post(POLICIES, body, format="json").status_code)
        policy = LicensePolicy.objects.get(name="A1 API")
        client.force_authenticate(self.direct["Reader"])
        self.assertEqual(200, client.get(f"{POLICIES}{policy.pk}/").status_code)
        self.assertEqual(403, client.delete(f"{POLICIES}{policy.pk}/").status_code)
        client.force_authenticate(self.outsider)
        self.assertEqual(404, client.get(f"{POLICIES}{policy.pk}/").status_code)
