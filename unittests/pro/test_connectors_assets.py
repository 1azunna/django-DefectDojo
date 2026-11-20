"""Tests for upstream connector framework: asset connectors."""
from __future__ import annotations

from dataclasses import replace
from unittest.mock import patch

from django.test import override_settings
from django.utils import timezone

from dojo.models import (
    Dojo_User,
    Finding,
    Product,
    Product_API_Scan_Configuration,
    Product_Type,
    Test,
    Test_Import,
)
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import (
    ConnectorType,
    Engine,
    OperationStatus,
    OperationType,
    RecordState,
)
from dojo.pro.connectors.fetchers.base import CheckResult, Fetcher
from dojo.pro.connectors.models import (
    UpstreamOperation,
    UpstreamRecord,
)
from dojo.pro.connectors.registry import (
    SUPPORTED,
    ConnectorSpec,
    DiscoveredRecord,
)
from dojo.pro.rbac import shadow
from dojo.product_attributes.models import Product_Lifecycle
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import mark_switched_over
from unittests.pro.test_connectors_upstream import (
    SSRF_CHECK,
    ConnectorWorldMixin,
)


class FakeAssetFetcher(Fetcher):
    discover_records: list[DiscoveredRecord] = []

    def check(self) -> CheckResult:
        return CheckResult(visible=len(self.discover_records), warnings=())

    def discover(self):
        return self.discover_records


FAKE_ASSET_SPEC = ConnectorSpec(
    key="fake_assets",
    display_name="Fake Asset Tool",
    connector_type=ConnectorType.ASSETS,
    engine=Engine.ASSETS,
    fetcher="unittests.pro.test_connectors_assets.FakeAssetFetcher",
    default_organization="Fake Asset Default Org",
    refresh_assets=True,
    prune_vanished_new=False,
)


class ConnectorsAssetsTest(ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.ssrf_patcher = patch(SSRF_CHECK)
        self.ssrf_patcher.start()
        self.addCleanup(self.ssrf_patcher.stop)

        self.supported_patcher = patch.dict(SUPPORTED, {"fake_assets": FAKE_ASSET_SPEC}, clear=False)
        self.supported_patcher.start()
        self.addCleanup(self.supported_patcher.stop)

        FakeAssetFetcher.discover_records = []

        self.connector = self.make_connector(
            key="fake_assets",
            label="Fake Assets Connector",
            auto_map=True,
            auto_map_organization=self.prod_type,
        )

    def test_mapping_creates_no_api_configuration_or_tests(self):
        rec = UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="asset-1",
            vendor_name="Asset One",
            state=RecordState.NEW,
        )
        services.map_record(rec, product=self.asset_a)
        rec.refresh_from_db()

        self.assertEqual(rec.state, RecordState.GOOD)
        self.assertEqual(rec.product_id, self.asset_a.id)
        self.assertIsNone(rec.api_scan_configuration)
        self.assertEqual(Product_API_Scan_Configuration.objects.filter(product=self.asset_a).count(), 0)
        self.assertEqual(rec.tests.count(), 0)
        self.assertIsNone(rec.primary_test)

    def test_sync_updates_name_description_tags_and_lifecycle(self):
        Product_Lifecycle.objects.get_or_create(value="production", defaults={"name": "Production"})
        rec = UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="asset-1",
            vendor_name="Asset One",
            state=RecordState.NEW,
        )
        services.map_record(rec, product=self.asset_a)

        FakeAssetFetcher.discover_records = [
            DiscoveredRecord(
                vendor_id="asset-1",
                vendor_name="Asset One",
                asset_name="Asset One Renamed",
                description="Updated Description for Asset One",
                tags=("python", "backend"),
                lifecycle="production",
            ),
        ]

        op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.asset_a.refresh_from_db()
        self.assertEqual(self.asset_a.name, "Asset One Renamed")
        self.assertEqual(self.asset_a.description, "Updated Description for Asset One")
        tags = [t.name for t in self.asset_a.tags.all()]
        self.assertIn("fake_assets:python", tags)
        self.assertIn("fake_assets:backend", tags)
        self.assertEqual(self.asset_a.lifecycle.value, "production")

        rec.refresh_from_db()
        self.assertEqual(rec.attributes.get("_lifecycle"), "production")
        self.assertEqual((op.summary or {}).get("assets_updated"), 1)

    def test_rename_collision_keeps_name_with_warning(self):
        Product.objects.create(name="Existing Other Asset", prod_type=self.prod_type, description="Existing Other Asset Desc")
        rec = UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="asset-1",
            vendor_name="Asset One",
            state=RecordState.NEW,
        )
        services.map_record(rec, product=self.asset_a)

        FakeAssetFetcher.discover_records = [
            DiscoveredRecord(
                vendor_id="asset-1",
                vendor_name="Asset One",
                asset_name="Existing Other Asset",
                fallback_asset_name="",
            ),
        ]

        op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.asset_a.refresh_from_db()
        self.assertNotEqual(self.asset_a.name, "Existing Other Asset")
        self.assertTrue(any("cannot rename" in w and "Existing Other Asset" in w for w in (op.warnings or [])))
        self.assertEqual((op.summary or {}).get("renames_skipped"), 1)

    def test_manual_lifecycle_is_not_overwritten(self):
        Product_Lifecycle.objects.get_or_create(value="production", defaults={"name": "Production"})
        ret_lc, _ = Product_Lifecycle.objects.get_or_create(value="retirement", defaults={"name": "Retirement"})
        self.asset_a.lifecycle = ret_lc
        self.asset_a.save()

        rec = UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="asset-1",
            vendor_name="Asset One",
            state=RecordState.NEW,
        )
        services.map_record(rec, product=self.asset_a)

        FakeAssetFetcher.discover_records = [
            DiscoveredRecord(
                vendor_id="asset-1",
                vendor_name="Asset One",
                lifecycle="production",
            ),
        ]

        op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.asset_a.refresh_from_db()
        self.assertEqual(self.asset_a.lifecycle, ret_lc)

    def test_member_emails_add_existing_users_only(self):
        u1 = Dojo_User.objects.create(username="asset_user_1", email="u1@example.com")
        u2 = Dojo_User.objects.create(username="asset_user_2", email="u2@example.com")

        rec = UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="asset-1",
            vendor_name="Asset One",
            state=RecordState.NEW,
        )
        services.map_record(rec, product=self.asset_a)

        FakeAssetFetcher.discover_records = [
            DiscoveredRecord(
                vendor_id="asset-1",
                vendor_name="Asset One",
                member_emails=("u1@example.com", "u2@example.com", "nonexistent@example.com"),
            ),
        ]

        op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertIn(u1, self.asset_a.authorized_users.all())
        self.assertIn(u2, self.asset_a.authorized_users.all())
        self.assertFalse(Dojo_User.objects.filter(email="nonexistent@example.com").exists())
        self.assertEqual((op.summary or {}).get("members_added"), 2)

    @override_settings(PRO_RBAC_ENABLED=True)
    def test_member_emails_are_skipped_while_rbac_is_on(self):
        # RBAC mode: authorized_users follows the memberships and refuses other writes, so the sync leaves it alone
        # and counts the users it would have added.
        if not shadow.is_installed():
            shadow.install()
            self.addCleanup(shadow.uninstall)
        mark_switched_over()
        Dojo_User.objects.create(username="asset_user_1", email="u1@example.com")
        rec = UpstreamRecord.objects.create(
            connector=self.connector, vendor_id="asset-1", vendor_name="Asset One", state=RecordState.NEW,
        )
        services.map_record(rec, product=self.asset_a)
        before = set(self.asset_a.authorized_users.values_list("id", flat=True))
        FakeAssetFetcher.discover_records = [
            DiscoveredRecord(vendor_id="asset-1", vendor_name="Asset One", description="new description",
                             member_emails=("u1@example.com",)),
        ]

        op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(set(self.asset_a.authorized_users.values_list("id", flat=True)), before)
        self.assertEqual((op.summary or {}).get("members_skipped"), 1)
        self.assertIsNone((op.summary or {}).get("members_added"))
        self.asset_a.refresh_from_db()
        self.assertEqual(self.asset_a.description, "new description")

    def test_vanished_item_becomes_missing_and_returns(self):
        rec = UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="asset-vanish",
            vendor_name="Vanish Asset",
            state=RecordState.NEW,
        )
        services.map_record(rec, product=self.asset_a)

        FakeAssetFetcher.discover_records = []
        op1 = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        op1 = services.execute_operation(op1.id)
        self.assertEqual(op1.status, OperationStatus.SUCCESS, op1.errors)

        rec.refresh_from_db()
        self.assertEqual(rec.state, RecordState.MISSING)
        self.assertTrue(Product.objects.filter(pk=self.asset_a.pk).exists())

        FakeAssetFetcher.discover_records = [
            DiscoveredRecord(vendor_id="asset-vanish", vendor_name="Vanish Asset"),
        ]
        op2 = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        op2 = services.execute_operation(op2.id)
        self.assertEqual(op2.status, OperationStatus.SUCCESS, op2.errors)

        rec.refresh_from_db()
        self.assertEqual(rec.state, RecordState.GOOD)

    def test_deleted_asset_reads_new_not_stale(self):
        rec = UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="asset-del",
            vendor_name="Del Asset",
            state=RecordState.NEW,
        )
        services.map_record(rec, product=self.asset_a)
        self.asset_a.delete()
        rec.refresh_from_db()

        self.assertEqual(rec.effective_state, RecordState.NEW)
        self.assertNotEqual(rec.effective_state, RecordState.STALE)

    def test_organization_not_created_without_global_permission(self):
        rec = UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="asset-org-test",
            vendor_name="Org Test Asset",
            state=RecordState.NEW,
        )
        disc = DiscoveredRecord(
            vendor_id="asset-org-test",
            vendor_name="Org Test Asset",
            organization_name="Brand New Unprivileged Org",
        )
        op = UpstreamOperation(connector=self.connector, operation=OperationType.DISCOVER, warnings=[])

        outcome = services.auto_map_record(rec, user=self.reader, discovered=disc, op=op)
        self.assertEqual(outcome, "skipped")
        self.assertFalse(Product_Type.objects.filter(name="Brand New Unprivileged Org").exists())
        self.assertTrue(any("cannot create the organization Brand New Unprivileged Org" in w for w in op.warnings))

    def test_refresh_assets_false_never_updates_metadata(self):
        no_refresh_spec = replace(FAKE_ASSET_SPEC, refresh_assets=False)
        with patch.dict(SUPPORTED, {"fake_assets": no_refresh_spec}):
            rec = UpstreamRecord.objects.create(
                connector=self.connector,
                vendor_id="asset-1",
                vendor_name="Asset One",
                state=RecordState.NEW,
            )
            services.map_record(rec, product=self.asset_a)
            orig_name = self.asset_a.name
            orig_desc = self.asset_a.description

            FakeAssetFetcher.discover_records = [
                DiscoveredRecord(
                    vendor_id="asset-1",
                    vendor_name="Asset One",
                    asset_name="Should Not Rename",
                    description="Should Not Update Desc",
                    tags=("tag1",),
                ),
            ]

            op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
            op = services.execute_operation(op.id)

            self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
            self.asset_a.refresh_from_db()
            self.assertEqual(self.asset_a.name, orig_name)
            self.assertEqual(self.asset_a.description, orig_desc)
            self.assertEqual(list(self.asset_a.tags.all()), [])
            self.assertEqual((op.summary or {}).get("assets_updated", 0), 0)

    def test_same_name_uses_fallback_asset_name(self):
        prod = Product.objects.create(name="repo-common", prod_type=self.prod_type, description="Common repo description")
        UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="rec-1",
            vendor_name="Common Repo",
            product=prod,
            state=RecordState.GOOD,
        )

        rec2 = UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="rec-2",
            vendor_name="Common Repo",
            state=RecordState.NEW,
        )
        disc2 = DiscoveredRecord(
            vendor_id="rec-2",
            vendor_name="Common Repo",
            asset_name="repo-common",
            fallback_asset_name="org-a/repo-common",
        )
        outcome2 = services.auto_map_record(rec2, user=self.admin, discovered=disc2)
        self.assertEqual(outcome2, "created")
        rec2.refresh_from_db()
        self.assertEqual(rec2.product.name, "org-a/repo-common")

        rec3 = UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="rec-3",
            vendor_name="Common Repo",
            state=RecordState.NEW,
        )
        disc3 = DiscoveredRecord(
            vendor_id="rec-3",
            vendor_name="Common Repo",
            asset_name="repo-common",
            fallback_asset_name="",
        )
        op3 = UpstreamOperation(connector=self.connector, operation=OperationType.DISCOVER, warnings=[])
        outcome3 = services.auto_map_record(rec3, user=self.admin, discovered=disc3, op=op3)
        self.assertEqual(outcome3, "skipped")
        rec3.refresh_from_db()
        self.assertEqual(rec3.state, RecordState.NEW)
        self.assertTrue(any("the asset repo-common is already mapped to another record" in w for w in op3.warnings))

    def test_prune_vanished_new_deletes_only_unmapped_new_records(self):
        prune_spec = replace(FAKE_ASSET_SPEC, prune_vanished_new=True)
        with patch.dict(SUPPORTED, {"fake_assets": prune_spec}):
            rec1 = UpstreamRecord.objects.create(
                connector=self.connector,
                vendor_id="unmapped-new",
                vendor_name="Unmapped New",
                state=RecordState.NEW,
                mapped_at=None,
            )
            rec2 = UpstreamRecord.objects.create(
                connector=self.connector,
                vendor_id="mapped-good",
                vendor_name="Mapped Good",
                product=self.asset_a,
                state=RecordState.GOOD,
                mapped_at=timezone.now(),
            )
            rec3 = UpstreamRecord.objects.create(
                connector=self.connector,
                vendor_id="previously-mapped",
                vendor_name="Previously Mapped",
                state=RecordState.NEW,
                mapped_at=timezone.now(),
            )

            FakeAssetFetcher.discover_records = [
                DiscoveredRecord(vendor_id="survivor", vendor_name="Survivor"),
            ]

            op = services.request_operation(self.connector, OperationType.DISCOVER, user=self.admin)
            op = services.execute_operation(op.id)

            self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
            self.assertFalse(UpstreamRecord.objects.filter(pk=rec1.pk).exists())
            self.assertTrue(UpstreamRecord.objects.filter(pk=rec2.pk).exists())
            self.assertTrue(UpstreamRecord.objects.filter(pk=rec3.pk).exists())
            rec2.refresh_from_db()
            self.assertEqual(rec2.state, RecordState.MISSING)

    def test_lifecycle_is_found_by_value_not_label(self):
        Product_Lifecycle.objects.update_or_create(value="production", defaults={"name": "Live in Production (Custom Label)"})
        rec = UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="asset-1",
            vendor_name="Asset One",
            state=RecordState.NEW,
        )
        services.map_record(rec, product=self.asset_a)

        FakeAssetFetcher.discover_records = [
            DiscoveredRecord(
                vendor_id="asset-1",
                vendor_name="Asset One",
                lifecycle="production",
            ),
        ]

        op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.asset_a.refresh_from_db()
        self.assertEqual(self.asset_a.lifecycle.value, "production")
        self.assertEqual(self.asset_a.lifecycle.name, "Live in Production (Custom Label)")

    def test_asset_sync_creates_no_findings(self):
        rec = UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="asset-1",
            vendor_name="Asset One",
            state=RecordState.NEW,
        )
        services.map_record(rec, product=self.asset_a)

        FakeAssetFetcher.discover_records = [
            DiscoveredRecord(
                vendor_id="asset-1",
                vendor_name="Asset One",
                description="Some description",
            ),
        ]

        initial_findings = Finding.objects.count()
        initial_tests = Test.objects.count()
        initial_imports = Test_Import.objects.count()

        op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(Finding.objects.count(), initial_findings)
        self.assertEqual(Test.objects.count(), initial_tests)
        self.assertEqual(Test_Import.objects.count(), initial_imports)

    def test_discovery_preserves_ignored_state_and_does_not_automap(self):
        rec = UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="asset-ignored-1",
            vendor_name="Ignored Asset",
            state=RecordState.IGNORED,
        )
        FakeAssetFetcher.discover_records = [
            DiscoveredRecord(
                vendor_id="asset-ignored-1",
                vendor_name="Ignored Asset",
            ),
        ]
        op = services.request_operation(self.connector, OperationType.DISCOVER, user=self.admin)
        services.execute_operation(op)

        rec.refresh_from_db()
        self.assertEqual(rec.state, RecordState.IGNORED)
        self.assertIsNone(rec.product)
