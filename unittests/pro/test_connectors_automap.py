"""Tests for upstream connector auto-mapping and asset creation."""
from __future__ import annotations

import importlib
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.db import migrations
from django.urls import reverse

from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import OperationStatus, OperationType, RecordState
from dojo.pro.connectors.models import UpstreamConnector, UpstreamRecord
from dojo.pro.connectors.registry import get_spec
from dojo.pro.connectors.ui.forms import UpstreamConnectorForm
from dojo.tools.api_cobalt.api_client import CobaltAPI
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_connectors_upstream import (
    SECRET,
    SSRF_CHECK,
    ConnectorWorldMixin,
)


def _cobalt_post_data(**overrides):
    data = {
        "label": "Cobalt Automap Form",
        "secret": SECRET,
        "location": "https://api.cobalt.io",
        "minimum_severity": "Info",
        "enabled": "on",
        "auto_map": "on",
        "organization_token": "org-token-1",
        "discovery_interval_hours": "24",
        "discovery_hour": "12",
        "discovery_minute": "0",
        "discovery_ampm": "AM",
        "sync_interval_hours": "6",
        "sync_hour": "1",
        "sync_minute": "15",
        "sync_ampm": "AM",
    }
    data.update(overrides)
    return data


class ConnectorsAutoMapTest(ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.connector = cls.make_connector(
            "cobalt",
            label="Cobalt Automap",
            auto_map=True,
            auto_map_organization=cls.prod_type,
        )

    def setUp(self):
        super().setUp()
        self.ssrf_patcher = patch(SSRF_CHECK)
        self.ssrf_patcher.start()
        self.addCleanup(self.ssrf_patcher.stop)

    def test_discovery_maps_by_name(self):
        assets = [{"resource": {"id": "asset-alpha", "title": self.asset_a.name.lower()}}]
        op = services.request_operation(self.connector, OperationType.DISCOVER, user=self.admin)
        with patch.object(CobaltAPI, "get_assets", autospec=True, return_value=assets):
            op = services.execute_operation(op.id)

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        self.assertEqual(1, (op.summary or {}).get("matched"))
        self.assertEqual(0, (op.summary or {}).get("created"))

        rec = UpstreamRecord.objects.get(connector=self.connector, vendor_id="asset-alpha")
        self.assertEqual(RecordState.GOOD, rec.state)
        self.assertEqual(self.asset_a.id, rec.product_id)
        self.assertIsNotNone(rec.mapped_at)

    def test_discovery_creates_asset_in_configured_organization(self):
        assets = [{"resource": {"id": "asset-brand-new", "title": "Brand New Microservice"}}]
        op = services.request_operation(self.connector, OperationType.DISCOVER, user=self.admin)
        with patch.object(CobaltAPI, "get_assets", autospec=True, return_value=assets):
            op = services.execute_operation(op.id)

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        self.assertEqual(1, (op.summary or {}).get("created"))
        self.assertEqual(0, (op.summary or {}).get("matched"))

        prod = Product.objects.get(name="Brand New Microservice")
        self.assertEqual(self.prod_type.id, prod.prod_type_id)
        expected_desc = f'Created by the Cobalt.io upstream connector "{self.connector.label}".'
        self.assertEqual(expected_desc, prod.description)

        rec = UpstreamRecord.objects.get(connector=self.connector, vendor_id="asset-brand-new")
        self.assertEqual(RecordState.GOOD, rec.state)
        self.assertEqual(prod.id, rec.product_id)
        self.assertIsNotNone(rec.mapped_at)

    def test_existing_name_not_editable_is_left_new_with_a_warning(self):
        restricted = Dojo_User.objects.create(username="automap-restricted")
        restricted.user_permissions.add(Permission.objects.get(codename="change_upstreamconnector"))

        pt_allowed = Product_Type.objects.create(name="Allowed PT")
        pt_forbidden = Product_Type.objects.create(name="Forbidden PT")
        pt_allowed.authorized_users.add(restricted)

        Product.objects.create(name="Uneditable Asset", prod_type=pt_forbidden, description="forbidden")

        connector = self.make_connector(
            "cobalt",
            label="Restricted Connector",
            auto_map=True,
            auto_map_organization=pt_allowed,
        )
        connector.created_by = restricted
        connector.save(update_fields=["created_by"])

        assets = [{"resource": {"id": "asset-uneditable", "title": "Uneditable Asset"}}]
        op = services.request_operation(connector, OperationType.DISCOVER, user=restricted)
        with patch.object(CobaltAPI, "get_assets", autospec=True, return_value=assets):
            op = services.execute_operation(op.id)

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        rec = UpstreamRecord.objects.get(connector=connector, vendor_id="asset-uneditable")
        self.assertEqual(RecordState.NEW, rec.state)
        self.assertIsNone(rec.product)
        self.assertIsNone(rec.mapped_at)

        expected_warning = (
            f"{rec.display_name}: an asset named Uneditable Asset exists but {restricted.username} cannot edit it"
        )
        self.assertIn(expected_warning, op.warnings)
        self.assertEqual(0, (op.summary or {}).get("matched", 0))
        self.assertEqual(0, (op.summary or {}).get("created", 0))

    def test_auto_map_off_leaves_records_new(self):
        connector = self.make_connector(
            "cobalt",
            label="AutoMap Off Connector",
            auto_map=False,
            auto_map_organization=self.prod_type,
        )
        assets = [{"resource": {"id": "asset-off", "title": self.asset_a.name}}]
        op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
        with patch.object(CobaltAPI, "get_assets", autospec=True, return_value=assets):
            op = services.execute_operation(op.id)

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        rec = UpstreamRecord.objects.get(connector=connector, vendor_id="asset-off")
        self.assertEqual(RecordState.NEW, rec.state)
        self.assertIsNone(rec.product)
        self.assertIsNone(rec.mapped_at)
        self.assertNotIn("matched", op.summary or {})
        self.assertNotIn("created", op.summary or {})

    def test_manual_remap_is_not_overridden_by_next_discovery(self):
        connector = self.make_connector(
            "cobalt",
            label="Manual Remap Stays",
            auto_map=True,
            auto_map_organization=self.prod_type,
        )
        rec = services.add_record(connector, vendor_id="rec-manual", vendor_name="Manual Asset", product=self.asset_b)
        self.assertEqual(RecordState.GOOD, rec.state)
        self.assertEqual(self.asset_b.id, rec.product_id)

        assets = [{"resource": {"id": "rec-manual", "title": "Manual Asset"}}]
        op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
        with patch.object(CobaltAPI, "get_assets", autospec=True, return_value=assets):
            op = services.execute_operation(op.id)

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        rec.refresh_from_db()
        self.assertEqual(self.asset_b.id, rec.product_id)
        self.assertEqual(RecordState.GOOD, rec.state)
        self.assertEqual(0, (op.summary or {}).get("matched", 0))
        self.assertEqual(0, (op.summary or {}).get("created", 0))

    def test_migration_keeps_existing_connectors_unmapped(self):
        field = UpstreamConnector._meta.get_field("auto_map")
        self.assertFalse(field.default)
        # The migration that added the field fills rows created before it with False
        migration = importlib.import_module("dojo.pro.connectors.migrations.0003_auto_mapping").Migration
        add_field = next(op for op in migration.operations
                         if isinstance(op, migrations.AddField) and op.name == "auto_map")
        self.assertIsInstance(add_field.field.default, bool)
        self.assertFalse(add_field.field.default)

        from dojo.models import Tool_Configuration  # noqa: PLC0415
        tool = Tool_Configuration.objects.create(
            name="Migration Test Tool",
            tool_type=self.connector.tool_configuration.tool_type,
        )
        conn = UpstreamConnector.objects.create(
            connector_key="cobalt",
            tool_configuration=tool,
            created_by=self.admin,
        )
        self.assertFalse(conn.auto_map)
        self.assertIsNone(conn.auto_map_organization)

    def test_organization_choices_are_scoped(self):
        user = Dojo_User.objects.create(username="scoped-user")
        pt_allowed = Product_Type.objects.create(name="Scoped Allowed PT")
        pt_forbidden = Product_Type.objects.create(name="Scoped Forbidden PT")
        pt_allowed.authorized_users.add(user)

        spec = get_spec("cobalt")
        form = UpstreamConnectorForm(spec=spec, user=user)
        allowed_ids = list(form.fields["auto_map_organization"].queryset.values_list("id", flat=True))
        self.assertIn(pt_allowed.id, allowed_ids)
        self.assertNotIn(pt_forbidden.id, allowed_ids)

        post_data = _cobalt_post_data(auto_map_organization=str(pt_forbidden.id))
        bound_form = UpstreamConnectorForm(post_data, spec=spec, user=user)
        self.assertFalse(bound_form.is_valid())
        self.assertIn("auto_map_organization", bound_form.errors)

    def test_organization_required_when_auto_map_is_checked(self):
        spec = get_spec("cobalt")
        post_data = _cobalt_post_data(auto_map="on", auto_map_organization="")
        bound_form = UpstreamConnectorForm(post_data, spec=spec, user=self.admin)
        self.assertFalse(bound_form.is_valid())
        self.assertIn("auto_map_organization", bound_form.errors)

    def test_new_and_edit_form_pages_render_auto_map(self):
        self.client.force_login(self.admin)
        new_url = reverse("pro_connectors_upstream_new", args=["cobalt"])
        response = self.client.get(new_url)
        self.assertEqual(200, response.status_code)
        self.assertContains(response, 'name="auto_map"')
        self.assertContains(response, 'name="auto_map_organization"')
        self.assertContains(response, "Enable Auto-Mapping")
        self.assertContains(response, "data-pro-auto-map-org-wrap")

        conn = self.make_connector(
            "cobalt",
            label="Edit Test Connector",
            auto_map=False,
            auto_map_organization=self.prod_type,
        )
        edit_url = reverse("pro_connectors_upstream_edit", args=[conn.id])
        edit_response = self.client.get(edit_url)
        self.assertEqual(200, edit_response.status_code)
        self.assertContains(edit_response, 'name="auto_map"')

    def test_non_discovery_spec_strips_auto_map_fields(self):
        spec = get_spec("vulners")
        self.assertFalse(spec.supports_discovery)
        form = UpstreamConnectorForm(spec=spec, user=self.admin)
        self.assertNotIn("auto_map", form.fields)
        self.assertNotIn("auto_map_organization", form.fields)

    def test_no_asset_created_by_get(self):
        self.client.force_login(self.admin)
        before_count = Product.objects.count()

        self.client.get(reverse("pro_connectors_upstream"))
        self.client.get(reverse("pro_connectors_upstream_new", args=["cobalt"]))
        self.client.get(reverse("pro_connectors_upstream_edit", args=[self.connector.id]))
        self.client.get(reverse("pro_connectors_upstream_records", args=[self.connector.id]))

        self.assertEqual(before_count, Product.objects.count())
