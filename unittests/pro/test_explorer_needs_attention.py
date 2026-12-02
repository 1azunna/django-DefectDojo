"""Assets Needs Attention: classification, summary counts, scoping, page and the bulk "Set priority data" action."""
from decimal import Decimal

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.models import Product
from dojo.pro.explorer import queries, services
from dojo.pro.explorer.ui.forms import PriorityDataForm
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_explorer_vulnerabilities import writes
from unittests.pro.test_prioritization_fixtures import ProWorldMixin


class NeedsAttentionMixin(ProWorldMixin):

    @classmethod
    def build_assets(cls):
        cls.build_world()
        # Asset A: criticality set, records and revenue missing. Asset B: everything missing.
        # Asset C: complete (never listed).
        cls.asset_c = Product.objects.create(name="Pro Asset C", prod_type=cls.prod_type, description="c",
                                             business_criticality="low", user_records=10, revenue=Decimal("5.00"))


class NeedsAttentionQueriesTest(NeedsAttentionMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_assets()

    def names(self, user, **kwargs):
        return [p.name for p in queries.assets_needing_attention(user, **kwargs)]

    def test_classification_uses_missing_priority_inputs_only(self):
        self.assertEqual(["Pro Asset A", "Pro Asset B"], self.names(self.admin))
        self.assertEqual(["user_records", "revenue"], queries.missing_fields_of(self.asset_a))
        self.assertEqual(["business_criticality", "user_records", "revenue"], queries.missing_fields_of(self.asset_b))
        self.assertEqual([], queries.missing_fields_of(self.asset_c))
        self.asset_c.business_criticality = ""
        self.assertEqual(["business_criticality"], queries.missing_fields_of(self.asset_c))

    def test_filters_and_ordering(self):
        self.assertEqual(["Pro Asset B"], self.names(self.admin, missing_field="business_criticality"))
        self.assertEqual(["Pro Asset A", "Pro Asset B"], self.names(self.admin, missing_field="revenue"))
        self.assertEqual(["Pro Asset B"], self.names(self.admin, search="set b"))
        self.assertEqual(["Pro Asset B", "Pro Asset A"], self.names(self.admin, order="-name"))
        self.assertEqual([], self.names(self.admin, organization=self.prod_type.id + 999))

    def test_summary_counts(self):
        summary = queries.needs_attention_summary(self.admin)
        self.assertEqual(2, summary["total"])
        self.assertGreaterEqual(summary["total_assets"], 3)
        self.assertFalse(summary["onboarding_complete"])
        self.assertEqual({"missing_priority_fields": 2}, summary["by_reason"])
        self.assertEqual({"business_criticality": 1, "user_records": 2, "revenue": 2, "external_audience": 0,
                          "internet_accessible": 0}, summary["by_field"])
        self.assertIn({"id": self.prod_type.id, "name": "Pro PT", "count": 2}, summary["by_organization"])

    def test_scoping_and_onboarding_complete(self):
        self.assertEqual(["Pro Asset A"], self.names(self.reader))
        summary = queries.needs_attention_summary(self.reader)
        self.assertEqual((1, 1), (summary["total"], summary["total_assets"]))
        self.assertEqual([], self.names(self.outsider))
        self.assertFalse(queries.needs_attention_summary(self.outsider)["onboarding_complete"])  # no assets at all
        Product.objects.filter(id=self.asset_a.id).update(user_records=1, revenue=Decimal(1))
        self.assertTrue(queries.needs_attention_summary(self.reader)["onboarding_complete"])

    def test_set_priority_data_service_only_changes_given_fields(self):
        changed = services.set_priority_data([self.asset_a, self.asset_c], {"user_records": 10, "bogus": 1})
        self.assertEqual([self.asset_a], changed)  # C already had 10
        self.asset_a.refresh_from_db()
        self.assertEqual((10, None, "very high"), (self.asset_a.user_records, self.asset_a.revenue,
                                                   self.asset_a.business_criticality))
        self.assertEqual([], services.set_priority_data([self.asset_a], {}))

    def test_form_values(self):
        form = PriorityDataForm({"products": [str(self.asset_a.id)], "business_criticality": "high",
                                 "external_audience": "false", "revenue": ""}, product_ids=[self.asset_a.id])
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual({"business_criticality": "high", "external_audience": False}, form.values())
        empty = PriorityDataForm({"products": [str(self.asset_a.id)]}, product_ids=[self.asset_a.id])
        self.assertFalse(empty.is_valid())
        foreign = PriorityDataForm({"products": [str(self.asset_b.id)], "user_records": "3"},
                                   product_ids=[self.asset_a.id])
        self.assertFalse(foreign.is_valid())


class NeedsAttentionPagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, NeedsAttentionMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_assets()

    def test_page_renders_without_writes(self):
        self.client.force_login(self.admin)
        with CaptureQueriesContext(connection) as captured:
            response = self.client.get(reverse("pro_assets_needs_attention"))
        self.assertEqual(200, response.status_code)
        self.assertEqual([], writes(captured))
        self.assertLess(len(captured.captured_queries), 40)
        self.assertContains(response, "All (2)")
        self.assertContains(response, "Missing Priority Data (2)")
        self.assertContains(response, "Business Criticality (1)")
        self.assertContains(response, "Pro Asset B")
        self.assertNotContains(response, "Pro Asset C")
        self.assertNotContains(response, "Unplaced")  # no connector default-organization signal in OSS

    def test_reader_sees_only_authorized_assets(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_assets_needs_attention"))
        self.assertContains(response, "Pro Asset A")
        self.assertNotContains(response, "Pro Asset B")

    def test_empty_and_complete_states(self):
        Product.objects.update(business_criticality="low", user_records=1, revenue=Decimal(1))
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_assets_needs_attention"))
        self.assertContains(response, "Onboarding complete.")
        self.assertContains(response, "No assets need attention.")

    def test_bulk_set_priority_data(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_assets_set_priority_data"), {
            "products": [self.asset_a.id, self.asset_b.id], "business_criticality": "medium", "user_records": "500",
            "internet_accessible": "true", "next": reverse("pro_assets_needs_attention"),
        })
        self.assertRedirects(response, reverse("pro_assets_needs_attention"), fetch_redirect_response=False)
        self.asset_a.refresh_from_db()
        self.asset_b.refresh_from_db()
        self.assertEqual(("medium", 500, True, None), (self.asset_a.business_criticality, self.asset_a.user_records,
                                                       self.asset_a.internet_accessible, self.asset_a.revenue))
        self.assertEqual(("medium", 500), (self.asset_b.business_criticality, self.asset_b.user_records))

    def test_bulk_requires_edit_permission_per_asset(self):
        self.client.force_login(self.outsider)
        response = self.client.post(reverse("pro_assets_set_priority_data"),
                                    {"products": [self.asset_a.id], "user_records": "7"})
        self.assertEqual(302, response.status_code)  # the asset is not even visible: rejected by the form
        self.asset_a.refresh_from_db()
        self.assertIsNone(self.asset_a.user_records)

        self.client.force_login(self.reader)
        # A tampered selection with an asset the reader cannot see is rejected as a whole.
        self.client.post(reverse("pro_assets_set_priority_data"),
                         {"products": [self.asset_a.id, self.asset_b.id], "user_records": "7"})
        self.asset_a.refresh_from_db()
        self.asset_b.refresh_from_db()
        self.assertEqual((None, None), (self.asset_a.user_records, self.asset_b.user_records))
        editable = queries.editable_product_ids(self.reader, [self.asset_a.id])
        response = self.client.post(reverse("pro_assets_set_priority_data"),
                                    {"products": [self.asset_a.id], "user_records": "7"})
        self.asset_a.refresh_from_db()
        if editable:
            self.assertEqual(7, self.asset_a.user_records)
        else:
            self.assertIn(response.status_code, (302, 400, 403))
            self.assertIsNone(self.asset_a.user_records)

    def test_bulk_is_post_only(self):
        self.client.force_login(self.admin)
        self.assertEqual(405, self.client.get(reverse("pro_assets_set_priority_data")).status_code)
