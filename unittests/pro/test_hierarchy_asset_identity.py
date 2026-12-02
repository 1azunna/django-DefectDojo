"""
Asset Identity and Imports Follow Renames and Moves (P8 8.1, 8.2; remediation-explorer.md): identities and their
normalization, the identity page and API with RBAC off and on, former names recorded on rename and move, and the
importer's one Pro: call (``AutoCreateContextManager.process_import_meta_data_from_dict``) through API v2, the v3
import service and connector auto-mapping.
"""
import datetime

from crum import impersonate
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import IntegrityError, connection, transaction
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from dojo.caching import invalidate_dojo_settings_cache
from dojo.importers.auto_create_context import AutoCreateContextManager
from dojo.importers.services import auto_import_scan
from dojo.models import Development_Environment, Dojo_User, Engagement, Product, Product_Type, Test
from dojo.pro.connectors import services as connector_services
from dojo.pro.connectors.constants import OperationType, RecordState
from dojo.pro.connectors.models import UpstreamOperation, UpstreamRecord
from dojo.pro.hierarchy import identity, services
from dojo.pro.hierarchy.models import AssetAlias, AssetIdentitySettings, FormerName, FormerNameKind
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_connectors_upstream import ConnectorWorldMixin

GENERIC = "Generic Findings Import"


def report():
    return SimpleUploadedFile("generic.json", b'{"findings": [{"title": "Identity finding", "severity": "High", '
                                              b'"description": "d"}]}', content_type="application/json")


def switch(*, on):
    AssetIdentitySettings.objects.update_or_create(pk=1, defaults={"import_name_tolerance": on})


class FreshSwitchMixin:

    """The switch is cached per request/task; a test's row is rolled back without a signal, so drop the cache."""

    def setUp(self):
        super().setUp()
        invalidate_dojo_settings_cache(identity.SETTINGS_CACHE_KEY)
        self.addCleanup(invalidate_dojo_settings_cache, identity.SETTINGS_CACHE_KEY)


def rename(asset, name):
    asset.name = name
    asset.save()


class AliasNormalizationTest(FreshSwitchMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.create(username="ident-norm-admin", is_superuser=True)
        cls.org = Product_Type.objects.create(name="Ident Norm Org")
        cls.a1 = Product.objects.create(name="Ident Norm A1", prod_type=cls.org, description="a")
        cls.a2 = Product.objects.create(name="Ident Norm A2", prod_type=cls.org, description="a")

    def test_values_are_normalized_per_type(self):
        cases = [
            ("dns", "hostname", " API.Example.com. ", "api.example.com"),
            ("git", "repo_url", "https://GitHub.com/Acme/Api.git/", "github.com/acme/api"),
            ("git", "repo_url", "git@github.com:acme/api", "github.com/acme/api"),
            ("hw", "mac_address", "AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff"),
            ("hw", "mac_address", "aabb.ccdd.eeff", "aa:bb:cc:dd:ee:ff"),
            ("hw", "hw_uuid", "{0E9D8A3C-0000-4000-8000-ABCDEF012345}", "0e9d8a3c-0000-4000-8000-abcdef012345"),
            ("oci", "repository", "Registry.Example.com/Team/App", "registry.example.com/team/app"),
            ("purl", "purl", " pkg:npm/Left-Pad@1.3.0 ", "pkg:npm/Left-Pad@1.3.0"),
            ("hw", "serial_number", " SN-Abc-01 ", "SN-Abc-01"),
            ("cloud", "cloud_instance_id", " i-0ABC ", "i-0ABC"),
        ]
        for namespace, alias_type, value, expected in cases:
            with self.subTest(value=value):
                self.assertEqual(expected, identity.normalize(namespace, alias_type, value))

    def test_invalid_values_and_unknown_kinds_are_refused(self):
        for namespace, alias_type, value in (("hw", "mac_address", "aa:bb:cc"), ("dns", "hostname", "   "),
                                             ("dns", "repository", "a.example.com"), ("connector:7", "key", "x"),
                                             ("dns", "hostname", "a" * 501)):
            with self.subTest(namespace=namespace, value=value[:20]), self.assertRaises(ValidationError):
                identity.add_alias(self.a1, namespace=namespace, alias_type=alias_type, value=value, user=self.admin)
        self.assertFalse(AssetAlias.objects.exists())

    def test_an_identifier_resolves_to_one_asset(self):
        alias = identity.add_alias(self.a1, namespace="dns", alias_type="hostname", value="Api.Example.com",
                                   user=self.admin)
        self.assertEqual(("Api.Example.com", "api.example.com", "user", self.admin.id),
                         (alias.value, alias.value_key, alias.origin, alias.created_by_id))
        with self.assertRaisesRegex(ValidationError, "already belongs to another asset"):
            identity.add_alias(self.a2, namespace="dns", alias_type="hostname", value="api.example.com.",
                               user=self.admin)
        with self.assertRaisesRegex(ValidationError, "already recorded on this asset"):
            identity.add_alias(self.a1, namespace="dns", alias_type="hostname", value="API.EXAMPLE.COM",
                               user=self.admin)
        # The same value in another type is another identifier.
        identity.add_alias(self.a2, namespace="git", alias_type="url", value="api.example.com", user=self.admin)
        # The constraint holds below the service too.
        with transaction.atomic(), self.assertRaises(IntegrityError):
            AssetAlias.objects.create(product=self.a2, namespace="dns", alias_type="hostname", value="x",
                                      value_key="api.example.com")
        self.assertEqual(2, AssetAlias.objects.count())


class AssetIdentityPageRbacOffTest(FreshSwitchMixin, PinnedMfaClockMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.org = Product_Type.objects.create(name="Ident Page Org")
        cls.asset = Product.objects.create(name="Ident Page Asset", prod_type=cls.org, description="a")
        cls.member = Dojo_User.objects.create(username="ident-page-member")
        cls.asset.authorized_users.add(cls.member)
        cls.outsider = Dojo_User.objects.create(username="ident-page-outsider")
        cls.admin = Dojo_User.objects.create(username="ident-page-admin", is_superuser=True)

    def page(self):
        return reverse("pro_asset_identity", args=[self.asset.id])

    def test_member_adds_and_withdraws_outsider_is_refused(self):
        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.get(self.page()).status_code)
        self.client.post(self.page(), {"namespace": "dns", "alias_type": "hostname", "value": "a.example.com"})
        self.assertFalse(AssetAlias.objects.exists())

        self.client.force_login(self.member)
        response = self.client.get(self.page())
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "No identities recorded, so sources match this asset by name.")
        response = self.client.post(self.page(), {"namespace": "dns", "alias_type": "hostname",
                                                  "value": "A.Example.com"})
        self.assertRedirects(response, self.page(), fetch_redirect_response=False)
        alias = AssetAlias.objects.get()
        self.assertEqual((self.asset.id, "a.example.com", self.member.id),
                         (alias.product_id, alias.value_key, alias.created_by_id))
        self.assertContains(self.client.get(self.page()), "A.Example.com")

        self.client.force_login(self.outsider)
        withdraw = reverse("pro_asset_identity_withdraw", args=[self.asset.id, alias.id])
        self.assertEqual(404, self.client.post(withdraw).status_code)
        self.assertTrue(AssetAlias.objects.exists())
        self.client.force_login(self.member)
        self.client.post(withdraw)
        self.assertFalse(AssetAlias.objects.exists())

    def test_api_rbac_off_member_edits_outsider_refused(self):
        client = APIClient()
        url = reverse("pro_api_asset_aliases")
        body = {"product": self.asset.id, "namespace": "oci", "alias_type": "repository", "value": "reg.example.com/off"}
        client.force_authenticate(self.outsider)
        self.assertEqual(400, client.post(url, body, format="json").status_code)
        client.force_authenticate(self.member)
        response = client.post(url, body, format="json")
        self.assertEqual(201, response.status_code, response.content)
        alias_id = response.json()["id"]
        detail = reverse("pro_api_asset_alias", args=[alias_id])
        client.force_authenticate(self.outsider)
        self.assertEqual(404, client.delete(detail).status_code)
        client.force_authenticate(self.member)
        self.assertEqual(204, client.delete(detail).status_code)

    def test_asset_page_row_shows_the_identities(self):
        self.client.force_login(self.member)
        response = self.client.get(reverse("view_product", args=[self.asset.id]))
        self.assertContains(response, "No identities recorded, so sources match this asset by name.")
        identity.add_alias(self.asset, namespace="git", alias_type="repo_url", value="https://github.com/acme/web",
                           user=self.member)
        response = self.client.get(reverse("view_product", args=[self.asset.id]))
        self.assertContains(response, "https://github.com/acme/web")
        self.assertContains(response, self.page())

    def test_only_superusers_can_change_the_setting(self):
        url = reverse("pro_asset_identity_settings")
        self.client.force_login(self.member)
        self.assertEqual(403, self.client.get(url).status_code)
        self.client.post(url, {"import_name_tolerance": "on"})
        self.assertFalse(identity.tolerance_enabled())
        self.client.force_login(self.admin)
        self.assertEqual(200, self.client.get(url).status_code)
        self.client.post(url, {"import_name_tolerance": "on"})
        self.assertTrue(AssetIdentitySettings.objects.get(pk=1).import_name_tolerance)
        self.client.post(url, {})
        self.assertFalse(AssetIdentitySettings.objects.get(pk=1).import_name_tolerance)


class AssetIdentityRbacOnTest(FreshSwitchMixin, PinnedMfaClockMixin, RbacShadowMixin, RbacWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world("identrbac")
        cls.alias = AssetAlias.objects.create(product=cls.a1, namespace="dns", alias_type="hostname",
                                              value="a1.example.com", value_key="a1.example.com")
        cls.other = AssetAlias.objects.create(product=cls.b1, namespace="dns", alias_type="hostname",
                                              value="b1.example.com", value_key="b1.example.com")

    def api(self, user):
        client = APIClient()
        client.force_authenticate(user)
        return client

    def test_page_reader_views_writer_edits_outsider_refused(self):
        page = reverse("pro_asset_identity", args=[self.a1.id])
        add = {"namespace": "dns", "alias_type": "hostname", "value": "new.example.com"}
        withdraw_url = reverse("pro_asset_identity_withdraw", args=[self.a1.id, self.alias.id])
        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.get(page).status_code)

        for role_name in ("Reader", "API_Importer", "Writer"):
            self.client.force_login(self.direct[role_name])
            response = self.client.get(page)
            self.assertContains(response, "a1.example.com")
            self.assertNotContains(response, "Add Identity")
            self.assertEqual(403, self.client.post(page, add).status_code)
            self.assertEqual(403, self.client.post(withdraw_url).status_code)

        self.client.force_login(self.direct["Maintainer"])
        self.assertContains(self.client.get(page), "Add Identity")
        self.client.post(page, add)
        self.assertTrue(AssetAlias.objects.filter(product=self.a1, value_key="new.example.com").exists())
        self.assertEqual(302, self.client.post(withdraw_url).status_code)
        self.assertFalse(AssetAlias.objects.filter(id=self.alias.id).exists())

    def test_api_lists_only_viewable_assets_and_writes_need_edit(self):
        url = reverse("pro_api_asset_aliases")
        rows = self.api(self.direct["Reader"]).get(url).json()["results"]
        self.assertEqual([self.alias.id], [row["id"] for row in rows])
        self.assertEqual({"id", "product", "asset_name", "namespace", "alias_type", "value", "origin", "created_at",
                          "updated_at"}, set(rows[0]))
        self.assertEqual([], self.api(self.outsider).get(url).json()["results"])
        self.assertEqual(2, self.api(self.admin).get(url).json()["count"])
        self.assertEqual([self.other.id], [row["id"] for row in
                                           self.api(self.admin).get(url, {"product": self.b1.id}).json()["results"]])

        body = {"product": self.a1.id, "namespace": "oci", "alias_type": "repository", "value": "reg.example.com/a1"}
        self.assertEqual(403, self.api(self.direct["Reader"]).post(url, body, format="json").status_code)
        self.assertEqual(403, self.api(self.direct["API_Importer"]).post(url, body, format="json").status_code)
        self.assertEqual(403, self.api(self.direct["Writer"]).post(url, body, format="json").status_code)
        self.assertEqual(400, self.api(self.outsider).post(url, body, format="json").status_code)
        response = self.api(self.direct["Maintainer"]).post(url, body, format="json")
        self.assertEqual(201, response.status_code, response.content)
        self.assertEqual("reg.example.com/a1", AssetAlias.objects.get(id=response.json()["id"]).value_key)
        refused = self.api(self.admin).post(url, {**body, "namespace": "connector:3"}, format="json")
        self.assertEqual(400, refused.status_code)

        detail = reverse("pro_api_asset_alias", args=[self.alias.id])
        self.assertEqual(404, self.api(self.outsider).delete(detail).status_code)
        self.assertEqual(403, self.api(self.direct["Reader"]).delete(detail).status_code)
        self.assertEqual(403, self.api(self.direct["API_Importer"]).delete(detail).status_code)
        self.assertEqual(403, self.api(self.direct["Writer"]).delete(detail).status_code)
        self.assertEqual(405, self.api(self.direct["Maintainer"]).patch(detail, {"value": "x"}, format="json").status_code)
        self.assertEqual(204, self.api(self.direct["Maintainer"]).delete(detail).status_code)
        self.assertFalse(AssetAlias.objects.filter(id=self.alias.id).exists())

        vocabulary = self.api(self.direct["Reader"]).get(reverse("pro_api_asset_alias_vocabulary")).json()
        self.assertEqual(["dns", "oci", "purl", "git", "hw", "cloud"],
                         [namespace["value"] for namespace in vocabulary["namespaces"]])

    def test_api_alias_list_invalid_product_parameter_returns_400(self):
        url = reverse("pro_api_asset_aliases")
        response = self.api(self.admin).get(url, {"product": "not-an-int"})
        self.assertEqual(400, response.status_code)
        self.assertIn("product", response.json())


class FormerNameRecordingTest(FreshSwitchMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.org = Product_Type.objects.create(name="Ident Rec Org")
        cls.org2 = Product_Type.objects.create(name="Ident Rec Org Two")
        cls.asset = Product.objects.create(name="Ident Rec Asset", prod_type=cls.org, description="a")

    def test_rename_records_the_previous_name_once(self):
        asset = Product.objects.get(id=self.asset.id)
        asset.description = "changed"
        asset.save()
        self.assertFalse(FormerName.objects.exists())
        rename(asset, "Ident Rec Asset Renamed")
        rename(Product.objects.get(id=asset.id), "Ident Rec Asset Third")
        self.assertEqual([("asset_name", "Ident Rec Asset Renamed", asset.id), ("asset_name", "Ident Rec Asset", asset.id)],
                         list(FormerName.objects.values_list("kind", "name", "product_id")))

    def test_move_and_organization_rename_are_recorded(self):
        services.move_to_organization(Product.objects.get(id=self.asset.id), self.org2, user=None)
        org = Product_Type.objects.get(id=self.org2.id)
        org.name = "Ident Rec Org Renamed"
        org.save()
        self.assertEqual({(FormerNameKind.ASSET_ORGANIZATION, "Ident Rec Org", self.asset.id, None),
                          (FormerNameKind.ORGANIZATION_NAME, "Ident Rec Org Two", None, self.org2.id)},
                         set(FormerName.objects.values_list("kind", "name", "product_id", "product_type_id")))


class ImportFollowsRenamesTest(PinnedRulesListenerMixin, FreshSwitchMixin, PinnedMfaClockMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.create(username="ident-import-admin", is_superuser=True, is_staff=True)
        cls.org = Product_Type.objects.create(name="Ident Import Org")
        cls.org2 = Product_Type.objects.create(name="Ident Import Org Two")
        cls.org3 = Product_Type.objects.create(name="Ident Import Org Three")
        cls.asset = Product.objects.create(name="Old App", prod_type=cls.org, description="a")
        cls.engagement = Engagement.objects.create(name="CI", product=cls.asset, target_start=timezone.now(),
                                                   target_end=timezone.now())
        Development_Environment.objects.get_or_create(name="Development")
        rename(cls.asset, "New App")

    def setUp(self):
        super().setUp()
        self.api = APIClient()
        self.api.force_authenticate(self.admin)

    def import_scan(self, url="importscan-list", **fields):
        body = {"scan_type": GENERIC, "file": report(), "engagement_name": "CI", **fields}
        return self.api.post(reverse(url), body, format="multipart")

    def test_switch_off_an_old_name_is_handled_exactly_as_oss(self):
        data = {"product_name": "Old App", "product_type_name": self.org.name, "engagement_name": "CI"}
        AutoCreateContextManager().process_import_meta_data_from_dict(data)
        self.assertEqual({"product_name": "Old App", "product_type_name": self.org.name, "engagement_name": "CI"}, data)
        refused = self.import_scan(product_name="Old App", product_type_name=self.org.name)
        never = self.import_scan(product_name="Never App", product_type_name=self.org.name)
        self.assertEqual((400, str(never.json())),
                         (refused.status_code, str(refused.json()).replace("Old App", "Never App")))
        response = self.import_scan(product_name="Old App", product_type_name=self.org.name, auto_create_context=True)
        self.assertEqual(201, response.status_code, response.content)
        created = Product.objects.get(name="Old App")
        self.assertNotEqual(self.asset.id, created.id)
        self.assertEqual(created.id, Test.objects.get(id=response.json()["test"]).engagement.product_id)

    def test_switch_on_import_and_reimport_land_on_the_renamed_asset(self):
        switch(on=True)
        response = self.import_scan(product_name="Old App", product_type_name=self.org.name)
        self.assertEqual(201, response.status_code, response.content)
        test = Test.objects.get(id=response.json()["test"])
        self.assertEqual(self.asset.id, test.engagement.product_id)
        response = self.import_scan("reimportscan-list", product_name="Old App", auto_create_context=True)
        self.assertEqual(201, response.status_code, response.content)
        self.assertEqual(test.id, response.json()["test"])
        self.assertFalse(Product.objects.filter(name="Old App").exists())

    def test_switch_on_a_moved_asset_accepts_its_previous_organization_only(self):
        services.move_to_organization(Product.objects.get(id=self.asset.id), self.org2, user=None)
        conflict = self.import_scan(product_name="New App", product_type_name=self.org.name)
        self.assertEqual(400, conflict.status_code)
        switch(on=True)
        response = self.import_scan(product_name="New App", product_type_name=self.org.name)
        self.assertEqual(201, response.status_code, response.content)
        self.assertEqual(self.asset.id, Test.objects.get(id=response.json()["test"]).engagement.product_id)
        response = self.import_scan(product_name="Old App", product_type_name=self.org.name)
        self.assertEqual(201, response.status_code, response.content)
        never = self.import_scan(product_name="Old App", product_type_name=self.org3.name)
        self.assertEqual(400, never.status_code)
        self.assertIn("conflict with the supplied product type name", str(never.json()))

    def test_switch_on_an_identity_resolves_the_asset(self):
        switch(on=True)
        identity.add_alias(self.asset, namespace="git", alias_type="repo_url", value="github.com/acme/new-app",
                           user=self.admin)
        response = self.import_scan(product_name="https://github.com/Acme/new-app.git")
        self.assertEqual(201, response.status_code, response.content)
        self.assertEqual(self.asset.id, Test.objects.get(id=response.json()["test"]).engagement.product_id)

    def test_a_name_several_assets_had_is_refused(self):
        other = Product.objects.create(name="Shared App", prod_type=self.org, description="b")
        rename(other, "Other App")
        rename(Product.objects.get(id=self.asset.id), "Shared App")
        rename(Product.objects.get(id=self.asset.id), "New App")
        switch(on=True)
        before = Product.objects.count()
        response = self.import_scan(product_name="Shared App", product_type_name=self.org.name,
                                    auto_create_context=True)
        self.assertEqual(400, response.status_code)
        self.assertIn("Shared App was a name of several assets", str(response.json()))
        self.assertEqual(before, Product.objects.count())

    def test_an_expired_former_name_is_not_followed(self):
        switch(on=True)
        FormerName.objects.update(recorded_at=timezone.now() - datetime.timedelta(days=identity.FORMER_NAME_DAYS + 1))
        response = self.import_scan(product_name="Old App", product_type_name=self.org.name)
        self.assertEqual(400, response.status_code)

    def test_a_renamed_organization_receives_the_new_asset(self):
        switch(on=True)
        org = Product_Type.objects.get(id=self.org3.id)
        org.name = "Ident Import Org Renamed"
        org.save()
        response = self.import_scan(product_name="Brand New App", product_type_name="Ident Import Org Three",
                                    auto_create_context=True)
        self.assertEqual(201, response.status_code, response.content)
        self.assertEqual(self.org3.id, Product.objects.get(name="Brand New App").prod_type_id)
        self.assertFalse(Product_Type.objects.filter(name="Ident Import Org Three").exists())

    def test_v3_import_service_follows_the_rename(self):
        switch(on=True)
        with impersonate(self.admin):
            result = auto_import_scan(user=self.admin, scan_file=report(), scan_type=GENERIC, product_name="Old App",
                                      product_type_name=self.org.name, engagement_name="CI v3",
                                      auto_create_context=True)
        self.assertEqual(self.asset.id, result.test.engagement.product_id)

    def test_resolution_queries_are_bounded(self):
        data = {"product_name": "Old App", "engagement_name": "CI"}
        manager = AutoCreateContextManager()
        manager.process_import_meta_data_from_dict(dict(data))
        with self.assertNumQueries(0):
            manager.process_import_meta_data_from_dict(dict(data))
        switch(on=True)
        for n in range(15):
            AssetAlias.objects.create(product=self.asset, namespace="dns", alias_type="hostname", value=f"h{n}",
                                      value_key=f"h{n}.example.com")
            FormerName.objects.create(kind=FormerNameKind.ASSET_NAME, name=f"Older App {n}", product=self.asset)
        with impersonate(self.admin), CaptureQueriesContext(connection) as queries:
            resolved = dict(data)
            AutoCreateContextManager().process_import_meta_data_from_dict(resolved)
        self.assertEqual("New App", resolved["product_name"])
        self.assertLessEqual(len(queries), 4, [query["sql"] for query in queries])


class ImportPermissionRbacOnTest(FreshSwitchMixin, PinnedMfaClockMixin, RbacShadowMixin, RbacWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world("identimp")
        Development_Environment.objects.get_or_create(name="Development")
        cls.old_name = cls.a1.name
        rename(cls.a1, f"{cls.old_name} Renamed")
        switch(on=True)

    def import_as(self, user, product_name):
        client = APIClient()
        client.force_authenticate(user)
        return client.post(reverse("importscan-list"), {
            "scan_type": GENERIC, "file": report(), "product_name": product_name,
            "engagement_name": self.engagements[self.a1.pk].name}, format="multipart")

    def test_a_viewer_who_may_not_import_is_refused_as_by_the_current_name(self):
        by_current = self.import_as(self.direct["Reader"], self.a1.name)
        by_former = self.import_as(self.direct["Reader"], self.old_name)
        self.assertEqual(403, by_current.status_code)
        self.assertEqual((by_current.status_code, by_current.json()), (by_former.status_code, by_former.json()))
        allowed = self.import_as(self.direct["API_Importer"], self.old_name)
        self.assertEqual(201, allowed.status_code, allowed.content)
        self.assertEqual(self.a1.id, Test.objects.get(id=allowed.json()["test"]).engagement.product_id)

    def test_a_user_who_cannot_view_the_asset_gets_the_oss_answer(self):
        data = {"product_name": self.old_name, "engagement_name": "E"}
        with impersonate(self.outsider):
            AutoCreateContextManager().process_import_meta_data_from_dict(data)
        self.assertEqual(self.old_name, data["product_name"])
        with impersonate(self.direct["Reader"]):
            AutoCreateContextManager().process_import_meta_data_from_dict(data)
        self.assertEqual(self.a1.name, data["product_name"])

    def test_hidden_asset_former_name_does_not_suppress_identity(self):
        rename(self.b1, "shared-target.example.com")
        rename(Product.objects.get(id=self.b1.id), "Asset B1 Renamed Again")
        identity.add_alias(self.a1, namespace="dns", alias_type="hostname",
                           value="shared-target.example.com", user=self.admin)
        resolved = identity.resolve_asset("shared-target.example.com", user=self.direct["Reader"])
        self.assertIsNotNone(resolved)
        self.assertEqual(self.a1.id, resolved.id)

    def test_former_organization_resolved_only_if_user_has_view_permission(self):
        pt1 = Product_Type.objects.get(id=self.pt1.id)
        pt1.name = "Renamed Org One"
        pt1.save()
        self.assertIsNone(identity._resolve_organization(self.pt1.name, self.outsider))
        resolved = identity._resolve_organization(self.pt1.name, self.direct["Reader"])
        self.assertIsNotNone(resolved)
        self.assertEqual(self.pt1.id, resolved.id)


class ConnectorAutoMapIdentityTest(FreshSwitchMixin, ConnectorWorldMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.connector = cls.make_connector("cobalt", label="Ident Automap", auto_map=True,
                                           auto_map_organization=cls.prod_type)
        cls.old_name = cls.asset_a.name
        rename(cls.asset_a, "Pro Asset A Renamed")

    def auto_map(self, vendor_id, vendor_name):
        record = UpstreamRecord.objects.create(connector=self.connector, vendor_id=vendor_id, vendor_name=vendor_name,
                                               state=RecordState.NEW)
        op = UpstreamOperation(connector=self.connector, operation=OperationType.DISCOVER, warnings=[])
        outcome = connector_services.auto_map_record(record, user=self.admin, op=op)
        record.refresh_from_db()
        return outcome, record, op

    def test_switch_off_matches_by_name_only(self):
        outcome, record, _op = self.auto_map("r-1", self.old_name)
        self.assertEqual("created", outcome)
        self.assertNotEqual(self.asset_a.id, record.product_id)

    def test_switch_on_a_former_name_maps_to_the_renamed_asset(self):
        switch(on=True)
        outcome, record, _op = self.auto_map("r-1", self.old_name)
        self.assertEqual(("matched", self.asset_a.id), (outcome, record.product_id))
        # Never handed to an asset another record of the connector already maps.
        outcome, record, op = self.auto_map("r-2", self.old_name)
        self.assertEqual("skipped", outcome)
        self.assertEqual(RecordState.NEW, record.state)
        self.assertTrue(any("already mapped to another record" in warning for warning in op.warnings), op.warnings)

    def test_switch_on_an_ambiguous_name_is_left_new_with_a_warning(self):
        rename(self.asset_b, self.old_name)
        rename(Product.objects.get(id=self.asset_b.id), "Pro Asset B Renamed")
        switch(on=True)
        outcome, record, op = self.auto_map("r-1", self.old_name)
        self.assertEqual(("skipped", RecordState.NEW), (outcome, record.state))
        self.assertTrue(any(f"{self.old_name} was a name of several assets" in warning for warning in op.warnings),
                        op.warnings)
        self.assertFalse(Product.objects.filter(name=self.old_name).exists())
