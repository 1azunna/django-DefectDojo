"""
Asset Discovery (P8 8.6): Pro's unmanaged-devices page with its empty state. No EDR connector exists in this edition,
so the page lists no device; it is gated like the other Locations pages and, as in Pro, by the connector view
permission.
"""
import re

from django.contrib.auth.models import Permission
from django.test import override_settings
from django.urls import reverse

from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin

KEY = "attack_surface.asset_discovery"
COLUMNS = ["Name", "IP Addresses", "MAC Addresses", "Operating System", "Device Type", "Manufacturer", "Source",
           "How Found", "Confidence", "Onboarding Status", "Last Seen", "State"]


class AssetDiscoveryDevicesTest(PinnedMfaClockMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.create(username="as86-admin", is_superuser=True, is_staff=True)
        cls.staff = Dojo_User.objects.create(username="as86-staff", is_staff=True)
        cls.reader = Dojo_User.objects.create(username="as86-reader")
        org = Product_Type.objects.create(name="AS86 Org")
        Product.objects.create(name="AS86 Asset", prod_type=org, description="a").authorized_users.add(cls.reader)

    def get(self, user):
        self.client.force_login(user)
        return self.client.get(reverse("pro_unmanaged_devices"))

    @staticmethod
    def nav(user):
        return [node["key"] for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))
                if node["key"].startswith("attack_surface.")]

    def test_page_shows_pros_columns_and_the_empty_state(self):
        for user in (self.admin, self.staff):
            with self.subTest(user=user.username):
                response = self.get(user)
                self.assertEqual(200, response.status_code)
                content = response.content.decode()
                self.assertEqual(COLUMNS, [re.sub(r"\s+", " ", th).strip()
                                           for th in re.findall(r"<th(?:\s[^>]*)?>(.*?)</th>", content, re.DOTALL)])
                self.assertContains(response, "No devices found.")
                self.assertContains(response, "Asset Discovery")

    def test_user_without_connector_view_is_denied_and_has_no_item(self):
        response = self.get(self.reader)
        self.assertIn(response.status_code, (400, 403))
        self.assertNotContains(response, "No devices found.", status_code=response.status_code)
        self.assertNotIn(KEY, self.nav(self.reader))

    def test_user_granted_the_connector_view_permission_sees_the_page_and_the_item(self):
        granted = Dojo_User.objects.create(username="as86-granted")
        granted.user_permissions.add(Permission.objects.get(codename="view_upstreamconnector",
                                                            content_type__app_label="pro_connectors"))
        granted = Dojo_User.objects.get(pk=granted.pk)  # fresh permission cache
        self.assertFalse(granted.is_staff or granted.is_superuser)
        self.assertEqual(200, self.get(granted).status_code)
        self.assertIn(KEY, self.nav(granted))

    def test_item_sits_between_certificates_and_components(self):
        for user in (self.admin, self.staff):
            with self.subTest(user=user.username):
                keys = self.nav(user)
                index = keys.index(KEY)
                self.assertEqual(["attack_surface.certificates", KEY, "attack_surface.components"],
                                 keys[index - 1:index + 2])
        node = next(node for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=self.admin))
                    if node["key"] == KEY)
        self.assertEqual(("Asset Discovery", reverse("pro_unmanaged_devices")), (node["label"], node["href"]))

    def test_locations_off_hides_the_item_and_the_page_is_404(self):
        with override_settings(V3_FEATURE_LOCATIONS=False):
            self.assertNotIn(KEY, self.nav(self.admin))
            self.assertEqual(404, self.get(self.admin).status_code)
            self.assertEqual(404, self.get(self.reader).status_code)

    def test_post_is_refused(self):
        self.client.force_login(self.admin)
        self.assertEqual(405, self.client.post(reverse("pro_unmanaged_devices")).status_code)
