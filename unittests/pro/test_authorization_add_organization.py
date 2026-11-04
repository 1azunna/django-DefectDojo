"""The OSS dojo.add_product_type carve-out in user_has_global_permission (fork-local fix)."""
from django.contrib.auth.models import Permission
from django.urls import reverse

from dojo.authorization.authorization import user_has_global_permission
from dojo.authorization.roles_permissions import Action, Permissions
from dojo.models import Dojo_User, Product_Type
from unittests.dojo_test_case import DojoTestCase


def grant_add_product_type(user):
    user.user_permissions.add(Permission.objects.get(content_type__app_label="dojo", codename="add_product_type"))
    return Dojo_User.objects.get(pk=user.pk)  # a fresh instance: has_perm caches per instance


class AddOrganizationPermissionTest(DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.granted = grant_add_product_type(Dojo_User.objects.create(username="ao-granted"))
        cls.plain = Dojo_User.objects.create(username="ao-plain")

    def test_global_permission_honours_add_product_type_for_the_enum(self):
        granted = Dojo_User.objects.get(pk=self.granted.pk)
        plain = Dojo_User.objects.get(pk=self.plain.pk)
        self.assertFalse(granted.is_staff or granted.is_superuser)
        self.assertTrue(user_has_global_permission(granted, Permissions.Product_Type_Add))
        self.assertTrue(user_has_global_permission(granted, "add"))
        self.assertFalse(user_has_global_permission(plain, Permissions.Product_Type_Add))
        self.assertFalse(user_has_global_permission(plain, "add"))
        # The carve-out is the Add Organization permission only.
        self.assertFalse(user_has_global_permission(granted, Permissions.Product_Type_Delete))
        self.assertFalse(user_has_global_permission(granted, Permissions.Product_Type_Edit))
        self.assertFalse(user_has_global_permission(granted, Action.SuperuserOnly))

    def test_add_organization_view_allows_django_add_product_type(self):
        url = reverse("add_product_type")
        self.client.force_login(self.granted)
        self.assertEqual(200, self.client.get(url).status_code)
        response = self.client.post(url, {"name": "Granted Org", "description": "d"})
        self.assertRedirects(response, reverse("product_type"), fetch_redirect_response=False)
        self.assertTrue(Product_Type.objects.filter(name="Granted Org").exists())

        # Without the permission: the OSS refusal (dojo.views.custom_unauthorized_view renders 403.html with 400).
        self.client.force_login(self.plain)
        for response in (self.client.get(url), self.client.post(url, {"name": "Plain Org", "description": "d"})):
            self.assertEqual(400, response.status_code)
            self.assertTemplateUsed(response, "403.html")
        self.assertFalse(Product_Type.objects.filter(name="Plain Org").exists())
