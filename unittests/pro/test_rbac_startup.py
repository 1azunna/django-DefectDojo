"""
RBAC start-up (R1b): ``ready()`` installs the shadow only when ``DD_PRO_RBAC_ENABLED`` is set, and with it unset nothing
is installed or connected; until the switch-over has run RBAC fails closed (superusers only), which the deployment
check ``pro_rbac.E002`` and a superuser banner report.
"""
from django.apps import apps
from django.core import checks
from django.test import override_settings
from django.urls import reverse

from dojo.authorization import authorization as oss_authorization
from dojo.authorization.roles_permissions import Permissions
from dojo.authorization.serializer_guards import AuthorizedUsersMemberGuardMixin
from dojo.pro.rbac import checks as rbac_checks
from dojo.pro.rbac import mirror, shadow
from dojo.pro.rbac.models import RbacState
from dojo.pro.shell import banners
from dojo.product.queries import get_authorized_products
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld, mark_switched_over

# The RBAC receivers when installed: 5 mirrored models x 4 signals, the guard on 2 through tables, access eviction on
# 6 models x 2 signals, role-map eviction on 3 role models x 2 signals (R2), history on 7 adopted models x 2 signals
# the organization creator's Owner membership (R3), the last-Owner guard on 5 membership models x 2 (pro and shell) and
# the default group of new users on User and Dojo_User (R4), and turning a deleted group's content off (R5a).
ALL_RECEIVERS = 5 * 4 + 2 + 6 * 2 + 3 * 2 + 7 * 2 + 1 + 5 * 2 + 2 + 1


class ReadyTest(DojoTestCase):

    def test_process_mode_follows_the_setting(self):
        # The real ready() of this test process: installed exactly when the run has DD_PRO_RBAC_ENABLED set.
        from django.conf import settings  # noqa: PLC0415 -- read here, after any override is gone

        if settings.PRO_RBAC_ENABLED:
            self.assertTrue(shadow.is_installed())
            self.assertEqual(shadow.oss_bindings(), [])
            self.assertEqual(len(mirror.connected_receivers()), ALL_RECEIVERS)
        else:
            self.assertFalse(shadow.is_installed())
            self.assertEqual(mirror.connected_receivers(), [])
            self.assertNotIn(rbac_checks.banner, banners._PROVIDERS)

    def test_ready_installs_only_when_enabled(self):
        config = apps.get_app_config("pro_rbac")
        was_installed = shadow.is_installed()
        with override_settings(PRO_RBAC_ENABLED=False):
            config.ready()
        self.assertEqual(shadow.is_installed(), was_installed)
        if was_installed:
            return  # a DD_PRO_RBAC_ENABLED run: the process is installed for good
        self.assertEqual(mirror.connected_receivers(), [])
        self.assertNotIn(rbac_checks.banner, banners._PROVIDERS)
        self.assertEqual(oss_authorization.user_has_permission.__module__, "dojo.authorization.authorization")

        self.addCleanup(banners.unregister, rbac_checks.banner)
        self.addCleanup(shadow.uninstall)
        with override_settings(PRO_RBAC_ENABLED=True):
            config.ready()
        self.assertTrue(shadow.is_installed())
        self.assertEqual(shadow.oss_bindings(), [])
        self.assertEqual(len(mirror.connected_receivers()), ALL_RECEIVERS)
        self.assertIn(rbac_checks.banner, banners._PROVIDERS)


@override_settings(PRO_RBAC_ENABLED=True)
class FailClosedTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world("rcf")

    def test_only_superusers_have_access_until_the_switch_over(self):
        RbacState.objects.all().delete()
        owner, global_owner = self.direct["Owner"], self.global_owner
        for user in (owner, global_owner, self.global_group_maintainer, self.staff):
            self.assertFalse(oss_authorization.user_has_permission(user, self.a1, Permissions.Product_View), user)
            self.assertEqual(list(get_authorized_products(Permissions.Product_View, user=user)), [], user)
        self.assertFalse(oss_authorization.user_is_superuser_or_global_owner(global_owner))
        self.assertFalse(oss_authorization.user_has_global_permission(global_owner, Permissions.Product_Type_Add))
        self.assertTrue(oss_authorization.user_has_permission(self.admin, self.a1, Permissions.Product_Delete))

        mark_switched_over()
        self.assertTrue(oss_authorization.user_has_permission(owner, self.a1, Permissions.Product_Delete))
        self.assertEqual(list(get_authorized_products(Permissions.Product_View, user=owner)), [self.a1])
        self.assertTrue(oss_authorization.user_is_superuser_or_global_owner(global_owner))


class SwitchOverCheckTest(DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        from dojo.models import Dojo_User  # noqa: PLC0415 -- test-only import

        cls.admin = Dojo_User.objects.create(username="rck-admin", is_superuser=True, is_staff=True)
        cls.staff = Dojo_User.objects.create(username="rck-staff", is_staff=True)

    def e002(self, **kwargs):
        return [m.id for m in checks.run_checks(**kwargs) if m.id == "pro_rbac.E002"]

    def test_e002_is_a_deployment_error_while_the_switch_over_is_pending(self):
        with override_settings(PRO_RBAC_ENABLED=False):
            self.assertEqual(self.e002(include_deployment_checks=True), [])
        with override_settings(PRO_RBAC_ENABLED=True):
            errors = rbac_checks.check_switched_over()
            self.assertEqual([(e.id, e.level) for e in errors], [("pro_rbac.E002", checks.ERROR)])
            self.assertIn("pro_rbac_switch_over", errors[0].hint)
            self.assertEqual(self.e002(include_deployment_checks=True), ["pro_rbac.E002"])
            # Not an ordinary check: those run before migrate in the initializer and before uwsgi and Celery start.
            self.assertEqual(self.e002(), [])
            mark_switched_over()
            self.assertEqual(self.e002(include_deployment_checks=True), [])

    @override_settings(PRO_RBAC_ENABLED=True)
    def test_superusers_see_a_banner_while_the_switch_over_is_pending(self):
        banners.register(rbac_checks.banner)
        self.addCleanup(banners.unregister, rbac_checks.banner)
        text = "RBAC mode is on but the switch-over has not run"

        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse("view_profile")), text)
        self.client.force_login(self.staff)
        self.assertNotContains(self.client.get(reverse("view_profile")), text)
        mark_switched_over()
        self.client.force_login(self.admin)
        self.assertNotContains(self.client.get(reverse("view_profile")), text)


class UninstallTest(DojoTestCase):

    def test_uninstall_disconnects_the_mirror_and_restores_api_validation(self):
        if shadow.is_installed():
            return  # a DD_PRO_RBAC_ENABLED run keeps the process installed
        oss_validation = AuthorizedUsersMemberGuardMixin._validate_authorized_users_change
        shadow.install()
        self.addCleanup(shadow.uninstall)
        self.assertIsNot(AuthorizedUsersMemberGuardMixin._validate_authorized_users_change, oss_validation)
        self.assertEqual(len(mirror.connected_receivers()), ALL_RECEIVERS)
        shadow.uninstall()
        self.assertIs(AuthorizedUsersMemberGuardMixin._validate_authorized_users_change, oss_validation)
        self.assertEqual(mirror.connected_receivers(), [])
