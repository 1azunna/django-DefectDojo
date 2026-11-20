"""
RBAC shadow (R1a): with DD_PRO_RBAC_ENABLED unset nothing is replaced; install() replaces every binding of the seven
OSS functions and all 30 registry entries; uninstall() puts every binding back exactly.
"""
import sys
import threading
from types import ModuleType

from django.conf import settings

from dojo.authorization import authorization as oss_authorization
from dojo.authorization import query_filters
from dojo.pro.rbac import authorization as rbac_authorization
from dojo.pro.rbac import shadow
from dojo.pro.rbac.queries import REGISTRY
from unittests.dojo_test_case import DojoTestCase


def _snapshot():
    """Every swept (module, attribute) bound to one of the seven OSS functions, with the object it holds."""
    return {(m, a): v for m, a, v in shadow._bindings(shadow.oss_functions())}


class ShadowOffTest(DojoTestCase):

    def test_setting_unset_leaves_oss_authorization_in_place(self):
        self.assertFalse(settings.PRO_RBAC_ENABLED)
        self.assertFalse(shadow.is_installed())
        self.assertEqual(oss_authorization.user_has_permission.__module__, "dojo.authorization.authorization")
        for name in rbac_authorization.REPLACEMENT_NAMES:
            self.assertEqual(getattr(oss_authorization, name).__module__, "dojo.authorization.authorization", name)
        self.assertEqual(set(REGISTRY), set(query_filters._AUTH_FILTER_REGISTRY))
        self.assertEqual(len(REGISTRY), 30)
        for key in REGISTRY:
            self.assertEqual(query_filters.get_auth_filter(key).__module__, "dojo.authorization.query_registrations",
                             key)


class ShadowInstallTest(DojoTestCase):

    def setUp(self):
        super().setUp()
        self.addCleanup(shadow.uninstall)

    def test_install_leaves_no_oss_binding_and_registers_every_key(self):
        before = _snapshot()
        # The runtime scan covers the binding modules the build plan lists (api_v2.permissions via its star import,
        # template_filters' configuration_permission alias, user.authentication, ...).
        self.assertIn(("dojo.authorization.template_filters", "configuration_permission"), before)
        self.assertIn(("dojo.api_v2.permissions", "user_has_permission"), before)
        shadow.install()
        self.assertEqual(shadow.oss_bindings(), [])
        for (module_name, attribute), original in before.items():
            self.assertIs(getattr(sys.modules[module_name], attribute),
                          getattr(rbac_authorization, original.__name__), (module_name, attribute))
        for key, implementation in REGISTRY.items():
            self.assertIs(query_filters.get_auth_filter(key), implementation, key)
        # Idempotent: a second install records nothing new and changes nothing.
        shadow.install()
        self.assertEqual(shadow.oss_bindings(), [])

    def test_uninstall_restores_every_binding_exactly(self):
        before = _snapshot()
        registry_before = dict(query_filters._AUTH_FILTER_REGISTRY)
        shadow.install()
        # A module imported while installed binds the RBAC function from the patched source module.
        late = ModuleType("dojo.rbac_shadow_late_import_probe")
        late.user_has_permission = oss_authorization.user_has_permission
        sys.modules[late.__name__] = late
        self.addCleanup(sys.modules.pop, late.__name__, None)
        self.assertIs(late.user_has_permission, rbac_authorization.user_has_permission)
        shadow.uninstall()
        after = _snapshot()
        after.pop((late.__name__, "user_has_permission"), None)
        self.assertEqual(after, before)
        self.assertIs(late.user_has_permission, before["dojo.authorization.authorization", "user_has_permission"])
        self.assertEqual(query_filters._AUTH_FILTER_REGISTRY, registry_before)
        self.assertFalse(shadow.is_installed())
        # Modules loaded before install() that import an RBAC function on purpose keep it.
        self.assertIs(sys.modules["dojo.pro.rbac.queries"].user_has_configuration_permission,
                      rbac_authorization.user_has_configuration_permission)


class ShadowLockTest(DojoTestCase):

    """install() and uninstall() are serialized by a re-entrant module lock (R1b calls install() from ready())."""

    def setUp(self):
        super().setUp()
        self.addCleanup(self._uninstall_unless_deadlocked)

    @staticmethod
    def _uninstall_unless_deadlocked():
        # A deadlocked worker would hold the lock forever; a blocking uninstall() here would then hang the whole run.
        if shadow._LOCK.acquire(timeout=5):
            try:
                shadow.uninstall()
            finally:
                shadow._LOCK.release()

    def test_install_waits_while_another_thread_holds_the_lock(self):
        worker = threading.Thread(target=shadow.install, daemon=True)
        shadow._LOCK.acquire()
        try:
            worker.start()
            worker.join(0.5)
            self.assertTrue(worker.is_alive())
            self.assertFalse(shadow.is_installed())
        finally:
            shadow._LOCK.release()
        worker.join(10)
        self.assertFalse(worker.is_alive())
        self.assertTrue(shadow.is_installed())
        self.assertEqual(shadow.oss_bindings(), [])

    def test_lock_holder_may_install_and_uninstall_without_deadlock(self):
        finished = threading.Event()

        def nested():
            with shadow._LOCK:
                shadow.install()
                shadow.uninstall()
            finished.set()

        # A daemon thread, so a deadlock fails this test instead of hanging the run.
        worker = threading.Thread(target=nested, daemon=True)
        worker.start()
        worker.join(10)
        self.assertTrue(finished.is_set())
        self.assertFalse(shadow.is_installed())
