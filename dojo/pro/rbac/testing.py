"""
Running upstream test suites with RBAC on (build plan §4.2), to triage which tests behave differently by design.

``DD_PRO_RBAC_ENABLED=True ./run-pro-unittest.sh <key> <labels>`` forwards the setting into the test process, so the
real ``ready()`` installs the shadow, and selects ``SwitchedOverTestRunner``. Upstream fixtures and ``setUpTestData``
describe a legacy instance, so for every ``django.test.TestCase`` class outside ``unittests.pro`` the runner switches
over once the class's data is in place, as the initializer would on an upgraded instance: it runs the class set-up with
the ``authorized_users`` guard open (legacy data may write the list), then ``switch_over()`` inside the class
transaction, which rolls it back with the class. Writes to ``authorized_users`` in a test's ``setUp`` or body are then
refused, by design. Pro test classes manage their own ``RbacState``, and ``TransactionTestCase`` classes are not
switched over (they fail closed: superusers only).
"""
from contextvars import ContextVar

from django.test import TestCase
from django.test.runner import DiscoverRunner
from django.test.utils import iter_test_cases

from dojo.pro.rbac import mirror, mode

_in_class_setup = ContextVar("pro_rbac_in_class_setup", default=False)


def _switch_over_after_set_up(cls):
    if "_pro_rbac_switch_over" in cls.__dict__:
        return
    original = cls.setUpClass.__func__

    def set_up_class(klass):
        if _in_class_setup.get():
            # A subclass's wrapped set-up reached this one through super(): it switches over once, at the end.
            original(klass)
            return
        from dojo.pro.rbac.switch_over import switch_over  # noqa: PLC0415 -- lazy import, app registry

        token = _in_class_setup.set(True)
        try:
            with mirror.mirroring():
                original(klass)
            try:
                switch_over(by=f"test runner: {klass.__qualname__}")
            except BaseException:
                klass._rollback_atomics(klass.cls_atomics)
                raise
        finally:
            _in_class_setup.reset(token)

    cls.setUpClass = classmethod(set_up_class)
    cls._pro_rbac_switch_over = True


class SwitchedOverTestRunner(DiscoverRunner):
    def build_suite(self, *args, **kwargs):
        suite = super().build_suite(*args, **kwargs)
        if mode.enabled():
            for cls in {type(test) for test in iter_test_cases(suite)}:
                if issubclass(cls, TestCase) and not cls.__module__.startswith("unittests.pro."):
                    _switch_over_after_set_up(cls)
        return suite
