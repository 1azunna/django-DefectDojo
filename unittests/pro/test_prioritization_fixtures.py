"""Shared test data for the prioritization and diagnostics tests (no tests here)."""
from django.utils import timezone

from dojo.models import Dojo_User, Engagement, Finding, Product, Product_Type, Test, Test_Type
from dojo.pro.prioritization.models import PrioritizationEngine
from dojo.vulnerability.models import FindingVulnerabilityReference, Vulnerability


class ProWorldMixin:

    """Two assets in one product type, a superuser, a reader of asset A only, and an outsider."""

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="pro-admin", is_superuser=True, is_staff=True)
        cls.reader = Dojo_User.objects.create(username="pro-reader")
        cls.outsider = Dojo_User.objects.create(username="pro-outsider")
        cls.staff = Dojo_User.objects.create(username="pro-staff", is_staff=True)
        cls.test_type, _ = Test_Type.objects.get_or_create(name="Pro Unit Scan")
        cls.prod_type = Product_Type.objects.create(name="Pro PT")
        cls.asset_a = Product.objects.create(name="Pro Asset A", prod_type=cls.prod_type, description="a",
                                             business_criticality="very high", internet_accessible=True)
        cls.asset_b = Product.objects.create(name="Pro Asset B", prod_type=cls.prod_type, description="b")
        cls.asset_a.authorized_users.add(cls.reader)
        cls.test_a = cls.make_test(cls.asset_a)
        cls.test_b = cls.make_test(cls.asset_b)
        cls.default_engine = PrioritizationEngine.objects.get(is_default=True)

    @classmethod
    def make_test(cls, product):
        engagement = Engagement.objects.create(name=f"Eng {product.name}", product=product,
                                               target_start=timezone.now(), target_end=timezone.now())
        return Test.objects.create(engagement=engagement, test_type=cls.test_type, scan_type=cls.test_type.name,
                                   target_start=timezone.now(), target_end=timezone.now())

    @classmethod
    def make_finding(cls, test, severity="High", *, title=None, active=True, cves=(), **fields):
        finding = Finding(test=test, title=title or f"{severity} finding", severity=severity, reporter=cls.admin,
                          active=active, verified=True, description="d", mitigation="m", impact="i", **fields)
        finding.save_no_options()
        for order, cve in enumerate(cves):
            vulnerability, _ = Vulnerability.objects.get_or_create(vulnerability_id=cve)
            FindingVulnerabilityReference.objects.get_or_create(finding=finding, vulnerability=vulnerability,
                                                                defaults={"order": order})
        return finding

    @classmethod
    def make_engine(cls, name="Strict", **overrides):
        values = {
            "name": name, "description": "test engine", "low_risk_threshold": 10.0, "medium_risk_threshold": 20.0,
            "needs_action_risk_threshold": 30.0, "urgent_risk_threshold": 40.0,
        }
        values.update(overrides)
        return PrioritizationEngine.objects.create(**values)
