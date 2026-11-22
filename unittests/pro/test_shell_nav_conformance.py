"""
Nav gating conformance, the direction ``test_shell_review`` does not cover: an item the rail hides from a user must
be a page that user cannot open (403, 404, or a redirect away from it). Feature flags are switched on in ``setUp``
so that only permission gating is under test.
"""
from urllib.parse import urlsplit

from django.urls import NoReverseMatch, reverse

from dojo.models import BannerConf, Dojo_User, Product, Product_Type, System_Settings
from dojo.pro.compliance.models import ComplianceSettings
from dojo.pro.shell import services
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures

# Items deliberately hidden from a user, as {"<item key>": "<reason>"}: a page the user could open, or one a start-up
# setting turns off while its URL still reverses. Every entry needs a reason.
HIDDEN_BY_DESIGN: dict[str, str] = {
    "users_permissions.roles": "RBAC mode only: hidden, and a 404 for everyone, while DD_PRO_RBAC_ENABLED is unset "
                               "(unittests.pro.test_rbac_roles.RolesOffTest)",
    "users_permissions.groups": "RBAC mode only: hidden, and a 404 for everyone, while DD_PRO_RBAC_ENABLED is unset "
                                "(unittests.pro.test_rbac_pages.PagesOffTest)",
}

# Every System_Settings field a _setting(...) predicate in dojo/pro/shell/navigation.py reads.
FEATURE_FLAGS = ("enable_calendar", "enable_questionnaires", "enable_finding_sla", "enable_jira", "enable_github",
                 "enable_webhooks_notifications")


def _first_url(item):
    try:
        url = reverse(item.url_names[0])
    except NoReverseMatch:
        return None
    return url + (f"?{item.query}" if item.query else "")


@versioned_fixtures
class ShellNavHiddenMeansDeniedTests(DojoTestCase):
    fixtures = ["dojo_testdata.json"]
    maxDiff = None

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.get(username="admin")
        cls.reader = Dojo_User.objects.create_user(username="shell_conf_reader", password="not-a-real-secret")  # noqa: S106
        cls.staff = Dojo_User.objects.create_user(username="shell_conf_staff", password="not-a-real-secret", is_staff=True)  # noqa: S106
        prod_type = Product_Type.objects.create(name="Shell Conformance PT")
        cls.product = Product.objects.create(name="Shell Conformance Product", description="x", prod_type=prod_type)
        cls.product.authorized_users.add(cls.reader)
        # Created by a data migration on real installs; the Login Banner page 404s without it.
        BannerConf.objects.get_or_create(id=1)

    def setUp(self):
        System_Settings.objects.update(**dict.fromkeys(FEATURE_FLAGS, True))
        # The Regulatory Profiles switch gates CRA Article 14 Reports, the PCI DSS switch Targeted Risk Analyses
        # and PCI Scan Evidence, and the EU Evidence Packs, Certification Catalogs, FDA Cyber Device Pack and Federal
        # Compliance switches their pages, the way a feature flag would; the off states (hidden and a 404) are
        # unittests.pro.test_compliance_cra.CraPagesTest.test_off_hides_the_nav_and_every_page_is_404,
        # unittests.pro.test_compliance_pci.PciSwitchTest.test_off_is_inert,
        # unittests.pro.test_compliance_eu.EuSwitchTest.test_off_is_inert,
        # unittests.pro.test_compliance_certification.CertSwitchTest.test_off_is_inert,
        # unittests.pro.test_compliance_fda.FdaSwitchTest.test_off_is_inert and
        # unittests.pro.test_compliance_fedramp.FedrampSwitchTest.test_off_is_inert.
        ComplianceSettings.objects.update_or_create(pk=1, defaults={"regulatory_profiles_enabled": True,
                                                                    "pci_dss_enabled": True,
                                                                    "eu_evidence_packs_enabled": True,
                                                                    "certification_catalogs_enabled": True,
                                                                    "fda_cyber_device_pack_enabled": True,
                                                                    "federal_compliance_enabled": True})

    def _hidden_reversible(self, user):
        shown = {node["key"] for _section, node in services.iter_leaves(services.build_nav(user=user))}
        hidden = []
        for _section_key, item in services.registry_leaves():
            url = _first_url(item)
            if url is not None and item.key not in shown and item.key not in HIDDEN_BY_DESIGN:
                hidden.append((item.key, url))
        return hidden

    def _opened_hidden_items(self, user):
        """Hidden items the user can nevertheless open: anything but a denial or a redirect away from the page."""
        self.client.force_login(user)
        login = reverse("login")
        opened = []
        for key, url in self._hidden_reversible(user):
            response = self.client.get(url)
            status = response.status_code
            if status in {403, 404}:
                continue
            # OSS handler403 (dojo.views.custom_unauthorized_view) renders 403.html with status 400.
            if status == 400 and "403.html" in {t.name for t in response.templates}:
                continue
            if status in {301, 302}:
                location = urlsplit(response["Location"]).path
                if location.startswith(login) or location != urlsplit(url).path:
                    continue
            opened.append((key, url, status))
        return opened

    def test_plain_user_hidden_items_are_denied(self):
        self.assertTrue(self._hidden_reversible(self.reader))  # configuration pages are hidden from a reader
        self.assertEqual([], self._opened_hidden_items(self.reader))

    def test_staff_hidden_items_are_denied(self):
        self.assertEqual([], self._opened_hidden_items(self.staff))

    def test_superuser_sees_every_reversible_item(self):
        self.assertEqual([], self._hidden_reversible(self.admin))
