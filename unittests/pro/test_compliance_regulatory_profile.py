"""Regulatory Profile (pro_compliance, PRO-FEATURE-MAP 6.1): validation, the switch, the asset card and page, the API."""
import csv
import io
import re
from datetime import date

import crum
from django.apps import apps
from django.contrib.auth.models import AnonymousUser
from django.core.exceptions import ValidationError
from django.db import connection
from django.template import Context, Template
from django.test import Client, RequestFactory, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from rest_framework.test import APIClient

from dojo.models import Dojo_User, Product, Product_Type, SLA_Configuration
from dojo.pro.compliance import queries, regulatory, services
from dojo.pro.compliance.constants import PROFILES_DISABLED, CraProductClass, Scope
from dojo.pro.compliance.models import ComplianceSettings, RegulatoryProfile, ScanCadencePolicy
from dojo.pro.prioritization import sla
from dojo.pro.prioritization.models import CriticalitySLAMapping
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_governance_audit import assert_denied

# pghistory prepends "SELECT set_config(...);" to statements run inside a history context, so a write can follow a ";".
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
CARD = 'data-pro-card="regulatory_profile"'
LIST = "/api/v2/regulatory_profiles/"


def detail(profile_id):
    return f"{LIST}{profile_id}/"


def enable(*, on=True):
    ComplianceSettings.objects.update_or_create(pk=1, defaults={"regulatory_profiles_enabled": on})


def form_data(**values):
    data = {"cra_product_class": CraProductClass.NOT_APPLICABLE, "support_period_end": "", "security_contact": "",
            "cvd_policy_url": "", "notes": ""}
    data.update(values)
    return data


def api_for(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


class RegulatoryWorld:

    """A superuser, a staff user, an OSS authorized user of asset A, an outsider; assets A and B (hidden from both)."""

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="rp-admin", is_superuser=True, is_staff=True)
        cls.staff = Dojo_User.objects.create(username="rp-staff", is_staff=True)
        cls.member = Dojo_User.objects.create(username="rp-member")
        cls.outsider = Dojo_User.objects.create(username="rp-outsider")
        cls.org = Product_Type.objects.create(name="RP Org")
        cls.asset_a = Product.objects.create(name="RP Asset A", prod_type=cls.org, description="a",
                                             business_criticality="low")
        cls.asset_b = Product.objects.create(name="RP Hidden Asset B", prod_type=cls.org, description="b",
                                             business_criticality="very high")
        cls.asset_a.authorized_users.add(cls.member)


class RegulatoryProfileServiceTest(RegulatoryWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_contacts_and_urls_are_validated(self):
        for contact in ("psirt@example.com", "https://example.com/security", "http://example.com/report"):
            with self.subTest(contact=contact):
                profile = regulatory.save_profile(self.asset_a, {"security_contact": contact}, self.admin)
                self.assertEqual(contact, profile.security_contact)
        for contact in ("not a contact", "javascript:alert(1)", "ftp://example.com/x", "psirt@", "mailto:a@b.c"):
            with self.subTest(contact=contact), self.assertRaises(ValidationError) as caught:
                regulatory.save_profile(self.asset_a, {"security_contact": contact}, self.admin)
            self.assertIn("security_contact", caught.exception.message_dict)
        for url in ("javascript:alert(1)", "ftp://example.com/cvd", "example.com/cvd"):
            with self.subTest(url=url), self.assertRaises(ValidationError) as caught:
                regulatory.save_profile(self.asset_a, {"cvd_policy_url": url}, self.admin)
            self.assertIn("cvd_policy_url", caught.exception.message_dict)
        with self.assertRaises(ValidationError):
            regulatory.save_profile(self.asset_a, {"cra_product_class": "class_3"}, self.admin)
        # A refused save leaves the stored profile as it was.
        stored = RegulatoryProfile.objects.get(product=self.asset_a)
        self.assertEqual(("http://example.com/report", "", CraProductClass.NOT_APPLICABLE),
                         (stored.security_contact, stored.cvd_policy_url, stored.cra_product_class))

    def test_defaults_scope_and_audit(self):
        unsaved = regulatory.profile_of(self.asset_a)
        self.assertIsNone(unsaved.pk)
        self.assertEqual((False, CraProductClass.NOT_APPLICABLE, False),
                         (unsaved.supports_critical_or_important_function, unsaved.cra_product_class,
                          unsaved.in_cra_scope))
        self.assertFalse(RegulatoryProfile.objects.exists(), "reading the defaults creates nothing")
        profile = regulatory.save_profile(self.asset_a, {"cra_product_class": CraProductClass.IMPORTANT_CLASS_1,
                                                         "support_period_end": date(2031, 12, 31)}, self.admin)
        self.assertTrue(profile.in_cra_scope)
        regulatory.save_profile(self.asset_a, {"supports_critical_or_important_function": True}, self.member)
        self.assertEqual(1, RegulatoryProfile.objects.filter(product=self.asset_a).count())
        events = list(apps.get_model("pro_compliance", "RegulatoryProfileEvent").objects.filter(pgh_obj_id=profile.pk)
                      .order_by("pgh_id").values_list("pgh_label", "updated_by_id",
                                                     "supports_critical_or_important_function"))
        self.assertEqual([("insert", self.admin.pk, False), ("update", self.member.pk, True)], events)
        regulatory.set_profiles_enabled(enabled=True, user=self.admin)
        self.assertTrue(queries.profiles_enabled())
        self.assertEqual([("insert", True, self.admin.pk)], list(
            apps.get_model("pro_compliance", "ComplianceSettingsEvent").objects.values_list("pgh_label", "regulatory_profiles_enabled",
                                                                   "updated_by_id")))


class ComplianceSettingsRequestCacheTest(DojoTestCase):

    """A save of the settings drops the current request's cached read, so the rest of that request sees the save."""

    def test_a_save_in_the_same_request_is_seen_by_for_request(self):
        request = RequestFactory().get("/")
        crum.set_current_request(request)
        self.addCleanup(crum.set_current_request, None)
        self.assertFalse(ComplianceSettings.for_request(request).regulatory_profiles_enabled)
        settings_row = ComplianceSettings.load()
        settings_row.pk = 1
        settings_row.regulatory_profiles_enabled = True
        settings_row.save()
        self.assertTrue(ComplianceSettings.for_request(request).regulatory_profiles_enabled)
        # Another request's cache is not this save's business, and a save with no current request still works
        crum.set_current_request(None)
        settings_row.regulatory_profiles_enabled = False
        settings_row.save()
        self.assertFalse(ComplianceSettings.for_request(None).regulatory_profiles_enabled)


class RegulatoryProfilePagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, RegulatoryWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def page(self, product):
        return reverse("pro_regulatory_profile", args=[product.id])

    def test_off_by_default_hides_the_card_and_the_page(self):
        self.assertFalse(queries.profiles_enabled())
        self.client.force_login(self.admin)
        response = self.client.get(reverse("view_product", args=[self.asset_a.id]))
        self.assertEqual(200, response.status_code)
        self.assertNotContains(response, CARD)
        self.assertEqual(404, self.client.get(self.page(self.asset_a)).status_code)
        self.assertEqual(404, self.client.post(self.page(self.asset_a), form_data()).status_code)
        self.assertFalse(RegulatoryProfile.objects.exists())

    def test_card_and_page_follow_view_and_edit_permission(self):
        enable()
        regulatory.save_profile(self.asset_a, {"cra_product_class": CraProductClass.CRITICAL,
                                               "security_contact": "psirt@example.com"}, self.admin)
        for user in (self.admin, self.member):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                card = self.client.get(reverse("view_product", args=[self.asset_a.id]))
                self.assertContains(card, CARD)
                self.assertContains(card, "psirt@example.com")
                self.assertContains(card, f'href="{self.page(self.asset_a)}" data-pro-regulatory-action="edit"')
                page = self.client.get(self.page(self.asset_a))
                self.assertEqual(200, page.status_code)
                self.assertTrue(page.context["editable"])
                self.assertContains(page, "data-pro-regulatory-form")
        # Hidden assets are a 404 for both the page and a save, and nothing is written.
        self.client.force_login(self.member)
        self.assertEqual(404, self.client.get(self.page(self.asset_b)).status_code)
        self.assertEqual(404, self.client.post(self.page(self.asset_b), form_data(notes="x")).status_code)
        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.get(self.page(self.asset_a)).status_code)
        self.assertEqual(404, self.client.post(self.page(self.asset_a), form_data(notes="x")).status_code)
        self.assertFalse(RegulatoryProfile.objects.filter(product=self.asset_b).exists())
        self.assertEqual("", RegulatoryProfile.objects.get(product=self.asset_a).notes)

    def test_save_validates_and_never_takes_the_asset_from_the_post(self):
        enable()
        self.client.force_login(self.member)
        response = self.client.post(self.page(self.asset_a), form_data(cvd_policy_url="javascript:alert(1)",
                                                                       security_contact="nobody"))
        self.assertEqual(200, response.status_code)
        self.assertEqual({"cvd_policy_url", "security_contact"}, set(response.context["form"].errors))
        self.assertFalse(RegulatoryProfile.objects.exists())
        response = self.client.post(self.page(self.asset_a), form_data(
            product=self.asset_b.id, supports_critical_or_important_function="on",
            cra_product_class=CraProductClass.IMPORTANT_CLASS_2, support_period_end="2030-06-30",
            security_contact="https://example.com/security", cvd_policy_url="https://example.com/cvd",
            sla_locked="on", notes="Assessed by the product team."))
        self.assertRedirects(response, self.page(self.asset_a))
        profile = RegulatoryProfile.objects.get()
        self.assertEqual((self.asset_a.id, True, CraProductClass.IMPORTANT_CLASS_2, date(2030, 6, 30), True,
                          self.member.id),
                         (profile.product_id, profile.supports_critical_or_important_function,
                          profile.cra_product_class, profile.support_period_end, profile.sla_locked,
                          profile.updated_by_id))

    def test_post_requires_csrf_and_get_writes_nothing(self):
        enable()
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.admin)
        self.assertEqual(403, strict.post(self.page(self.asset_a), form_data(notes="x")).status_code)
        self.assertEqual(403, strict.post(reverse("pro_regulatory_settings"), {}).status_code)
        self.assertFalse(RegulatoryProfile.objects.exists())
        self.assertTrue(queries.profiles_enabled())
        for user in (self.admin, self.member):
            self.client.force_login(user)
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(self.page(self.asset_a)).status_code)
                self.assertEqual(200, self.client.get(reverse("view_product", args=[self.asset_a.id])).status_code)
            writes = [q["sql"][:120] for q in ctx.captured_queries
                      if WRITE.search(q["sql"]) and "django_session" not in q["sql"]]
            self.assertEqual([], writes, user.username)
        self.assertFalse(RegulatoryProfile.objects.exists())

    def test_settings_are_superuser_only(self):
        url = reverse("pro_regulatory_settings")
        for user in (self.staff, self.member):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                assert_denied(self, self.client.get(url))
                assert_denied(self, self.client.post(url, {"regulatory_profiles_enabled": "on"}))
        self.assertFalse(queries.profiles_enabled())
        self.client.force_login(self.admin)
        self.assertEqual(200, self.client.get(url).status_code)
        self.assertRedirects(self.client.post(url, {"regulatory_profiles_enabled": "on"}), url)
        self.assertTrue(queries.profiles_enabled())
        self.assertEqual(self.admin.pk, ComplianceSettings.objects.get(pk=1).updated_by_id)
        self.assertRedirects(self.client.post(url, {}), url)
        self.assertFalse(queries.profiles_enabled())

    def test_asset_page_query_count_is_bounded(self):
        enable()
        self.client.force_login(self.member)
        url = reverse("view_product", args=[self.asset_a.id])
        self.client.get(url)  # warm caches that the OSS page fills once
        with CaptureQueriesContext(connection) as without:
            self.client.get(url)
        regulatory.save_profile(self.asset_a, {"notes": "n"}, self.admin)
        with CaptureQueriesContext(connection) as with_profile:
            self.assertContains(self.client.get(url), CARD)
        self.assertEqual(len(without.captured_queries), len(with_profile.captured_queries))
        enable(on=False)
        with CaptureQueriesContext(connection) as off:
            self.assertNotContains(self.client.get(url), CARD)
        # Off: only the switch is read (no profile or permission query).
        self.assertLess(len(off.captured_queries), len(with_profile.captured_queries))


def card_request(user):
    request = RequestFactory().get("/")
    request.user = user
    return request


def render_card(user, product, request=None):
    """The OSS asset page's `Pro:` line on its own: the card tag with a request for ``user``."""
    return Template(OSS_CARD_LINE).render(Context({"request": request or card_request(user), "prod": product}))


# The one line dojo/templates/dojo/view_product_details.html carries (owner approval 2026-12-02)
OSS_CARD_LINE = "{% load pro_compliance %}{% regulatory_profile_card prod %}{# Pro: Regulatory Profile card #}"
SETTINGS_TABLE = '"pro_compliance_compliancesettings"'


class RegulatoryProfileOssLineTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, RegulatoryWorld, DojoTestCase):

    """
    The approved `Pro:` line on the OSS asset page (owner decision 2026-12-02): the card shows while the switch is on
    and the viewer may see the asset; with the switch off it renders nothing and costs the OSS page one query, the
    setting's primary-key read.
    """

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_switch_off_the_line_renders_nothing_and_reads_only_the_setting(self):
        for stored in (False, True):  # no settings row at all, and a saved row with the switch off
            if stored:
                enable(on=False)
            for user in (self.admin, self.member):
                with self.subTest(stored=stored, user=user.username), \
                        CaptureQueriesContext(connection) as captured:
                    self.assertEqual("", render_card(user, self.asset_a).strip())
                sql = [q["sql"] for q in captured.captured_queries]
                self.assertEqual(1, len(sql), sql)
                self.assertIn(f"FROM {SETTINGS_TABLE}", sql[0])
        # The read is kept on the request: the shell's nav and the card share it
        request = card_request(self.member)
        render_card(self.member, self.asset_a, request)
        with self.assertNumQueries(0):
            self.assertEqual("", render_card(self.member, self.asset_a, request).strip())
        with CaptureQueriesContext(connection) as anonymous:
            self.assertEqual("", render_card(AnonymousUser(), self.asset_a).strip())
        self.assertEqual([], anonymous.captured_queries, "no query for a page without a signed-in user")

    def test_switch_off_the_asset_page_has_no_card_and_one_compliance_query(self):
        url = reverse("view_product", args=[self.asset_a.id])
        self.client.force_login(self.member)
        self.client.get(url)  # warm the caches the OSS page fills once
        with CaptureQueriesContext(connection) as off:
            response = self.client.get(url)
        self.assertEqual(200, response.status_code)
        self.assertNotContains(response, "pro-regulatory-profile")
        self.assertNotContains(response, reverse("pro_regulatory_profile", args=[self.asset_a.id]))
        compliance = [q["sql"] for q in off.captured_queries if '"pro_compliance_' in q["sql"]]
        self.assertEqual(1, len(compliance), compliance)
        self.assertIn(f"FROM {SETTINGS_TABLE}", compliance[0])
        enable()
        with CaptureQueriesContext(connection) as on:
            self.assertContains(self.client.get(url), CARD)
        # On, the card also reads the profile (and may check edit permission); off reads neither.
        self.assertLess(len(off.captured_queries), len(on.captured_queries))
        self.assertTrue(any('"pro_compliance_regulatoryprofile"' in q["sql"] for q in on.captured_queries))

    def test_card_follows_the_switch_and_view_permission(self):
        url = reverse("view_product", args=[self.asset_a.id])
        enable()
        for user in (self.admin, self.member):
            with self.subTest(user=user.username, switch="on"):
                self.client.force_login(user)
                self.assertContains(self.client.get(url), CARD)
        self.client.force_login(self.outsider)
        outsider = self.client.get(url)
        self.assertNotEqual(200, outsider.status_code)
        self.assertNotIn(CARD, outsider.content.decode())
        enable(on=False)
        for user in (self.admin, self.member):
            with self.subTest(user=user.username, switch="off"):
                self.client.force_login(user)
                response = self.client.get(url)
                self.assertEqual(200, response.status_code)
                self.assertNotContains(response, CARD)


class RegulatoryProfileApiTest(PinnedRulesListenerMixin, RegulatoryWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_every_route_is_403_while_disabled(self):
        profile = regulatory.save_profile(self.asset_a, {}, self.admin)
        api = api_for(self.admin)
        responses = [api.get(LIST), api.post(LIST, {"product": self.asset_b.id}, format="json"),
                     api.get(detail(profile.id)), api.patch(detail(profile.id), {"notes": "x"}, format="json"),
                     api.put(detail(profile.id), {"product": self.asset_a.id}, format="json"),
                     api.delete(detail(profile.id))]
        for response in responses:
            with self.subTest(method=response.request["REQUEST_METHOD"]):
                self.assertEqual(403, response.status_code)
                self.assertEqual(PROFILES_DISABLED, response.json()["detail"])
        self.assertEqual("", RegulatoryProfile.objects.get().notes)
        self.assertFalse(RegulatoryProfile.objects.filter(product=self.asset_b).exists())
        self.assertIn(APIClient().get(LIST).status_code, (401, 403))

    def test_crud(self):
        enable()
        api = api_for(self.admin)
        created = api.post(LIST, {"product": self.asset_a.id, "cra_product_class": "important_class_1",
                                  "supports_critical_or_important_function": True,
                                  "support_period_end": "2032-01-31", "security_contact": "psirt@example.com",
                                  "cvd_policy_url": "https://example.com/cvd", "notes": "n"}, format="json")
        self.assertEqual(201, created.status_code, created.content)
        body = created.json()
        self.assertEqual({"id", "product", "product_name", "supports_critical_or_important_function",
                          "cra_product_class", "support_period_end", "security_contact", "cvd_policy_url",
                          "sla_locked", "notes", "created_at", "updated_at"}, set(body))
        self.assertEqual((self.asset_a.id, "RP Asset A", "important_class_1", "2032-01-31", True),
                         (body["product"], body["product_name"], body["cra_product_class"],
                          body["support_period_end"], body["supports_critical_or_important_function"]))
        url = detail(body["id"])
        self.assertEqual(400, api.post(LIST, {"product": self.asset_a.id}, format="json").status_code)
        bad = api.patch(url, {"cvd_policy_url": "javascript:alert(1)", "security_contact": "nobody"}, format="json")
        self.assertEqual(400, bad.status_code)
        self.assertEqual({"cvd_policy_url", "security_contact"}, set(bad.json()) - {"message", "pro"})
        self.assertEqual(400, api.patch(url, {"product": self.asset_b.id}, format="json").status_code)
        patched = api.patch(url, {"sla_locked": True, "cra_product_class": "critical"}, format="json")
        self.assertEqual((200, True, "critical", "n"), (patched.status_code, patched.json()["sla_locked"],
                                                        patched.json()["cra_product_class"], patched.json()["notes"]))
        put = api.put(url, {"product": self.asset_a.id, "notes": "replaced"}, format="json")
        self.assertEqual(200, put.status_code, put.content)
        # DRF's PUT: fields left out keep their stored values.
        self.assertEqual(("replaced", "critical", True), (put.json()["notes"], put.json()["cra_product_class"],
                                                          put.json()["sla_locked"]))
        listed = api.get(LIST, {"product": self.asset_a.id}).json()
        self.assertEqual([body["id"]], [row["id"] for row in listed["results"]])
        self.assertEqual([], api.get(LIST, {"product": self.asset_b.id}).json()["results"])
        self.assertEqual(self.admin.pk, RegulatoryProfile.objects.get().updated_by_id)
        self.assertEqual(204, api.delete(url).status_code)
        self.assertFalse(RegulatoryProfile.objects.exists())

    def test_scoped_to_viewable_assets_and_edit_permission(self):
        enable()
        visible = regulatory.save_profile(self.asset_a, {"notes": "a"}, self.admin)
        hidden = regulatory.save_profile(self.asset_b, {"notes": "b"}, self.admin)
        member = api_for(self.member)
        self.assertEqual([visible.id], [row["id"] for row in member.get(LIST).json()["results"]])
        self.assertEqual(404, member.get(detail(hidden.id)).status_code)
        self.assertEqual(404, member.patch(detail(hidden.id), {"notes": "x"}, format="json").status_code)
        self.assertEqual(404, member.delete(detail(hidden.id)).status_code)
        hidden.delete()
        refused = member.post(LIST, {"product": self.asset_b.id}, format="json")
        self.assertEqual(400, refused.status_code)
        self.assertNotIn("RP Hidden Asset B", refused.content.decode())
        self.assertEqual(200, member.patch(detail(visible.id), {"notes": "edited"}, format="json").status_code)
        outsider = api_for(self.outsider)
        self.assertEqual([], outsider.get(LIST).json()["results"])
        self.assertEqual(404, outsider.get(detail(visible.id)).status_code)
        self.assertEqual("edited", RegulatoryProfile.objects.get(pk=visible.id).notes)
        self.assertFalse(RegulatoryProfile.objects.filter(product=self.asset_b).exists())

    def test_list_query_count_is_bounded(self):
        enable()
        api = api_for(self.admin)
        regulatory.save_profile(self.asset_a, {}, self.admin)
        with CaptureQueriesContext(connection) as one:
            self.assertEqual(1, api.get(LIST).json()["count"])
        for index in range(20):
            product = Product.objects.create(name=f"RP Extra {index}", prod_type=self.org, description="x")
            regulatory.save_profile(product, {"notes": str(index)}, self.admin)
        with CaptureQueriesContext(connection) as many:
            self.assertEqual(21, api.get(LIST).json()["count"])
        self.assertEqual(len(one.captured_queries), len(many.captured_queries))


@override_settings(PRO_RBAC_ENABLED=True)
class RegulatoryProfileUnderRbacTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    """
    With RBAC on, Readers and Writers of the asset read the profile (Writer holds no Product_Edit), a Maintainer edits
    it, and an outsider gets 404.
    """

    @classmethod
    def setUpTestData(cls):
        cls.build_world("rprbac")
        enable()

    def test_reader_and_writer_read_maintainer_edits_outsider_is_404(self):
        page = reverse("pro_regulatory_profile", args=[self.a1.id])
        profile = regulatory.save_profile(self.a1, {"security_contact": "psirt@example.com"}, self.admin)
        maintainer = self.direct["Maintainer"]
        for reader in (self.direct["Reader"], self.direct["Writer"]):
            with self.subTest(user=reader.username):
                self.client.force_login(reader)
                card = self.client.get(reverse("view_product", args=[self.a1.id]))
                self.assertContains(card, CARD)
                self.assertContains(card, 'data-pro-regulatory-action="view"')
                response = self.client.get(page)
                self.assertEqual(200, response.status_code)
                self.assertFalse(response.context["editable"])
                self.assertIsNone(response.context["form"])
                self.assertContains(response, "psirt@example.com")
                assert_denied(self, self.client.post(page, form_data(notes="reader")))
                api = api_for(reader)
                self.assertEqual(403, api.patch(detail(profile.id), {"notes": "reader"}, format="json").status_code)
                self.assertEqual(200, api.get(detail(profile.id)).status_code)
                self.assertEqual(403, api.delete(detail(profile.id)).status_code)
                self.assertEqual("", RegulatoryProfile.objects.get(pk=profile.id).notes)

        self.client.force_login(maintainer)
        self.assertTrue(self.client.get(page).context["editable"])
        self.assertRedirects(self.client.post(page, form_data(notes="maintainer", security_contact="psirt@example.com")),
                             page)
        self.assertEqual(200, api_for(maintainer).patch(detail(profile.id), {"sla_locked": True}, format="json")
                         .status_code)
        profile.refresh_from_db()
        self.assertEqual(("maintainer", True, maintainer.pk), (profile.notes, profile.sla_locked, profile.updated_by_id))

        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.get(page).status_code)
        self.assertEqual(404, api_for(self.outsider).get(detail(profile.id)).status_code)
        # B1 is outside every direct grant: hidden from the A1 Maintainer too.
        self.client.force_login(maintainer)
        self.assertEqual(404, self.client.get(reverse("pro_regulatory_profile", args=[self.b1.id])).status_code)

    def test_asset_page_card_follows_the_switch_and_the_role(self):
        url = reverse("view_product", args=[self.a1.id])
        for name, action in (("Reader", "view"), ("Writer", "view"), ("Maintainer", "edit"), ("Owner", "edit")):
            with self.subTest(role=name, switch="on"):
                self.client.force_login(self.direct[name])
                response = self.client.get(url)
                self.assertContains(response, CARD)
                self.assertContains(response, f'data-pro-regulatory-action="{action}"')
        self.client.force_login(self.outsider)
        self.assertNotIn(CARD, self.client.get(url).content.decode())
        enable(on=False)
        for name in ("Reader", "Maintainer", "Owner"):
            with self.subTest(role=name, switch="off"):
                self.client.force_login(self.direct[name])
                response = self.client.get(url)
                self.assertEqual(200, response.status_code)
                self.assertNotContains(response, CARD)


class RegulatoryProfileIntegrationTest(RegulatoryWorld, DojoTestCase):

    """Scan Cadence's "Only Critical or Important Functions" and Criticality to SLA read the profile only while on."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_scan_cadence_critical_functions_reads_the_profile_when_enabled(self):
        regulatory.save_profile(self.asset_a, {"supports_critical_or_important_function": True}, self.admin)
        regulatory.save_profile(self.asset_b, {"supports_critical_or_important_function": False}, self.admin)
        policy = ScanCadencePolicy.objects.create(name="RP Weekly", scope_type=Scope.ALL, critical_functions_only=True)

        def in_scope():
            return set(queries.products_in_scope(policy).values_list("id", flat=True))

        # Off: business criticality (B is very high, A is low), whatever the profiles say.
        self.assertEqual({self.asset_b.id}, in_scope())
        enable()
        self.assertEqual({self.asset_a.id}, in_scope())
        today = services.utc_today()
        rows = list(csv.reader(io.StringIO(services.build_attestation(self.admin, policy, today, today, "csv")
                                           .decode("utf-8"))))
        table = rows[next(i for i, row in enumerate(rows) if row and row[0] == "Policy" and len(row) > 3) + 1:]
        self.assertEqual([(self.asset_a.name, "Yes")], [(row[2], row[4]) for row in table])
        enable(on=False)
        rows = list(csv.reader(io.StringIO(services.build_attestation(self.admin, policy, today, today, "csv")
                                           .decode("utf-8"))))
        self.assertIn([self.asset_b.name, "Unavailable (regulatory profiles are not enabled)"],
                      [[row[2], row[4]] for row in rows if len(row) > 4])

    def test_sla_locked_assets_stay_on_their_sla_while_enabled(self):
        risk_sla = SLA_Configuration.objects.create(name="RP Risk SLA", critical=7, high=30, medium=90, low=120)
        mapping = CriticalitySLAMapping.objects.create(business_criticality="very high", sla_configuration=risk_sla)
        regulatory.save_profile(self.asset_b, {"sla_locked": True}, self.admin)
        enable()
        self.assertEqual([], list(sla.products_to_move(mapping)))
        self.assertEqual({"moved": 0, "complete": True}, sla.apply_criticality_mappings(mapping_ids=[mapping.id]))
        enable(on=False)
        self.assertEqual([self.asset_b.id], [product.id for product in sla.products_to_move(mapping)])
