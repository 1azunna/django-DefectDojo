"""
Form Configuration (P5 5.4).

With no row saved, every wrapped OSS form renders and validates exactly as upstream. A saved configuration may
require, disable (remove), move to Optional Fields, relabel, give help text and defaults to, and reorder the fields of
an explicit allow-list, but never makes optional what the form or model requires, never lets a removed field be set
by posting it, never wipes a removed field's stored value, and never reaches the REST API. Only superusers configure.
"""
import re
from datetime import date

from django.db import connection
from django.template.loader import render_to_string
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils.timezone import now
from pghistory.models import Events
from rest_framework.test import APIClient

from dojo.caching import reset_l1_cache
from dojo.engagement.ui.forms import EngForm
from dojo.finding.ui.forms import AddFindingForm, FindingForm
from dojo.models import (
    Dojo_User,
    Engagement,
    Finding,
    Product,
    Product_Type,
    Test,
    Test_Type,
)
from dojo.pro.shell import form_config, services
from dojo.pro.shell.constants import MAX_FORM_CONFIG_BODY
from dojo.pro.shell.models import FormConfiguration
from dojo.product.ui.forms import ProductForm
from dojo.product_type.ui.forms import Product_TypeForm
from dojo.risk_acceptance.ui.forms import RiskAcceptanceForm
from dojo.test.ui.forms import TestForm
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin, SeededBehaviourSettingsMixin

PASSWORD = "not-a-real-secret"
# pghistory prefixes each audited write with "SELECT set_config(...);", so search the whole statement.
WRITE = re.compile(r"\b(INSERT INTO|UPDATE \"|DELETE FROM)\b", re.IGNORECASE)


def unconfigured(cls, *args, **kwargs):
    """The form as upstream builds it: the original ``__init__`` without the Pro wrapper."""
    form = cls.__new__(cls)
    cls.__init__.__wrapped__(form, *args, **kwargs)
    return form


def render(form):
    return render_to_string("dojo/form_fields.html", {"form": form})


def summary(form):
    """What validation produced, comparable between two instances."""
    valid = form.is_valid()
    return valid, {k: list(v) for k, v in form.errors.items()}, {k: str(v) for k, v in form.cleaned_data.items()}


def row(name, state="main", label="", help_text="", default=""):
    return {"name": name, "state": state, "label": label, "help_text": help_text, "default": default}


class FormConfigBase(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.get(username="admin")
        cls.admin.set_password(PASSWORD)
        cls.admin.save()
        cls.staff = Dojo_User.objects.create_user(username="fc_staff", password=PASSWORD, is_staff=True)
        cls.reader = Dojo_User.objects.create_user(username="fc_reader", password=PASSWORD)
        prod_type = Product_Type.objects.create(name="FC PT")
        cls.product = Product.objects.create(name="FC Product", description="x", prod_type=prod_type)
        cls.engagement = Engagement.objects.create(name="FC E", product=cls.product, target_start=now(),
                                                   target_end=now(), lead=cls.admin)
        cls.test_obj = Test.objects.create(engagement=cls.engagement, test_type=Test_Type.objects.create(name="FC TT"),
                                           target_start=now(), target_end=now())
        cls.finding = Finding.objects.create(title="FC Finding", severity="High", test=cls.test_obj,
                                             reporter=cls.admin, description="d", mitigation="stored mitigation",
                                             impact="stored impact")

    def setUp(self):
        reset_l1_cache()  # the configurations are cached per request or task (dojo.caching), not per test

    def tearDown(self):
        reset_l1_cache()

    def _configure(self, form_key, rows, *, expand=False):
        form_config.save_configuration(self.admin, form_key, rows, expand_optional=expand)

    def _client(self, user, **kwargs):
        client = Client(**kwargs)
        client.force_login(user)
        return client

    def _edit_data(self, **overrides):
        data = {"title": "FC Finding", "date": "2024-01-01", "severity": "High", "description": "d",
                "active": "on", "endpoints_to_add": "", "vulnerability_ids": "", "references": "",
                "mitigation": "stored mitigation", "impact": "stored impact", "steps_to_reproduce": "",
                "severity_justification": ""}
        data.update(overrides)
        return data

    def _add_data(self, **overrides):
        data = {"title": "FC New", "date": "2024-01-01", "severity": "High", "description": "new d",
                "active": "on", "endpoints_to_add": "", "vulnerability_ids": "", "references": ""}
        data.update(overrides)
        return data


@versioned_fixtures
@override_settings(V3_FEATURE_LOCATIONS=False)
class FormConfigurationTest(SeededBehaviourSettingsMixin, PinnedRulesListenerMixin, PinnedMfaClockMixin, FormConfigBase):

    # --- no configuration ------------------------------------------------

    def test_no_configuration_means_no_change(self):
        cases = [
            ("finding add", AddFindingForm, (), {"req_resp": None, "product": self.product}, self._add_data()),
            ("finding edit", FindingForm, (), {"instance": self.finding}, self._edit_data()),
            ("engagement add", EngForm, (), {"product": self.product, "user": self.admin},
             {"name": "E2", "product": self.product.pk, "target_start": "2024-01-01", "target_end": "2024-01-02",
              "lead": self.admin.pk, "status": "Not Started"}),
            ("engagement edit", EngForm, (), {"instance": self.engagement, "product": self.product,
                                              "user": self.admin},
             {"name": "E3", "product": self.product.pk, "target_start": "2024-01-01", "target_end": "2023-01-02",
              "lead": self.admin.pk}),
            ("asset add", ProductForm, (), {}, {"name": "P2", "description": "x"}),
            ("asset edit", ProductForm, (), {"instance": self.product}, {"name": "", "description": "x"}),
            ("test add", TestForm, (), {"engagement": self.engagement},
             {"title": "t", "target_start": "2024-01-01", "target_end": "2024-01-02"}),
            ("test edit", TestForm, (), {"instance": self.test_obj}, {"title": "t"}),
            ("organization add", Product_TypeForm, (), {}, {"name": "", "description": "x"}),
            ("risk acceptance add", RiskAcceptanceForm, (), {"engagement": self.engagement},
             {"name": "RA", "recommendation": "A", "decision": "A", "owner": self.admin.pk}),
        ]
        self.assertFalse(FormConfiguration.objects.exists())
        for label, cls, args, kwargs, data in cases:
            with self.subTest(form=label):
                self.assertTrue(getattr(cls.__init__, "_pro_form_config", False), f"{cls.__name__} is not wrapped")
                wrapped, plain = cls(*args, **kwargs), unconfigured(cls, *args, **kwargs)
                self.assertEqual(list(plain.fields), list(wrapped.fields))
                self.assertEqual(render(plain), render(wrapped))
                self.assertNotIn("dd-optional-fields", render(wrapped))
                bound = cls(*args, data=data, **kwargs)
                bound_plain = unconfigured(cls, *args, data=data, **kwargs)
                self.assertEqual(summary(bound_plain), summary(bound))
                self.assertEqual(render(bound_plain), render(bound))
        # Another form's configuration leaves these untouched too.
        self._configure("organization", [row("description", "disabled", label="Organization Description")])
        wrapped = AddFindingForm(req_resp=None, product=self.product)
        self.assertEqual(render(unconfigured(AddFindingForm, req_resp=None, product=self.product)), render(wrapped))

    def test_saving_the_defaults_changes_nothing(self):
        cases = {
            "finding": [(AddFindingForm, {"req_resp": None, "product": self.product}),
                        (FindingForm, {"instance": self.finding})],
            "engagement": [(EngForm, {"product": self.product, "user": self.admin})],
            "asset": [(ProductForm, {"instance": self.product})],
            "test": [(TestForm, {"instance": self.test_obj})],
            "organization": [(Product_TypeForm, {})],
            "risk_acceptance": [(RiskAcceptanceForm, {"engagement": self.engagement})],
        }
        self.assertEqual(set(form_config.FORMS), set(cases))
        for form_key, forms in cases.items():
            self._configure(form_key, form_config.default_rows(form_key))
            for cls, kwargs in forms:
                with self.subTest(form=cls.__name__):
                    plain, wrapped = unconfigured(cls, **kwargs), cls(**kwargs)
                    self.assertEqual(list(plain.fields), list(wrapped.fields))
                    self.assertEqual(render(plain), render(wrapped))

    def test_reset_restores_oss_form(self):
        self._configure("finding", [row("mitigation", "required"), row("impact", "disabled")], expand=True)
        self.assertNotEqual(list(unconfigured(FindingForm, instance=self.finding).fields),
                            list(FindingForm(instance=self.finding).fields))
        response = self._client(self.admin).post(reverse("pro_form_configuration"),
                                                 {"form": "finding", "action": "reset"})
        self.assertEqual(302, response.status_code)
        self.assertFalse(FormConfiguration.objects.filter(form_key="finding").exists())
        plain, wrapped = unconfigured(FindingForm, instance=self.finding), FindingForm(instance=self.finding)
        self.assertEqual(list(plain.fields), list(wrapped.fields))
        self.assertEqual(render(plain), render(wrapped))

    # --- what a configuration does ---------------------------------------

    def test_required_is_enforced_on_submit(self):
        self._configure("finding", [row("steps_to_reproduce", "required"), row("severity_justification", "required")])
        client = self._client(self.admin)
        url = reverse("edit_finding", args=[self.finding.id])
        response = client.post(url, self._edit_data(steps_to_reproduce="", severity_justification=""))
        self.assertEqual(200, response.status_code)
        self.assertIn("steps_to_reproduce", response.context["form"].errors)
        self.finding.refresh_from_db()
        self.assertEqual("", self.finding.steps_to_reproduce or "")
        response = client.post(url, self._edit_data(steps_to_reproduce="1. open", severity_justification="why"))
        self.assertEqual(302, response.status_code)
        self.finding.refresh_from_db()
        self.assertEqual("1. open", self.finding.steps_to_reproduce)
        # The create form enforces it as well, and the field renders as required.
        form = AddFindingForm(data=self._add_data(), req_resp=None, product=self.product)
        self.assertFalse(form.is_valid())
        self.assertIn("steps_to_reproduce", form.errors)
        self.assertTrue(form.fields["steps_to_reproduce"].required)

    def test_disabled_field_is_absent_and_default_saved(self):
        self._configure("finding", [row("impact", "disabled", default="Configured impact"),
                                    row("mitigation", "disabled")])
        client = self._client(self.admin)
        url = reverse("edit_finding", args=[self.finding.id])
        page = client.get(url)
        self.assertEqual(200, page.status_code)
        self.assertNotIn("impact", page.context["form"].fields)
        self.assertNotContains(page, 'name="impact"')
        # A posted value for a disabled field is ignored and the stored value is kept on edit.
        response = client.post(url, self._edit_data(impact="posted impact", mitigation="posted mitigation"))
        self.assertEqual(302, response.status_code)
        self.finding.refresh_from_db()
        self.assertEqual("stored impact", self.finding.impact)
        self.assertEqual("stored mitigation", self.finding.mitigation)
        # A new record gets the configured default (or the model's when none), never the posted value.
        form = AddFindingForm(data=self._add_data(impact="posted", mitigation="posted"), req_resp=None,
                              product=self.product)
        self.assertTrue(form.is_valid(), form.errors)
        created = form.save(commit=False)
        self.assertEqual("Configured impact", created.impact)
        self.assertIsNone(created.mitigation)

    def test_always_required_cannot_be_disabled(self):
        for state in ("disabled", "optional"):
            with self.subTest(state=state), self.assertRaises(form_config.FormConfigError) as caught:
                self._configure("finding", [row("title", state)])
            self.assertIn("title", caught.exception.errors)
        response = self._client(self.admin).post(reverse("pro_form_configuration"), {
            "form": "finding", "action": "save", "field": ["description"], "state_description": "disabled"})
        self.assertEqual(400, response.status_code)
        self.assertFalse(FormConfiguration.objects.exists())
        # Even a tampered row never removes or loosens a required field.
        FormConfiguration.objects.create(form_key="finding", fields=[
            row("title", "disabled"), row("description", "optional"), row("severity", "disabled")])
        reset_l1_cache()
        form = AddFindingForm(req_resp=None, product=self.product)
        for name in ("title", "description", "severity"):
            self.assertIn(name, form.fields)
            self.assertTrue(form.fields[name].required)
        self.assertIsNone(getattr(form, "pro_optional_fields", None))
        posted = AddFindingForm(data=self._add_data(title="", description=""), req_resp=None, product=self.product)
        self.assertFalse(posted.is_valid())
        self.assertIn("title", posted.errors)
        self.assertIn("description", posted.errors)

    def test_optional_fields_render_in_their_section(self):
        self._configure("finding", [row("mitigation", "optional"), row("impact", "optional")])
        html = render(FindingForm(instance=self.finding))
        self.assertEqual(1, html.count('id="id_mitigation"'))
        section = html[html.index('<details class="dd-optional-fields"'):]
        self.assertIn('id="id_mitigation"', section)
        self.assertIn('id="id_impact"', section)
        self.assertNotIn('id="id_title"', section)
        self.assertIn('data-pro-placement="optional"', section)
        self.assertNotIn('dd-optional-fields" data-pro-optional-fields open', html)
        self._configure("finding", [row("mitigation", "optional")], expand=True)
        self.assertIn("data-pro-optional-fields open", render(FindingForm(instance=self.finding)))
        # Collapsed by the setting, but opened when one of its fields has an error.
        self._configure("finding", [row("publish_date", "optional")])
        bound = FindingForm(data=self._edit_data(publish_date="not a date"), instance=self.finding)
        self.assertFalse(bound.is_valid())
        self.assertIn("data-pro-optional-fields open", render(bound))

    def test_order_relabel_help_and_default(self):
        self._configure("finding", [row("mitigation", label="Fix", help_text="How to fix it"), row("title"),
                                    row("effort_for_fixing", default="High")])
        form = AddFindingForm(req_resp=None, product=self.product)
        names = list(form.fields)
        plain = list(unconfigured(AddFindingForm, req_resp=None, product=self.product).fields)
        self.assertEqual("mitigation", names[plain.index("title")])  # takes the first allow-listed slot
        self.assertEqual(plain.index("cwes"), names.index("cwes"))  # other fields keep their place
        self.assertEqual("Fix", form.fields["mitigation"].label)
        self.assertEqual("How to fix it", form.fields["mitigation"].help_text)
        self.assertEqual("High", form.initial["effort_for_fixing"])
        # An edit form keeps the record's own value.
        self.assertNotEqual("High", FindingForm(instance=self.finding).initial.get("effort_for_fixing"))

    def test_label_and_help_text_are_escaped_and_capped(self):
        self._configure("finding", [row("mitigation", label="<b>Fix</b>", help_text='"><script>x()</script>')])
        html = render(FindingForm(instance=self.finding))
        self.assertIn("&lt;b&gt;Fix&lt;/b&gt;", html)
        self.assertNotIn("<b>Fix</b>", html)
        self.assertNotIn("<script>x()", html)
        with self.assertRaises(form_config.FormConfigError):
            self._configure("finding", [row("mitigation", label="x" * 101)])
        with self.assertRaises(form_config.FormConfigError):
            self._configure("finding", [row("mitigation", help_text="x" * 301)])

    def test_default_validated_by_field_clean(self):
        for name, value in (("publish_date", "not-a-date"), ("effort_for_fixing", "Enormous"),
                            ("title", "x" * 1001), ("mitigation", "x" * 1001)):
            with self.subTest(field=name), self.assertRaises(form_config.FormConfigError) as caught:
                self._configure("finding", [row(name, default=value)])
            self.assertIn(name, caught.exception.errors)
        with self.assertRaises(form_config.FormConfigError):
            self._configure("asset", [row("product_manager", default=str(self.admin.pk))])
        self._configure("finding", [row("publish_date", default="2024-02-03"), row("effort_for_fixing", default="Low")])
        form = AddFindingForm(req_resp=None, product=self.product)
        self.assertEqual("2024-02-03", form.initial["publish_date"])

    def test_api_is_unaffected(self):
        self._configure("finding", [row("mitigation", "disabled"), row("impact", "required")])
        api = APIClient()
        api.force_authenticate(user=self.admin)
        response = api.post("/api/v2/findings/", {
            "test": self.test_obj.pk, "title": "API finding", "severity": "High", "description": "d",
            "found_by": [self.test_obj.test_type.pk], "numerical_severity": "S1", "active": True,
            "verified": False, "mitigation": "API mitigation", "date": str(date.today())}, format="json")
        self.assertEqual(201, response.status_code, response.content[:500])
        self.assertEqual("API mitigation", Finding.objects.get(pk=response.json()["id"]).mitigation)

    # --- the page --------------------------------------------------------

    def test_page_is_superuser_only_with_csrf(self):
        url = reverse("pro_form_configuration")
        self.assertEqual(200, self._client(self.admin).get(url).status_code)
        for user in (self.staff, self.reader):
            client = self._client(user)
            with self.subTest(user=user.username):
                self.assertEqual(403, client.get(url).status_code)
                self.assertEqual(403, client.post(url, {"form": "finding", "action": "save", "field": ["mitigation"],
                                                        "state_mitigation": "disabled"}).status_code)
                self.assertEqual(403, client.post(url, {"form": "finding", "action": "reset"}).status_code)
        self.assertEqual(302, Client().get(url).status_code)
        strict = self._client(self.admin, enforce_csrf_checks=True)
        self.assertEqual(403, strict.post(url, {"form": "finding", "action": "save"}).status_code)
        self.assertFalse(FormConfiguration.objects.exists())
        with self.assertRaises(PermissionError):
            form_config.save_configuration(self.staff, "finding", [], expand_optional=False)

    def test_save_through_the_page(self):
        client = self._client(self.admin)
        url = reverse("pro_form_configuration")
        names = [r["name"] for r in form_config.field_rows("engagement")]
        names.remove("version")
        names.insert(0, "version")
        response = client.post(url, {"form": "engagement", "action": "save", "field": names,
                                     "state_version": "required", "state_tracker": "disabled",
                                     "state_description": "optional", "label_version": "Release",
                                     "expand_optional": "on"})
        self.assertEqual(302, response.status_code)
        saved = FormConfiguration.objects.get(form_key="engagement")
        self.assertEqual(self.admin, saved.updated_by)
        self.assertTrue(saved.expand_optional)
        self.assertEqual("version", saved.fields[0]["name"])
        form = EngForm(product=self.product, user=self.admin)
        self.assertTrue(form.fields["version"].required)
        self.assertEqual("Release", form.fields["version"].label)
        self.assertNotIn("tracker", form.fields)
        self.assertEqual(["description"], [b.name for b in form.pro_optional_fields])
        page = client.get(url + "?form=engagement")
        self.assertContains(page, "Customized")
        self.assertContains(page, 'value="Release"')

    def test_unknown_form_and_field_keys_refused(self):
        client = self._client(self.admin)
        url = reverse("pro_form_configuration")
        self.assertEqual(404, client.get(url + "?form=bogus").status_code)
        self.assertEqual(404, client.post(url, {"form": "bogus", "action": "save"}).status_code)
        for label, data in (
            ("value for a field outside the list", {"field": ["mitigation"], "label_active": "Hijack"}),
            ("field outside the allow-list", {"field": ["active"], "state_active": "disabled"}),
            ("repeated field", {"field": ["mitigation", "mitigation"]}),
            ("unknown state", {"field": ["mitigation"], "state_mitigation": "hidden"}),
            ("required checkbox", {"field": ["critical_product"], "state_critical_product": "required"}),
        ):
            form_key = "organization" if "critical_product" in data["field"] else "finding"
            with self.subTest(case=label):
                response = client.post(url, {"form": form_key, "action": "save", **data})
                self.assertEqual(400, response.status_code)
        self.assertFalse(FormConfiguration.objects.exists())
        response = client.post(url, {"form": "finding", "action": "save", "field": ["mitigation"],
                                     "help_mitigation": "x" * MAX_FORM_CONFIG_BODY})
        self.assertEqual(413, response.status_code)
        self.assertFalse(FormConfiguration.objects.exists())

    def test_get_has_no_writes(self):
        self._configure("test", [row("version", "required")])
        client = self._client(self.admin)
        for key in form_config.FORMS:
            with CaptureQueriesContext(connection) as ctx:
                response = client.get(reverse("pro_form_configuration") + f"?form={key}")
            with self.subTest(form=key):
                self.assertEqual(200, response.status_code)
                writes = [q["sql"] for q in ctx.captured_queries
                          if WRITE.search(q["sql"]) and "django_session" not in q["sql"]]
                self.assertEqual([], writes)

    def test_changes_audited(self):
        self._configure("test", [row("version", "required")])
        self._configure("test", [row("version", "optional")])
        self._client(self.admin).post(reverse("pro_form_configuration"), {"form": "test", "action": "reset"})
        labels = list(Events.objects.filter(pgh_model="pro_shell.FormConfigurationEvent")
                      .order_by("pgh_created_at", "pgh_id").values_list("pgh_label", flat=True))
        self.assertEqual(["insert", "update", "delete"], labels)

    def test_configuration_read_once_per_request_and_invalidated_on_change(self):
        self._configure("test", [row("version", "required")])
        reset_l1_cache()
        with CaptureQueriesContext(connection) as ctx:
            TestForm(engagement=self.engagement)
            TestForm(instance=self.test_obj)
        reads = [q for q in ctx.captured_queries if "pro_shell_formconfiguration" in q["sql"]]
        self.assertEqual(1, len(reads))
        # A change through the ORM (another code path than the service) is seen at once in this thread.
        saved = FormConfiguration.objects.get(form_key="test")
        saved.fields = [row("version", "main")]
        saved.save()
        self.assertFalse(TestForm(engagement=self.engagement).fields["version"].required)
        saved.delete()
        self.assertNotIn("pro_optional_fields", vars(TestForm(engagement=self.engagement)))

    def test_nav_lists_form_configuration_for_superusers_only(self):
        def keys(user):
            nav = services.build_nav(user=user)
            return {n["key"] for s in nav["sections"] for n in services._walk(s["items"])}
        self.assertIn("ui_defaults.forms", keys(self.admin))
        self.assertNotIn("ui_defaults.forms", keys(self.staff))
        self.assertNotIn("ui_defaults.forms", keys(self.reader))
