"""Custom Fields (pro_custom_fields): definitions, typed values, the settings page, the record card, the API, audit, bounds."""
import re
from unittest.mock import patch

from django.apps import apps as django_apps
from django.core.exceptions import ValidationError
from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from dojo.authorization import authorization
from dojo.authorization.roles_permissions import Permissions
from dojo.models import Finding
from dojo.pro.custom_fields import services
from dojo.pro.custom_fields.constants import EntityType, FieldType
from dojo.pro.custom_fields.models import CustomFieldDefinition, CustomFieldValue
from dojo.pro.governance import audit
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_prioritization_fixtures import ProWorldMixin
from unittests.pro.test_shell_nav import _all_nodes

WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
DEFINITION_KEYS = {"id", "entity_type", "name", "label", "field_type", "options", "allow_other", "required", "created",
                   "updated"}
VALUE_KEYS = {"id", "definition", "finding", "product", "product_type", "engagement", "test", "risk_acceptance", "value",
              "value_options", "created", "updated"}


def define(name, field_type=FieldType.TEXT, entity_type=EntityType.FINDING, **fields):
    return services.save_definition(CustomFieldDefinition(entity_type=entity_type, name=name, field_type=field_type,
                                                          **fields))


def stored(definition, record):
    row = CustomFieldValue.objects.filter(definition=definition, **{f"{definition.entity_type}_id": record.pk}).first()
    return None if row is None else (row.value, row.value_options)


def nav_keys(user):
    return {node["key"] for node in _all_nodes(shell_services.build_nav(user=user))}


class CustomFieldsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.finding_a = cls.make_finding(cls.test_a, "High", title="Finding on A")
        cls.finding_b = cls.make_finding(cls.test_b, "Low", title="Finding on B")
        cls.engagement_a = cls.test_a.engagement

    def client_for(self, user, **kwargs):
        client = Client(**kwargs)
        client.force_login(user)
        return client

    def api_for(self, user):
        api = APIClient()
        api.force_authenticate(user)
        return api

    def view_only(self):
        """The reader may view asset A but not edit it (a Reader role): OSS's permission check, narrowed."""
        real = authorization.user_has_permission

        def check(user, obj, permission):
            edits = {Permissions.Finding_Edit, Permissions.Product_Edit, Permissions.Engagement_Edit}
            return permission not in edits and real(user, obj, permission)

        return patch("dojo.authorization.authorization.user_has_permission", side_effect=check)

    # ----------------------------------------------------------------------------------------------
    # definitions
    # ----------------------------------------------------------------------------------------------

    def test_name_validation(self):
        for bad in ("Cost Center", "cost-center", "café", ""):
            with self.subTest(name=bad), self.assertRaises(ValidationError) as caught:
                define(bad)
            self.assertIn("name", caught.exception.message_dict)
        define("cost_center")
        with self.assertRaises(ValidationError) as caught:
            define("cost_center", FieldType.INTEGER)
        self.assertEqual(['The name "cost_center" is already used by another Finding field.'], caught.exception.message_dict["name"])
        define("cost_center", entity_type=EntityType.PRODUCT)  # the same name on another record type
        self.assertEqual(2, CustomFieldDefinition.objects.filter(name="cost_center").count())

        api = self.api_for(self.staff)
        response = api.post(reverse("custom_field_definitions-list"), {"entity_type": "finding", "name": "Bad Name"},
                            format="json")
        self.assertEqual(400, response.status_code)
        self.assertIn("name", response.json())
        self.assertTrue(response.json()["message"].startswith("name: "))

    def test_type_validation_per_type(self):
        cases = {
            FieldType.TEXT: ((("Payments platform", "Payments platform"),), ()),
            FieldType.INTEGER: ((("42", "42"), (" +7 ", "7"), (-3, "-3")), ("4.5", "abc", "1e3", str(2**63))),
            FieldType.DECIMAL: ((("3.50", "3.5"), ("1e3", "1000"), (2, "2")), ("abc", "NaN", "Infinity")),
            FieldType.DATE: ((("2026-08-17", "2026-08-17"),), ("17/08/2026", "2026-02-30", "2026-8-1")),
            FieldType.BOOLEAN: ((("true", "true"), ("No", "false"), (True, "true")), ("maybe", "1")),
        }
        for field_type, (good, bad) in cases.items():
            definition = define(f"f_{field_type}", field_type)
            for raw, canonical in good:
                with self.subTest(field_type=field_type, raw=raw):
                    self.assertEqual((canonical, []), services.parse_value(definition, raw))
                    services.set_value(definition, self.finding_a.pk, raw)
                    self.assertEqual((canonical, []), stored(definition, self.finding_a))
            for raw in bad:
                with self.subTest(field_type=field_type, raw=raw), self.assertRaises(ValidationError):
                    services.parse_value(definition, raw)
        integer = CustomFieldDefinition.objects.get(name="f_integer")
        response = self.api_for(self.admin).patch(
            reverse("custom_field_values-detail", args=[CustomFieldValue.objects.get(definition=integer).id]),
            {"value": "abc"}, format="json")
        self.assertEqual(400, response.status_code)
        self.assertEqual({"value": ["Enter a whole number."], "message": "value: Enter a whole number."},
                         {k: response.json()[k] for k in ("value", "message")})
        self.assertEqual(("-3", []), stored(integer, self.finding_a))

    def test_select_options_enforced(self):
        with self.assertRaises(ValidationError) as caught:
            define("tier", FieldType.SINGLE_SELECT)
        self.assertEqual(['Add options to "tier" before making it a select field.'],
                         caught.exception.message_dict["options"])
        tier = define("tier", FieldType.SINGLE_SELECT, options=["Tier 1", " Tier 2 ", "Tier 1", ""])
        self.assertEqual(["Tier 1", "Tier 2"], tier.options)
        with self.assertRaises(ValidationError):
            services.set_value(tier, self.finding_a.pk, "tier 1")  # letter case counts
        services.set_value(tier, self.finding_a.pk, "Tier 2")
        tier.allow_other = True
        services.save_definition(tier, CustomFieldDefinition.objects.get(pk=tier.pk))
        services.set_value(tier, self.finding_b.pk, "tier 1")  # an Other value
        self.assertEqual("tier 1", services.other_value(tier, services.typed_value(tier, "tier 1")))

        previous = CustomFieldDefinition.objects.get(pk=tier.pk)
        tier.allow_other = False
        with self.assertRaises(ValidationError) as caught:
            services.save_definition(tier, previous)
        self.assertIn("while 1 record(s) hold an Other value", caught.exception.message_dict["allow_other"][0])
        tier.options = ["Tier 1", "Tier 2", "tier 1"]  # the typed value becomes an ordinary option
        services.save_definition(tier, previous)
        self.assertFalse(CustomFieldDefinition.objects.get(pk=tier.pk).allow_other)

        regions = define("regions", FieldType.MULTI_SELECT, options=["EU", "US"], allow_other=True)
        self.assertEqual(("", ["EU", "APAC"]), services.parse_value(regions, None, ["EU", "APAC", "EU"]))
        with self.assertRaises(ValidationError):
            services.parse_value(regions, None, ["APAC", "LATAM"])  # at most one Other value
        regions.allow_other = False
        services.save_definition(regions, CustomFieldDefinition.objects.get(pk=regions.pk))
        with self.assertRaises(ValidationError):
            services.parse_value(regions, None, ["EU", "APAC"])

    def test_definition_type_change_hides_unfit_values(self):
        score = define("score")
        services.set_value(score, self.finding_a.pk, "42")
        services.set_value(score, self.finding_b.pk, "hello")
        self.assertEqual("hello", services.typed_value(score, "hello"))
        page = self.client_for(self.admin)

        score.field_type = FieldType.INTEGER
        services.save_definition(score, CustomFieldDefinition.objects.get(pk=score.pk))
        self.assertEqual(42, services.typed_value(score, "42"))
        self.assertIsNone(services.typed_value(score, "hello"))
        card = page.get(reverse("view_finding", args=[self.finding_b.id])).content.decode()
        self.assertIn('id="pro-custom-fields"', card)
        self.assertNotIn('value="hello"', card)
        # Saving the record's other fields keeps the value that no longer fits; it is not deleted.
        note = define("note")
        page.post(reverse("pro_custom_fields_edit", args=["finding", self.finding_b.id]),
                  {"cf-fields": [score.id, note.id], f"cf-{score.id}": "", f"cf-{note.id}": "checked"})
        self.assertEqual(("hello", []), stored(score, self.finding_b))
        self.assertEqual(("checked", []), stored(note, self.finding_b))

        score.field_type = FieldType.TEXT
        services.save_definition(score, CustomFieldDefinition.objects.get(pk=score.pk))
        self.assertIn('value="hello"', page.get(reverse("view_finding", args=[self.finding_b.id])).content.decode())

    def test_delete_definition_removes_values_and_record_delete_removes_its_values(self):
        team = define("team")
        services.set_value(team, self.finding_a.pk, "red")
        services.set_value(team, self.finding_b.pk, "blue")
        page = self.client_for(self.staff).post(reverse("pro_custom_field_delete", args=[team.id]))
        self.assertRedirects(page, reverse("pro_custom_fields") + "?entity=finding", fetch_redirect_response=False)
        self.assertFalse(CustomFieldValue.objects.filter(definition_id=team.id).exists())

        owner = define("owner", entity_type=EntityType.PRODUCT)
        services.set_value(owner, self.asset_b.pk, "ops")
        doomed = self.make_finding(self.test_b, "Info", title="Doomed")
        doomed_id = doomed.pk
        services.set_value(define("ticket"), doomed_id, "T-1")
        doomed.delete()
        self.assertFalse(CustomFieldValue.objects.filter(finding_id=doomed_id).exists())
        self.assertTrue(CustomFieldValue.objects.filter(product_id=self.asset_b.pk).exists())

    # ----------------------------------------------------------------------------------------------
    # pages
    # ----------------------------------------------------------------------------------------------

    def test_settings_page_needs_the_configuration_permission(self):
        team = define("team")
        reader = self.client_for(self.reader)
        for url in (reverse("pro_custom_fields"), reverse("pro_custom_fields") + "?entity=asset"):
            assert_denied(self, reader.get(url), url)
        for url, data in ((reverse("pro_custom_field_add"), {"entity_type": "finding", "name": "x"}),
                          (reverse("pro_custom_field_edit", args=[team.id]), {"label": "Changed"}),
                          (reverse("pro_custom_field_delete", args=[team.id]), {})):
            assert_denied(self, reader.post(url, data), url)
        self.assertEqual(("team", ""), CustomFieldDefinition.objects.values_list("name", "label").get(pk=team.pk))
        self.assertEqual(302, Client().get(reverse("pro_custom_fields")).status_code)
        self.assertNotIn("configuration.custom_fields", nav_keys(self.reader))
        self.assertIn("configuration.custom_fields", nav_keys(self.staff))

        staff = self.client_for(self.staff)
        response = staff.post(reverse("pro_custom_field_add"), {
            "entity_type": "product", "field_type": "single_select", "name": "tier", "label": "Tier",
            "options": ["Tier 1", "Tier 2"], "allow_other": "on", "required": "on"})
        self.assertRedirects(response, reverse("pro_custom_fields") + "?entity=product", fetch_redirect_response=False)
        tier = CustomFieldDefinition.objects.get(entity_type="product", name="tier")
        self.assertEqual((["Tier 1", "Tier 2"], True, True), (tier.options, tier.allow_other, tier.required))
        page = staff.get(reverse("pro_custom_fields") + "?entity=asset")
        self.assertContains(page, ">tier</td>", html=False)
        self.assertNotContains(page, ">team</td>", html=False)  # a Finding field
        staff.post(reverse("pro_custom_field_edit", args=[tier.id]),
                   {"label": "Service Tier", "field_type": "single_select", "options": ["Tier 1"], "required": "on"})
        tier.refresh_from_db()
        self.assertEqual(("Service Tier", ["Tier 1"], False), (tier.label, tier.options, tier.allow_other))
        refused = staff.post(reverse("pro_custom_field_edit", args=[tier.id]),
                             {"label": "Service Tier", "field_type": "multi_select", "required": "on"}, follow=True)
        self.assertContains(refused, "before making it a select field")
        self.assertEqual(FieldType.SINGLE_SELECT, CustomFieldDefinition.objects.get(pk=tier.pk).field_type)

    def test_editor_requires_object_permission(self):
        team = define("team", required=True)
        due = define("due", FieldType.DATE)
        url = reverse("pro_custom_fields_edit", args=["finding", self.finding_a.id])
        data = {"cf-fields": [team.id, due.id], f"cf-{team.id}": "red", f"cf-{due.id}": "2026-12-01"}

        outsider = self.client_for(self.outsider)
        self.assertEqual(404, outsider.post(url, data).status_code)
        self.assertEqual(404, outsider.post(reverse("pro_custom_fields_edit", args=["finding", 999999]), data).status_code)
        self.assertEqual(404, self.client_for(self.admin).post(
            reverse("pro_custom_fields_edit", args=["test", self.test_a.id]), data).status_code)  # no card for tests
        self.assertNotIn("pro-custom-fields", outsider.get(reverse("view_finding", args=[self.finding_a.id]))
                         .content.decode())

        reader = self.client_for(self.reader)
        with self.view_only():
            assert_denied(self, reader.post(url, data))
            page = reader.get(reverse("view_finding", args=[self.finding_a.id])).content.decode()
            self.assertIn('id="pro-custom-fields"', page)
            self.assertNotIn(f'name="cf-{team.id}"', page)  # values only, no inputs
        self.assertIsNone(stored(team, self.finding_a))
        self.assertEqual(403, self.client_for(self.reader, enforce_csrf_checks=True).post(url, data).status_code)
        self.assertIsNone(stored(team, self.finding_a))

        response = reader.post(url, data)
        self.assertRedirects(response, reverse("view_finding", args=[self.finding_a.id]) + "#pro-custom-fields",
                             fetch_redirect_response=False)
        self.assertEqual((("red", []), ("2026-12-01", [])), (stored(team, self.finding_a), stored(due, self.finding_a)))
        # A required field is not cleared; a bad value fails alone and the message names it.
        response = reader.post(url, {"cf-fields": [team.id, due.id], f"cf-{team.id}": "", f"cf-{due.id}": "soon"},
                               follow=True)
        self.assertContains(response, "These custom fields were not saved: team (This field is required.); "
                                      "due (Enter a date as YYYY-MM-DD.).")
        self.assertEqual((("red", []), ("2026-12-01", [])), (stored(team, self.finding_a), stored(due, self.finding_a)))

        # Asset and engagement pages carry the card too.
        owner = define("owner", entity_type=EntityType.PRODUCT)
        phase = define("phase", entity_type=EntityType.ENGAGEMENT)
        reader.post(reverse("pro_custom_fields_edit", args=["product", self.asset_a.id]),
                    {"cf-fields": [owner.id], f"cf-{owner.id}": "ops"})
        reader.post(reverse("pro_custom_fields_edit", args=["engagement", self.engagement_a.id]),
                    {"cf-fields": [phase.id], f"cf-{phase.id}": "build"})
        self.assertEqual((("ops", []), ("build", [])), (stored(owner, self.asset_a), stored(phase, self.engagement_a)))
        self.assertContains(reader.get(reverse("view_product", args=[self.asset_a.id])), 'value="ops"')
        self.assertContains(reader.get(reverse("view_engagement", args=[self.engagement_a.id])), 'value="build"')

        Finding.objects.filter(pk=self.finding_a.pk).update(archived_at=timezone.now())
        self.assertEqual(404, reader.post(url, data).status_code)

    # ----------------------------------------------------------------------------------------------
    # API
    # ----------------------------------------------------------------------------------------------

    def test_definitions_api(self):
        tier = define("tier", FieldType.SINGLE_SELECT, entity_type=EntityType.PRODUCT, options=["Tier 1"])
        define("team")
        list_url = reverse("custom_field_definitions-list")
        self.assertIn(APIClient().get(list_url).status_code, (401, 403))
        reader = self.api_for(self.reader)
        body = reader.get(list_url).json()
        self.assertEqual(DEFINITION_KEYS, set(body["results"][0]))
        self.assertEqual(["tier"], [d["name"] for d in reader.get(list_url, {"entity_type": "asset"}).json()["results"]])
        self.assertEqual(["tier"], [d["name"] for d in reader.get(list_url, {"entity_type": "product"}).json()["results"]])
        bad = reader.get(list_url, {"entity_type": "bogus"})
        self.assertEqual(400, bad.status_code)
        self.assertEqual({"entity_type": ["Invalid value for 'entity_type': bogus is not a valid identifier."],
                          "message": "entity_type: Invalid value for 'entity_type': bogus is not a valid identifier."},
                         {k: bad.json()[k] for k in ("entity_type", "message")})
        detail = reverse("custom_field_definitions-detail", args=[tier.id])
        self.assertEqual(403, reader.post(list_url, {"name": "x"}, format="json").status_code)
        self.assertEqual(403, reader.patch(detail, {"label": "x"}, format="json").status_code)
        self.assertEqual(403, reader.delete(detail).status_code)
        self.assertEqual(403, reader.get(reverse("custom_field_definitions-delete-preview", args=[tier.id])).status_code)

        staff = self.api_for(self.staff)
        created = staff.post(list_url, {"entity_type": "engagement", "name": "phase", "field_type": "multi_select",
                                        "options": ["build", "run"]}, format="json")
        self.assertEqual(201, created.status_code, created.content)
        self.assertEqual(["build", "run"], created.json()["options"])
        moved = staff.patch(detail, {"entity_type": "finding"}, format="json")
        self.assertEqual(400, moved.status_code)
        self.assertIn("entity_type", moved.json())
        self.assertEqual(200, staff.get(reverse("custom_field_definitions-delete-preview", args=[tier.id])).status_code)
        self.assertEqual(204, staff.delete(detail).status_code)

    def test_values_api_scoped(self):
        team = define("team")
        on_a = CustomFieldValue.objects.get(pk=self._value(team, self.finding_a, "red"))
        on_b = CustomFieldValue.objects.get(pk=self._value(team, self.finding_b, "blue"))
        list_url = reverse("custom_field_values-list")
        reader = self.api_for(self.reader)
        body = reader.get(list_url).json()
        self.assertEqual([on_a.id], [row["id"] for row in body["results"]])
        self.assertEqual(VALUE_KEYS, set(body["results"][0]))
        self.assertEqual({"definition": team.id, "finding": self.finding_a.id, "product": None, "value": "red",
                          "value_options": []},
                         {k: body["results"][0][k] for k in ("definition", "finding", "product", "value",
                                                             "value_options")})
        self.assertEqual([], reader.get(list_url, {"finding": self.finding_b.id}).json()["results"])
        bad = reader.get(list_url, {"finding": "abc"})
        self.assertEqual(400, bad.status_code)
        self.assertEqual({"finding": ["Enter a whole number."], "message": "finding: Enter a whole number."},
                         {k: bad.json()[k] for k in ("finding", "message")})
        self.assertEqual(404, reader.get(reverse("custom_field_values-detail", args=[on_b.id])).status_code)
        self.assertEqual(404, reader.patch(reverse("custom_field_values-detail", args=[on_b.id]), {"value": "x"},
                                           format="json").status_code)
        self.assertEqual(404, reader.delete(reverse("custom_field_values-detail", args=[on_b.id])).status_code)

        # A record the reader cannot see is refused exactly like one that does not exist.
        note = define("note")
        hidden = reader.post(list_url, {"definition": note.id, "finding": self.finding_b.id, "value": "x"}, format="json")
        missing = reader.post(list_url, {"definition": note.id, "finding": 999999, "value": "x"}, format="json")
        self.assertEqual((400, 400), (hidden.status_code, missing.status_code))
        self.assertEqual(hidden.json(), missing.json())
        wrong_record = reader.post(list_url, {"definition": note.id, "product": self.asset_a.id, "value": "x"},
                                   format="json")
        self.assertEqual(400, wrong_record.status_code)
        with self.view_only():
            self.assertEqual(403, reader.post(list_url, {"definition": note.id, "finding": self.finding_a.id,
                                                         "value": "x"}, format="json").status_code)
            self.assertEqual(403, reader.patch(reverse("custom_field_values-detail", args=[on_a.id]), {"value": "x"},
                                               format="json").status_code)
        self.assertIsNone(stored(note, self.finding_a))
        created = reader.post(list_url, {"definition": note.id, "finding": self.finding_a.id, "value": "x"},
                              format="json")
        self.assertEqual(201, created.status_code, created.content)
        duplicate = reader.post(list_url, {"definition": note.id, "finding": self.finding_a.id, "value": "y"},
                                format="json")
        self.assertEqual(400, duplicate.status_code)
        self.assertEqual(200, reader.patch(reverse("custom_field_values-detail", args=[on_a.id]), {"value": "green"},
                                           format="json").status_code)
        self.assertEqual(("green", []), stored(team, self.finding_a))
        self.assertEqual(204, reader.delete(reverse("custom_field_values-detail", args=[on_a.id])).status_code)

        # Values on an archived record are not served, to anyone.
        Finding.objects.filter(pk=self.finding_b.pk).update(archived_at=timezone.now())
        admin_ids = [row["id"] for row in self.api_for(self.admin).get(list_url).json()["results"]]
        self.assertNotIn(on_b.id, admin_ids)

    def test_delete_preview_count_matches_results(self):
        team = define("team")
        value_ids = sorted(self._value(team, finding, "red") for finding in
                           (self.finding_a, self.finding_b, self.make_finding(self.test_a, "Low", title="Third")))
        api = self.api_for(self.admin)
        url = reverse("custom_field_definitions-delete-preview", args=[team.id])
        seen = []
        for offset in (0, 2):
            body = api.get(url, {"limit": 2, "offset": offset}).json()
            self.assertEqual(4, body["count"])
            self.assertLessEqual(len(body["results"]), 2)
            seen += [(row["model"], row["id"]) for row in body["results"]]
        self.assertEqual([("CustomFieldDefinition", team.id)] + [("CustomFieldValue", pk) for pk in value_ids], seen)
        self.assertEqual(1, api.get(url).json()["count"] - len(value_ids))

    def test_entity_of_non_records(self):
        from dojo.pro.custom_fields import entities  # noqa: PLC0415 -- the module under test
        from dojo.pro.custom_fields.templatetags.pro_custom_fields import record_custom_fields  # noqa: PLC0415

        define("team")
        self.assertEqual(EntityType.FINDING, entities.entity_of(self.finding_a).key)
        for not_a_record in (None, "finding", object(), 42):
            self.assertIsNone(entities.entity_of(not_a_record))
        request = type("Request", (), {"user": self.admin})()
        self.assertEqual({"show": False}, record_custom_fields({"request": request}, None))

    def test_oss_records_get_no_reverse_accessor(self):
        from dojo.models import Engagement, Product, Product_Type, Risk_Acceptance, Test  # noqa: PLC0415

        for model in (Finding, Product, Product_Type, Engagement, Test, Risk_Acceptance):
            self.assertFalse(hasattr(model, "pro_custom_field_values"), model.__name__)

    def _value(self, definition, record, value):
        services.set_value(definition, record.pk, value)
        return CustomFieldValue.objects.get(definition=definition, **{f"{definition.entity_type}_id": record.pk}).pk

    # ----------------------------------------------------------------------------------------------
    # audit, bounds
    # ----------------------------------------------------------------------------------------------

    def test_changes_audited(self):
        definition_events = django_apps.get_model("pro_custom_fields", "CustomFieldDefinitionEvent")
        value_events = django_apps.get_model("pro_custom_fields", "CustomFieldValueEvent")
        self.assertIn("customfielddefinition", audit.audit_models())
        self.assertIn("customfieldvalue", audit.audit_models())
        team = define("team")
        team.label = "Team"
        services.save_definition(team, CustomFieldDefinition.objects.get(pk=team.pk))
        services.set_value(team, self.finding_a.pk, "red")
        services.set_value(team, self.finding_a.pk, "blue")
        services.set_value(team, self.finding_a.pk, "")
        self.assertEqual(["insert", "update"], list(definition_events.objects.filter(pgh_obj_id=team.id)
                                                     .order_by("pgh_id").values_list("pgh_label", flat=True)))
        self.assertEqual([("insert", "red"), ("update", "blue"), ("delete", "blue")],
                         list(value_events.objects.filter(definition_id=team.id).order_by("pgh_id")
                              .values_list("pgh_label", "value")))

    def test_card_query_bound(self):
        admin = self.client_for(self.admin)
        url = reverse("view_finding", args=[self.finding_a.id])
        define("first")
        admin.get(url)
        with CaptureQueriesContext(connection) as few:
            self.assertEqual(200, admin.get(url).status_code)
        for n in range(12):
            definition = define(f"field_{n}", FieldType.INTEGER if n % 2 else FieldType.TEXT)
            services.set_value(definition, self.finding_a.pk, str(n))
        with CaptureQueriesContext(connection) as many:
            response = admin.get(url)
        self.assertContains(response, f'name="cf-{definition.id}"')
        self.assertEqual(len(few), len(many))

    def test_get_has_no_writes(self):
        team = define("team")
        owner = define("owner", entity_type=EntityType.PRODUCT)
        phase = define("phase", entity_type=EntityType.ENGAGEMENT)
        services.set_value(team, self.finding_a.pk, "red")
        services.set_value(owner, self.asset_a.pk, "ops")
        services.set_value(phase, self.engagement_a.pk, "build")
        admin = self.client_for(self.admin)
        api = self.api_for(self.admin)
        with CaptureQueriesContext(connection) as ctx:
            for entity in ("finding", "asset", "engagement", "test"):
                self.assertEqual(200, admin.get(reverse("pro_custom_fields"), {"entity": entity}).status_code)
            for url in (reverse("custom_field_definitions-list"), reverse("custom_field_values-list"),
                        reverse("custom_field_definitions-delete-preview", args=[team.id])):
                self.assertEqual(200, api.get(url).status_code, url)
        self.assertEqual([], [q["sql"] for q in ctx.captured_queries if WRITE.search(q["sql"])])
        with CaptureQueriesContext(connection) as ctx:
            for url in (reverse("view_finding", args=[self.finding_a.id]),
                        reverse("view_product", args=[self.asset_a.id]),
                        reverse("view_engagement", args=[self.engagement_a.id])):
                response = admin.get(url)
                self.assertContains(response, 'id="pro-custom-fields"')
        self.assertEqual([], [q["sql"] for q in ctx.captured_queries
                              if WRITE.search(q["sql"]) and "pro_custom_fields" in q["sql"]])
