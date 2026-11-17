"""
Restrict Triage Engine emails to DefectDojo users (Pro's restrict_outbound_email): refused at save and at delivery
while the superuser-only Triage Engine Setting is on (the default), allowed when it is off.
"""
import json
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.core import mail
from django.urls import reverse

from dojo.models import System_Settings
from dojo.pro.rules import services, tasks
from dojo.pro.rules.constants import Channel, DeliveryStatus, Mode
from dojo.pro.rules.models import RuleDelivery, TriageEngineSettings
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_rules_fixtures import RulesWorldMixin, chain, manual

DISPATCH = "dojo.celery_dispatch.dojo_dispatch_task"
OUTSIDE = "outside@example.org"


def assert_denied(test, response):
    # PermissionDenied: the OSS handler403 (dojo.views.custom_unauthorized_view) renders 403.html with status 400.
    test.assertEqual(400, response.status_code)
    test.assertTemplateUsed(response, "403.html")


def email_node(*recipients):
    return ("notify.email", {"recipients": list(recipients), "subject": "Weekly", "body": "{{ ctx.count }} finding(s)"})


def restriction(*, on):
    TriageEngineSettings.objects.update_or_create(pk=1, defaults={"restrict_email_to_users": on})


class EmailRestrictionTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.admin.email = "pro-admin@example.com"
        cls.admin.save()
        cls.reader.email = "Pro.Reader@Example.com"
        cls.reader.save()
        cls.finding_a = cls.make_finding(cls.test_a, title="Seen by the reader")
        cls.finding_b = cls.make_finding(cls.test_b, title="Hidden from the reader")

    def setUp(self):
        super().setUp()
        system_settings = System_Settings.objects.get(no_cache=True)
        system_settings.enable_mail_notifications = True
        system_settings.save()

    def email_delivery(self, *recipients, findings=()):
        return RuleDelivery.objects.create(
            channel=Channel.EMAIL, mode=Mode.LIVE, status=DeliveryStatus.PENDING, rule_name="R", node_id="n2",
            destination={"recipients": list(recipients)},
            payload={"subject": "Weekly", "body": f"{len(findings)} finding(s)", "url": None, "count": len(findings),
                     "findings": [{"id": f.id, "title": f.title} for f in findings]})

    def save_rule(self, *recipients, user=None, name="Mail"):
        return services.save_rule(user=user or self.admin, name=name, mode=Mode.LIVE, enabled=True,
                                  graph=chain(manual(), email_node(*recipients)))

    # Save -------------------------------------------------------------------------------------------

    def test_outside_address_refused_at_save(self):
        with self.assertRaises(services.RuleValidationError) as ctx:
            self.save_rule("pro-admin@example.com", OUTSIDE)
        self.assertEqual(1, len(ctx.exception.errors))
        self.assertIn(f"Send an Email: Triage Engine emails go only to DefectDojo users, and {OUTSIDE} is not",
                      ctx.exception.errors[0])
        self.assertNotIn("pro-admin@example.com", ctx.exception.errors[0])
        self.assertFalse(TriageEngineSettings.objects.exists())  # the default applies with no row

    def test_user_address_accepted_at_save_ignoring_case(self):
        rule = self.save_rule("pro.reader@EXAMPLE.com")
        self.assertEqual(["pro.reader@EXAMPLE.com"], rule.graph["nodes"][1]["config"]["recipients"])

    def test_inactive_user_address_refused_at_save(self):
        self.reader.is_active = False
        self.reader.save()
        with self.assertRaises(services.RuleValidationError) as ctx:
            self.save_rule("pro.reader@example.com")
        self.assertIn("pro.reader@example.com is not the email address of an active user", ctx.exception.errors[0])

    def test_author_who_cannot_list_users_learns_nothing_about_other_addresses(self):
        # An author with the Triage Engine permissions but not auth.view_user (the users list): the builder shows them
        # usernames, never addresses, so a save must not reveal whether an address belongs to someone.
        self.outsider.email = "pro-outsider@example.com"
        self.outsider.save()
        for codename in ("view_rule", "add_rule"):
            self.outsider.user_permissions.add(Permission.objects.get(content_type__app_label="pro_rules",
                                                                      codename=codename))
        self.client.force_login(self.outsider)

        def save(address, name):
            body = {"name": name, "mode": Mode.SIMULATE, "graph": chain(manual(), email_node(address))}
            return self.client.post(reverse("pro_rule_add"), json.dumps(body), content_type="application/json")

        real, unknown = save("pro-admin@example.com", "Real"), save("nobody@example.com", "Unknown")
        self.assertEqual((400, 400), (real.status_code, unknown.status_code))
        self.assertEqual(real.json()["errors"][0].replace("pro-admin@example.com", "X"),
                         unknown.json()["errors"][0].replace("nobody@example.com", "X"))
        own = save("PRO-OUTSIDER@example.com", "Own")
        self.assertEqual(200, own.status_code, own.content)

    def test_setting_off_allows_outside_addresses_at_save(self):
        restriction(on=False)
        rule = self.save_rule(OUTSIDE)
        self.assertEqual([OUTSIDE], rule.graph["nodes"][1]["config"]["recipients"])

    # Delivery ---------------------------------------------------------------------------------------

    def test_outside_address_refused_at_delivery(self):
        delivery = self.email_delivery("pro-admin@example.com", OUTSIDE, findings=[self.finding_a])
        self.assertEqual(DeliveryStatus.DEAD, tasks.dispatch_delivery(delivery.id))
        delivery.refresh_from_db()
        self.assertEqual(DeliveryStatus.DEAD, delivery.status)
        self.assertIn(f"Not sent: Triage Engine emails go only to active DefectDojo users who can see every finding "
                      f"the email lists, and {OUTSIDE} is not one.", delivery.last_error)
        self.assertNotIn("pro-admin@example.com", delivery.last_error)
        self.assertEqual([], mail.outbox)

    def test_user_address_delivered(self):
        delivery = self.email_delivery("pro.reader@example.com", findings=[self.finding_a])
        self.assertEqual(DeliveryStatus.SENT, tasks.dispatch_delivery(delivery.id))
        self.assertEqual([["pro.reader@example.com"]], [m.to for m in mail.outbox])

    def test_user_who_cannot_see_a_listed_finding_is_refused_at_delivery(self):
        delivery = self.email_delivery("pro.reader@example.com", findings=[self.finding_a, self.finding_b])
        self.assertEqual(DeliveryStatus.DEAD, tasks.dispatch_delivery(delivery.id))
        delivery.refresh_from_db()
        self.assertIn("and pro.reader@example.com is not one", delivery.last_error)
        self.assertEqual([], mail.outbox)

    def test_setting_off_delivers_outside_addresses(self):
        restriction(on=False)
        delivery = self.email_delivery(OUTSIDE, findings=[self.finding_b])
        self.assertEqual(DeliveryStatus.SENT, tasks.dispatch_delivery(delivery.id))
        self.assertEqual([[OUTSIDE]], [m.to for m in mail.outbox])

    def test_existing_rule_with_outside_address_fails_loudly(self):
        restriction(on=False)
        rule = self.save_rule(OUTSIDE, "pro-admin@example.com", name="Saved Before")
        restriction(on=True)
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            self.run_rule(rule)
        delivery = RuleDelivery.objects.get(rule=rule)
        self.assertEqual(1, dispatch.call_count)
        func, delivery_id = dispatch.call_args.args
        self.assertEqual((delivery.id, True), (delivery_id, dispatch.call_args.kwargs["force_async"]))
        func(delivery_id)
        delivery.refresh_from_db()
        self.assertEqual(DeliveryStatus.DEAD, delivery.status)
        self.assertIn(f"and {OUTSIDE} is not one", delivery.last_error)
        self.assertEqual([], mail.outbox)
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_rule_deliveries"))
        self.assertContains(response, f"and {OUTSIDE} is not one")
        page = self.client.get(reverse("pro_rule_settings"))
        self.assertEqual([(rule, [OUTSIDE])], page.context["outside"])

    # Setting ----------------------------------------------------------------------------------------

    def test_only_superusers_can_change_the_setting(self):
        for user in (self.staff, self.reader):
            self.client.force_login(user)
            assert_denied(self, self.client.get(reverse("pro_rule_settings")))
            assert_denied(self, self.client.post(reverse("pro_rule_settings"), {}))
        self.assertNotContains(self._rules_page(self.staff),
                               reverse("pro_rule_settings"))
        self.assertFalse(TriageEngineSettings.objects.exists())
        self.assertContains(self._rules_page(self.admin), reverse("pro_rule_settings"))
        page = self.client.get(reverse("pro_rule_settings"))
        self.assertTrue(page.context["form"]["restrict_email_to_users"].value())
        response = self.client.post(reverse("pro_rule_settings"), {})  # the checkbox unticked
        self.assertRedirects(response, reverse("pro_rule_settings"))
        saved = TriageEngineSettings.objects.get(pk=1)
        self.assertEqual((False, self.admin.id), (saved.restrict_email_to_users, saved.updated_by_id))
        self.client.post(reverse("pro_rule_settings"), {"restrict_email_to_users": "on"})
        events = TriageEngineSettings.pgh_event_model.objects.order_by("pgh_id")
        self.assertEqual([("insert", False, self.admin.id), ("update", True, self.admin.id)],
                         list(events.values_list("pgh_label", "restrict_email_to_users", "updated_by_id")))

    def _rules_page(self, user):
        self.client.force_login(user)
        return self.client.get(reverse("pro_rules"))
