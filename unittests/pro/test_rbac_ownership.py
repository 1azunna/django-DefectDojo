"""
RBAC R5a, Unowned Content (P4 4.3; dojo/pro/rbac/ownership.py): content whose owner is gone is listed on a superuser
page and transferred to a group, whose Owners and Maintainers then manage it, or to the instance. With RBAC mode off
the page says it is unavailable and stored ownership is ignored.
"""
import re

from django.apps import apps
from django.core.exceptions import PermissionDenied
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.models import Dojo_User
from dojo.pro.rbac import member_services, ownership
from dojo.pro.rbac.models import ContentOwner, Dojo_Group, Dojo_Group_Member
from dojo.pro.reporting import schedules
from dojo.pro.reporting.models import ReportBlock, ReportSchedule, ReportTemplate, ReportTheme
from dojo.pro.rules import services as rule_services
from dojo.pro.rules import webhooks
from dojo.pro.rules.models import Rule, WebhookReceiver
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, mark_switched_over, role
from unittests.pro.test_rules_fixtures import chain, manual

WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)", re.IGNORECASE)


class OwnershipWorld(RbacShadowMixin, DojoTestCase):

    """
    Group "Team" (maintainer a Maintainer, member a Reader); editor and member are staff, so they hold every
    configuration permission. owner is an active user; disabled is a disabled one. For each kind, one item whose owner
    was deleted (or never set), one whose owner is disabled, and one owned by owner.
    """

    @classmethod
    def setUpTestData(cls):
        mark_switched_over()
        cls.admin = Dojo_User.objects.create(username="r5o-admin", is_superuser=True, is_staff=True)
        cls.owner = Dojo_User.objects.create(username="r5o-owner")
        cls.disabled = Dojo_User.objects.create(username="r5o-disabled", is_active=False)
        cls.editor = Dojo_User.objects.create(username="r5o-editor", is_staff=True)
        cls.maintainer = Dojo_User.objects.create(username="r5o-maintainer", is_staff=True)
        cls.member = Dojo_User.objects.create(username="r5o-member", is_staff=True)
        cls.team = Dojo_Group.objects.create(name="r5o Team")
        Dojo_Group_Member.objects.create(group=cls.team, user=cls.maintainer, role=role("Maintainer"))
        Dojo_Group_Member.objects.create(group=cls.team, user=cls.member, role=role("Reader"))
        cls.items = {}
        for label, user in (("gone", None), ("disabled", cls.disabled), ("owned", cls.owner)):
            template = ReportTemplate.objects.create(name=f"r5o template {label}", created_by=user)
            cls.items[label] = {
                "rule": Rule.objects.create(name=f"r5o rule {label}", owner=user, enabled=True),
                "receiver": WebhookReceiver.objects.create(name=f"r5o receiver {label}", owner=user,
                                                           token_digest="0" * 64),
                "template": template,
                "block": ReportBlock.objects.create(name=f"r5o block {label}", block_type="detail", created_by=user),
                "theme": ReportTheme.objects.create(name=f"r5o theme {label}", created_by=user),
                "schedule": ReportSchedule.objects.create(name=f"r5o schedule {label}", template=template,
                                                          file_format="pdf", trigger_expression="0 6 * * *",
                                                          created_by=user, enabled=True),
            }

    def item(self, label, key):
        obj = self.items[label][key]
        return type(obj).objects.get(pk=obj.pk)

    def login(self, user):
        self.client.force_login(user)

    def transfer(self, key, labels, target):
        self.login(self.admin)
        ids = [self.items[label][key].pk for label in labels]
        return self.client.post(reverse("pro_unowned_content_transfer"),
                                {"kind": key, "ids": ids, "target": target})


@override_settings(PRO_RBAC_ENABLED=True)
class UnownedListTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, OwnershipWorld):

    def test_lists_only_unowned_content_with_its_reason(self):
        for key in ownership.KINDS:
            with self.subTest(kind=key):
                rows = {obj.name: obj.unowned_reason for obj in ownership.unowned(key)}
                self.assertEqual({f"r5o {key} gone": ownership.NO_OWNER,
                                  f"r5o {key} disabled": ownership.OWNER_DISABLED},
                                 {name: reason for name, reason in rows.items() if name.startswith("r5o")})
        self.assertEqual(2, ownership.unowned_counts()["rule"])

    def test_page_is_for_superusers_and_lists_each_kind(self):
        url = reverse("pro_unowned_content")
        for user in (self.editor, self.maintainer, self.owner):
            self.login(user)
            self.assertEqual(404, self.client.get(url).status_code, user.username)
        self.login(self.admin)
        response = self.client.get(url, {"kind": "schedule"})
        self.assertContains(response, "r5o schedule gone")
        self.assertContains(response, "r5o schedule disabled")
        self.assertNotContains(response, "r5o schedule owned")
        self.assertContains(response, "Owner disabled")
        self.assertContains(response, "r5o Team")
        self.assertEqual(405, self.client.get(reverse("pro_unowned_content_transfer")).status_code)

    def test_get_writes_nothing_and_costs_the_same_whatever_is_listed(self):
        self.login(self.admin)
        url = reverse("pro_unowned_content")
        self.client.get(url)
        with CaptureQueriesContext(connection) as few:
            self.client.get(url, {"kind": "rule"})
        Rule.objects.bulk_create([Rule(name=f"r5o bulk {n}", owner=None) for n in range(30)])
        with CaptureQueriesContext(connection) as many:
            response = self.client.get(url, {"kind": "rule"})
        self.assertContains(response, "r5o bulk 29")
        self.assertEqual(len(few.captured_queries), len(many.captured_queries))
        self.assertFalse([q["sql"] for q in many.captured_queries
                          if WRITES.search(q["sql"]) and "django_session" not in q["sql"]])


@override_settings(PRO_RBAC_ENABLED=True)
class TransferTest(OwnershipWorld):

    def test_transfer_to_a_group_hands_management_to_its_owners_and_maintainers(self):
        for key in ownership.KINDS:
            response = self.transfer(key, ("gone", "disabled", "owned"), str(self.team.pk))
            self.assertEqual(302, response.status_code)
        # Only unowned items move; an owned one is skipped and keeps its owner
        self.assertEqual(12, ContentOwner.objects.filter(group=self.team).count())
        self.assertFalse(ContentOwner.objects.filter(object_id=self.items["owned"]["rule"].pk, kind="rule").exists())
        for key in ownership.KINDS:
            self.assertEqual([], [o.name for o in ownership.unowned(key) if o.name.startswith("r5o")])
        rule = self.item("gone", "rule")
        self.assertFalse(rule.enabled)
        self.assertFalse(self.item("disabled", "schedule").enabled)
        self.assertFalse(self.item("gone", "receiver").enabled)
        # Rules: only the group's Owners and Maintainers (and superusers) control or save it
        rule_services.check_control_permission(self.maintainer, rule)
        rule_services.check_control_permission(self.admin, rule)
        for user in (self.member, self.editor):
            with self.assertRaises(PermissionDenied):
                rule_services.check_control_permission(user, rule)
        # Templates, blocks and themes: edit and delete pages
        for key, name in (("template", "pro_reporting_template_edit"), ("block", "pro_reporting_block_edit"),
                          ("theme", "pro_reporting_theme_edit")):
            url = reverse(name, args=(self.items["gone"][key].pk,))
            self.login(self.member)
            self.assertIn(self.client.get(url).status_code, (400, 403), key)
            self.login(self.maintainer)
            self.assertEqual(200, self.client.get(url).status_code, key)
        owned_url = reverse("pro_reporting_template_edit", args=(self.items["owned"]["template"].pk,))
        self.login(self.member)
        self.assertEqual(200, self.client.get(owned_url).status_code)
        # Schedules and receivers: the managers see them; members, the former owner and others do not
        schedule = self.items["disabled"]["schedule"]
        receiver = self.items["disabled"]["receiver"]
        for user, sees in ((self.maintainer, True), (self.member, False), (self.editor, False),
                           (self.disabled, False)):
            self.assertEqual(sees, schedules.visible_schedules(user).filter(pk=schedule.pk).exists(), user.username)
            self.assertEqual(sees, webhooks.visible_receivers(user).filter(pk=receiver.pk).exists(), user.username)
        self.assertTrue(webhooks.can_listen(self.maintainer, receiver))
        self.assertFalse(webhooks.can_listen(self.member, receiver))
        # Saving a transferred schedule makes the saver the user it runs as
        self.assertEqual(self.maintainer, schedules.runs_as(schedule, self.maintainer))
        owned = self.items["owned"]["schedule"]
        self.assertEqual(self.owner, schedules.runs_as(owned, self.admin))

    def test_transfer_to_the_instance(self):
        for key in ("rule", "schedule", "receiver"):
            self.assertEqual(302, self.transfer(key, ("gone",), "instance").status_code)
        row = ContentOwner.objects.get(kind="rule", object_id=self.items["gone"]["rule"].pk)
        self.assertEqual((ContentOwner.INSTANCE, None, self.admin.pk),
                         (row.owner_type, row.group_id, row.transferred_by_id))
        # The kind's own permission decides
        rule_services.check_control_permission(self.editor, self.item("gone", "rule"))
        # Schedules and receivers of the instance are superusers'
        schedule = self.items["gone"]["schedule"]
        self.assertFalse(schedules.visible_schedules(self.maintainer).filter(pk=schedule.pk).exists())
        self.assertTrue(schedules.visible_schedules(self.admin).filter(pk=schedule.pk).exists())
        self.assertEqual(self.admin, schedules.runs_as(schedule, self.admin))

    def test_saving_a_group_rule_needs_its_managers(self):
        self.transfer("rule", ("gone",), str(self.team.pk))
        rule = self.item("gone", "rule")
        with self.assertRaises(PermissionDenied):
            rule_services.save_rule(user=self.member, rule=rule, name=rule.name, graph=chain(manual()))
        saved = rule_services.save_rule(user=self.maintainer, rule=rule, name=rule.name, graph=chain(manual()))
        # The saver becomes the user it runs as; the group still manages it
        self.assertEqual(self.maintainer, saved.owner)
        self.assertTrue(ContentOwner.objects.filter(kind="rule", object_id=rule.pk, group=self.team).exists())

    def test_transfer_is_audited_and_superuser_only(self):
        url = reverse("pro_unowned_content_transfer")
        rule = self.items["gone"]["rule"]
        for user in (self.editor, self.maintainer):
            self.login(user)
            self.assertEqual(404, self.client.post(url, {"kind": "rule", "ids": [rule.pk],
                                                         "target": "instance"}).status_code)
        with self.assertRaises(PermissionDenied):
            ownership.transfer(self.editor, "rule", [rule.pk])
        self.assertFalse(ContentOwner.objects.exists())
        self.transfer("rule", ("gone",), str(self.team.pk))
        event = apps.get_model("pro_rbac", "ContentOwnerEvent").objects.select_related("pgh_context").get()
        self.assertEqual(("insert", self.admin.pk, "transfer_content"),
                         (event.pgh_label, event.pgh_context.metadata["user"],
                          event.pgh_context.metadata["rbac_action"]))

    def test_deleting_the_group_turns_its_content_off_and_lists_it_again(self):
        self.transfer("rule", ("gone",), str(self.team.pk))
        self.transfer("schedule", ("gone",), str(self.team.pk))
        Rule.objects.filter(pk=self.items["gone"]["rule"].pk).update(enabled=True)
        ReportSchedule.objects.filter(pk=self.items["gone"]["schedule"].pk).update(enabled=True)
        member_services.delete_group(self.admin, self.team)
        self.assertFalse(self.item("gone", "rule").enabled)
        self.assertFalse(self.item("gone", "schedule").enabled)
        reasons = {o.name: o.unowned_reason for o in ownership.unowned("rule")}
        self.assertEqual(ownership.GROUP_DELETED, reasons["r5o rule gone"])
        # Only superusers manage unowned group content
        with self.assertRaises(PermissionDenied):
            rule_services.check_control_permission(self.maintainer, self.item("gone", "rule"))
        rule_services.check_control_permission(self.admin, self.item("gone", "rule"))


class OwnershipOffTest(OwnershipWorld):

    """RBAC mode off: the page is shown as unavailable and stored ownership changes nothing."""

    def test_unavailable_and_inert(self):
        self.login(self.admin)
        response = self.client.get(reverse("pro_unowned_content"))
        self.assertContains(response, "data-pro-unowned-unavailable")
        self.assertNotContains(response, "r5o rule gone")
        self.assertFalse(ownership.unowned("rule").exists())
        response = self.client.post(reverse("pro_unowned_content_transfer"),
                                    {"kind": "rule", "ids": [self.items["gone"]["rule"].pk], "target": "instance"})
        self.assertEqual(302, response.status_code)
        self.assertFalse(ContentOwner.objects.exists())
        # A row left from RBAC mode is ignored: legacy owners and permissions decide
        schedule = self.items["owned"]["schedule"]
        ContentOwner.objects.create(kind="schedule", object_id=schedule.pk, owner_type=ContentOwner.GROUP,
                                    group=self.team, transferred_at=schedule.created)
        ContentOwner.objects.create(kind="rule", object_id=self.items["owned"]["rule"].pk,
                                    owner_type=ContentOwner.GROUP, group=self.team, transferred_at=schedule.created)
        self.assertTrue(schedules.visible_schedules(self.owner).filter(pk=schedule.pk).exists())
        self.assertFalse(schedules.visible_schedules(self.maintainer).filter(pk=schedule.pk).exists())
        rule_services.check_control_permission(self.member, self.item("owned", "rule"))
        self.assertEqual(self.owner, schedules.runs_as(schedule, self.admin))
