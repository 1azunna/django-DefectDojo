"""Adversarial review of the Triage Engine: regex cost, who may switch rules on/run/delete, tick idempotency."""
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.pro.rules import services, tasks
from dojo.pro.rules.conditions import ConditionError, check_regex
from dojo.pro.rules.constants import Channel, DeliveryStatus, Fidelity, Mode
from dojo.pro.rules.models import Rule, RuleDelivery
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_rules_fixtures import RulesWorldMixin, manual

VIEWS_DISPATCH = "dojo.pro.rules.ui.views.dojo_dispatch_task"
TASKS_DISPATCH = "dojo.pro.rules.tasks.dojo_dispatch_task"


def grant(user, *codenames):
    user.user_permissions.add(*Permission.objects.filter(codename__in=codenames, content_type__app_label="pro_rules"))


class RegexCostReviewTest(DojoTestCase):

    """Python's re has no timeout: patterns whose backtracking grows polynomially must be refused too."""

    def test_polynomial_patterns_are_refused(self):
        # Each of these takes seconds to minutes on a 5000-character subject with no match.
        for pattern in (".*.*!", "[a-z]+[a-z]+!", "a.*b.*c", "^.*.*.*!", r"\w+\s*\w+!", ".*a?b?c?!",
                        "[a-z]{1,100}[a-z]{1,100}!", "x|.*.*!"):
            with self.subTest(pattern=pattern), self.assertRaises(ConditionError):
                check_regex(pattern)

    def test_bounded_patterns_are_still_accepted(self):
        for pattern in (r"^tests?/.*\.py$", r"^sql\s+inj", "foo.*bar", r"\d{1,10}-\d{1,10}", r"^\d+-\d+$",
                        r"^CVE-\d{4}-\d+$", "(sql|xss).*inj", r"(?i)^/api/v[0-9]/", "[*+?]{2}", r"a\.b*"):
            with self.subTest(pattern=pattern):
                self.assertIsNotNone(check_regex(pattern))


class RuleControlReviewTest(RulesWorldMixin, DojoTestCase):

    """
    A rule acts with its owner's authority. Switching it on, running it or deleting it must need the same edit
    access a save needs: every asset it is scoped to, or, for an unscoped rule, every asset its owner can edit.
    """

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        grant(cls.reader, "view_rule", "change_rule", "delete_rule")
        cls.scoped_b = cls.save(manual(products=[cls.asset_b.id]), ("finding.add_tags", {"tags": ["b"]}),
                                name="B only", enabled=False)
        cls.unscoped = cls.save(manual(), ("finding.add_tags", {"tags": ["all"]}), name="Everything",
                                enabled=False)
        cls.scoped_a = cls.save(manual(products=[cls.asset_a.id]), ("finding.add_tags", {"tags": ["a"]}),
                                name="A only", enabled=False)

    def setUp(self):
        super().setUp()
        self.client.force_login(self.reader)  # edits asset A only, holds the rule configuration permissions

    def test_cannot_enable_run_or_delete_a_rule_reaching_assets_out_of_reach(self):
        for rule in (self.scoped_b, self.unscoped):
            with self.subTest(rule=rule.name):
                response = self.client.post(reverse("pro_rule_toggle", args=(rule.id,)), {"enabled": "true"})
                self.assertIn(response.status_code, (400, 403))
                rule.refresh_from_db()
                self.assertFalse(rule.enabled)
                with patch(VIEWS_DISPATCH) as dispatch:
                    response = self.client.post(reverse("pro_rule_run_now", args=(rule.id,)))
                self.assertIn(response.status_code, (400, 403))
                dispatch.assert_not_called()
                response = self.client.post(reverse("pro_rule_delete", args=(rule.id,)))
                self.assertIn(response.status_code, (400, 403))
                self.assertTrue(Rule.objects.filter(id=rule.id).exists())

    def test_rule_within_reach_can_be_controlled(self):
        response = self.client.post(reverse("pro_rule_toggle", args=(self.scoped_a.id,)), {"enabled": "true"})
        self.assertEqual(302, response.status_code)
        self.scoped_a.refresh_from_db()
        self.assertTrue(self.scoped_a.enabled)
        with patch(VIEWS_DISPATCH) as dispatch:
            self.assertEqual(302, self.client.post(reverse("pro_rule_run_now", args=(self.scoped_a.id,))).status_code)
        dispatch.assert_called_once()

    def test_superuser_and_staff_keep_full_control(self):
        for user in (self.admin, self.staff):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                response = self.client.post(reverse("pro_rule_toggle", args=(self.unscoped.id,)), {"enabled": "true"})
                self.assertEqual(302, response.status_code)


class ScheduleTickReviewTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_overlapping_ticks_start_a_slot_once(self):
        schedule = ("trigger.schedule", {"frequency": "hourly", "minute": "15", "hour": "0", "weekday": "0",
                                         "products": [], "conditions": [], "mode": "all"})
        rule = self.save(schedule, name="Hourly")
        Rule.objects.filter(id=rule.id).update(next_run_at=timezone.now() - timedelta(minutes=20))
        real_next_run = services.next_run
        state = {"inner": False}

        def next_run_with_a_second_tick(schedule, after=None):
            # A second beat (or a retried one) reads the same due rule before the first books its next slot.
            if not state["inner"]:
                state["inner"] = True
                tasks.schedule_tick()
            return real_next_run(schedule, after)

        with patch(TASKS_DISPATCH) as dispatch, \
                patch("dojo.pro.rules.tasks.services.next_run", side_effect=next_run_with_a_second_tick):
            tasks.schedule_tick()
        self.assertEqual(1, dispatch.call_count)


class DeliveryRedactionReviewTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        grant(cls.reader, "view_rule")
        finding = cls.make_finding(cls.test_b, "Critical", title="Secret B finding title")
        cls.secret_title = finding.title  # as saved (title case)
        RuleDelivery.objects.create(
            rule_name="Per item", channel=Channel.WEBHOOK, target="https://hooks.example.com/x",
            title=finding.title, finding=finding, finding_title=finding.title, product=cls.asset_b,
            payload={"findings": [{"title": finding.title}]}, mode=Mode.SIMULATE, status=DeliveryStatus.SIMULATED,
            payload_fidelity=Fidelity.EXACT)

    def test_redacted_delivery_does_not_show_the_finding_title(self):
        self.client.force_login(self.reader)  # cannot view asset B
        response = self.client.get(reverse("pro_rule_deliveries"))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "Hidden: this delivery lists findings of assets you cannot view.")
        self.assertNotContains(response, self.secret_title)
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse("pro_rule_deliveries")), self.secret_title)


class DeliveryListQueryReviewTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def make(self, n):
        RuleDelivery.objects.bulk_create(RuleDelivery(
            rule_name="R", channel=Channel.ALERT, title=f"T{i}", mode=Mode.LIVE, status=DeliveryStatus.SENT,
            replayed_by=self.admin, replayed_at=timezone.now()) for i in range(n))

    def test_page_queries_do_not_grow_with_replayed_rows(self):
        self.client.force_login(self.admin)
        self.make(1)
        with CaptureQueriesContext(connection) as one:
            self.assertEqual(200, self.client.get(reverse("pro_rule_deliveries")).status_code)
        self.make(9)
        with CaptureQueriesContext(connection) as ten:
            self.assertEqual(200, self.client.get(reverse("pro_rule_deliveries")).status_code)
        self.assertEqual(len(one), len(ten))
