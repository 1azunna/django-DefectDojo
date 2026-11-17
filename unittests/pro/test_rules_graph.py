"""Triage Engine graph validation, versioning, scheduling and the shipped templates."""
from datetime import datetime

from django.core.exceptions import PermissionDenied
from django.utils import timezone

from dojo.pro.rules import services
from dojo.pro.rules.graph import is_linear, validate_graph
from dojo.pro.rules.models import Rule, RuleSecret, RuleVersion
from dojo.pro.rules.templates_library import TEMPLATES
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_rules_fixtures import RulesWorldMixin, chain, cond, manual


def errors_of(graph, **kwargs):
    return validate_graph(graph, **kwargs)[1]


class GraphValidationTest(DojoTestCase):
    def test_valid_chain(self):
        graph = chain(manual(), ("filter.if", {"conditions": [cond("finding.severity", "eq", "High")], "mode": "all"}),
                      ("finding.add_tags", {"tags": ["x"]}))
        clean, errors = validate_graph(graph)
        self.assertEqual([], errors)
        self.assertTrue(is_linear(clean))

    def test_trigger_count(self):
        self.assertTrue(errors_of({"nodes": [], "edges": []}))
        self.assertTrue(errors_of(chain(("finding.add_tags", {"tags": ["x"]}))))
        self.assertTrue(errors_of(chain(manual(), manual())))

    def test_unknown_type_duplicate_id_and_bad_handle(self):
        graph = chain(manual(), ("finding.delete_everything", {}))
        self.assertTrue(any("unknown type" in e for e in errors_of(graph)))
        graph = chain(manual(), ("finding.add_tags", {"tags": ["x"]}))
        graph["nodes"][1]["id"] = "n1"
        self.assertTrue(any("used twice" in e for e in errors_of(graph)))
        graph = chain(manual(), ("finding.add_tags", {"tags": ["x"]}))
        graph["edges"][0]["sourceHandle"] = "true"
        self.assertTrue(any("no output named" in e for e in errors_of(graph)))

    def test_cycle_and_orphan(self):
        graph = chain(manual(), ("flow.limit", {"count": 5}), ("flow.limit", {"count": 4}))
        graph["edges"].append({"id": "loop", "source": "n3", "target": "n2", "sourceHandle": "out"})
        self.assertTrue(any("loop" in e for e in errors_of(graph)))
        graph = chain(manual(), ("flow.limit", {"count": 5}))
        graph["nodes"].append({"id": "n9", "type": "flow.limit", "config": {"count": 1}})
        self.assertTrue(any("not connected" in e for e in errors_of(graph)))

    def test_config_is_validated(self):
        self.assertTrue(errors_of(chain(manual(cond("finding.title", "matches", "(a+)+")))))
        self.assertTrue(errors_of(chain(manual(), ("flow.limit", {"count": 0}))))
        self.assertTrue(errors_of(chain(manual(), ("finding.set_severity", {"severity": "P1"}))))
        self.assertTrue(errors_of(chain(manual(), ("finding.add_note", {"note": "{{ settings.SECRET_KEY }}"}))))
        self.assertTrue(errors_of(chain(manual(), ("notify.alert", {"title": "{{ finding.title }}", "description": "",
                                                                    "recipients": []}))))

    def test_unavailable_nodes_are_refused(self):
        graph = chain(manual(), ("notify.webhook", {"endpoint": None, "url": "https://example.com/h"}))
        errors = errors_of(graph, unavailable={"notify.webhook": "switched off"})
        self.assertTrue(any("switched off" in e for e in errors))

    def test_shipped_templates_are_valid(self):
        for template in TEMPLATES:
            with self.subTest(template=template["slug"]):
                self.assertEqual([], errors_of(template["graph"]))


class SaveRuleTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_versions_owner_and_denormalised_fields(self):
        rule = self.save(("trigger.finding", {"on": "closed", "products": [], "conditions": [], "mode": "all"}),
                         enabled=False, user=self.staff)
        self.assertEqual((1, "trigger.finding", "closed", 1, self.staff), (rule.version, rule.trigger_type,
                                                                          rule.trigger_event, rule.node_count, rule.owner))
        services.set_enabled(rule, True)
        rule.refresh_from_db()
        self.assertEqual(1, rule.version)  # enabling is not a new version
        services.save_rule(user=self.admin, rule=rule, name="Renamed", mode="simulate", graph=rule.graph)
        rule.refresh_from_db()
        self.assertEqual((2, "Renamed", self.admin), (rule.version, rule.name, rule.owner))
        self.assertEqual([2, 1], list(RuleVersion.objects.filter(rule=rule).values_list("version", flat=True)))
        services.restore_version(rule, 1, self.staff)
        rule.refresh_from_db()
        self.assertEqual((3, "Rule"), (rule.version, rule.name))

    def test_validation_errors_and_unique_name(self):
        self.save(manual())
        with self.assertRaises(services.RuleValidationError) as ctx:
            services.save_rule(user=self.admin, name="rule", graph=chain(manual(cond("finding.title", "matches", "("))))
        self.assertEqual(2, len(ctx.exception.errors))
        self.assertFalse(Rule.objects.filter(name="rule").exists())

    def test_scoped_rule_needs_edit_access_to_every_asset(self):
        with self.assertRaises(PermissionDenied):
            services.save_rule(user=self.reader, name="Scoped", graph=chain(manual(products=[self.asset_b.id])))
        rule = services.save_rule(user=self.reader, name="Scoped", graph=chain(manual(products=[self.asset_a.id])))
        self.assertEqual(self.reader, rule.owner)

    def test_webhook_secret_is_write_only(self):
        settings = self._webhooks_on()
        graph = chain(manual(), ("notify.webhook", {"endpoint": None, "url": "https://hooks.example.com/a",
                                                    "secret": "s3cr3t-value"}))
        rule = services.save_rule(user=self.admin, name="Hook", graph=graph)
        self.assertNotIn("s3cr3t-value", str(rule.graph))
        self.assertTrue(rule.graph["nodes"][1]["config"]["secret_set"])
        stored = RuleSecret.objects.get(rule=rule, node_id="n2").value
        self.assertNotIn("s3cr3t-value", stored)
        self.assertNotIn("s3cr3t-value", str(RuleVersion.objects.get(rule=rule).graph))
        with self.assertRaises(services.RuleValidationError):
            services.save_rule(user=self.admin, name="Internal", graph=chain(manual(), (
                "notify.webhook", {"endpoint": None, "url": "http://127.0.0.1:8080/x"})))
        settings.enable_webhooks_notifications = False
        settings.save()

    def _webhooks_on(self):
        from dojo.models import System_Settings  # noqa: PLC0415

        settings = System_Settings.objects.get(no_cache=True)
        settings.enable_webhooks_notifications = True
        settings.save()
        return settings

    def test_switched_off_channel_blocks_enabling_not_drafting(self):
        self.admin.email = "sec@example.com"  # Triage Engine emails go only to DefectDojo users (on by default)
        self.admin.save()
        graph = chain(manual(), ("notify.email", {"recipients": ["sec@example.com"], "subject": "s", "body": "b"}))
        rule = services.save_rule(user=self.admin, name="Mail", graph=graph, enabled=False)
        with self.assertRaises(services.RuleValidationError) as ctx:
            services.set_enabled(rule, True)
        self.assertIn("Email notifications are switched off", ctx.exception.errors[0])
        with self.assertRaises(services.RuleValidationError):
            services.save_rule(user=self.admin, rule=rule, name="Mail", graph=graph, enabled=True)

    def test_templates_create_disabled_simulate_rules(self):
        rule = services.create_from_template(TEMPLATES[0], self.admin)
        again = services.create_from_template(TEMPLATES[0], self.admin)
        self.assertEqual((False, "simulate", TEMPLATES[0]["slug"]), (rule.enabled, rule.mode,
                                                                     Rule.objects.get(id=rule.id).template_slug))
        self.assertTrue(again.name.endswith("(2)"))
        for template in TEMPLATES:  # every template can be created whatever this instance has switched on
            services.create_from_template(template, self.admin)


class ScheduleTest(DojoTestCase):
    def test_next_run_slots(self):
        tz = timezone.get_current_timezone()
        after = datetime(2026, 3, 4, 10, 20, tzinfo=tz)  # a Wednesday
        hourly = services.next_run({"frequency": "hourly", "minute": 15}, after)
        self.assertEqual((11, 15), (hourly.hour, hourly.minute))
        daily = services.next_run({"frequency": "daily", "minute": 30, "hour": 6}, after)
        self.assertEqual((5, 6, 30), (daily.day, daily.hour, daily.minute))
        weekly = services.next_run({"frequency": "weekly", "minute": 0, "hour": 8, "weekday": 0}, after)
        self.assertEqual((9, 0), (weekly.day, weekly.weekday()))
        self.assertIsNone(services.next_run({}, after))
