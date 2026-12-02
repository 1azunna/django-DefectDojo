"""Mitigation Policies (pro_workflow): default handling, the finding card, filters, rules, API, audit and bounds."""
import importlib
import re
from pathlib import Path
from unittest.mock import patch

from django.apps import apps as django_apps
from django.core.cache import cache
from django.db import IntegrityError, connection, transaction
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from rest_framework.test import APIClient

from dojo.authorization import authorization
from dojo.authorization.roles_permissions import Permissions
from dojo.finding.ui.filters import FindingFilterWithoutObjectLookups
from dojo.importers.default_importer import DefaultImporter
from dojo.models import Development_Environment, Finding
from dojo.pro.governance import audit
from dojo.pro.rules import nodes
from dojo.pro.workflow import services, signals, tasks
from dojo.pro.workflow.constants import APPLY_LOCK_KEY, GENERAL_POLICY_TITLE
from dojo.pro.workflow.models import FindingMitigationPolicy, MitigationPolicy
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_rules_fixtures import RulesWorldMixin, manual

WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
SNYK = "Snyk Issue API Scan"
SNYK_SAMPLE = "snyk_issue_api/snyk_sca_scan_api_reachability.json"
STATUS_FIELDS = ("active", "verified", "is_mitigated", "mitigated", "false_p", "out_of_scope", "risk_accepted",
                 "duplicate", "sla_expiration_date")


def status_of(finding):
    finding.refresh_from_db()
    return {name: getattr(finding, name) for name in STATUS_FIELDS}


def policy_of(finding):
    return FindingMitigationPolicy.objects.filter(finding_id=finding.id).values_list("policy_id", flat=True).first()


class MitigationPolicyTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        # The test database was migrated empty, so the seeded policy is the default, as on a fresh install.
        cls.general = MitigationPolicy.objects.get(title=GENERAL_POLICY_TITLE)
        cls.general_was_default = cls.general.is_default
        cls.build_world()
        cls.environment, _ = Development_Environment.objects.get_or_create(name="Development")
        cls.xss = MitigationPolicy.objects.create(title="Cross-Site Scripting (XSS) Mitigation",
                                                  description="**Encode** output.")
        cls.sqli = MitigationPolicy.objects.create(title="SQL Injection Mitigation", description="Use parameters.")
        cls.finding_a = cls.make_finding(cls.test_a, "High", title="Finding on A")
        cls.finding_b = cls.make_finding(cls.test_b, "Low", title="Finding on B")

    def setUp(self):
        super().setUp()
        cache.delete(APPLY_LOCK_KEY)

    def make_default(self, policy):
        """Save ``policy`` as the default the way the pages do, and return the dispatched calls."""
        policy.is_default = True
        with patch("dojo.pro.workflow.services.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            services.save_policy(policy)
        return list(dispatch.call_args_list)

    def run_import(self):
        path = get_unit_tests_scans_path("") / SNYK_SAMPLE
        with patch("dojo.pro.workflow.signals.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True), Path(path).open(encoding="utf-8") as scan:
            test, *_ = DefaultImporter(scan_type=SNYK, user=self.admin, lead=self.admin, environment=self.environment,
                                       minimum_severity="Info", active=True, verified=True, scan_date=None,
                                       close_old_findings=False,
                                       engagement=self.test_a.engagement).process_scan(scan)
        return test, list(dispatch.call_args_list)

    # ----------------------------------------------------------------------------------------------
    # default
    # ----------------------------------------------------------------------------------------------

    def test_single_default(self):
        self.assertTrue(self.general_was_default, "the seeded policy is the default on a fresh install")
        calls = self.make_default(self.xss)
        self.assertEqual({self.xss.id}, set(MitigationPolicy.objects.filter(is_default=True).values_list("id", flat=True)))
        self.general.refresh_from_db()
        self.assertFalse(self.general.is_default)
        self.assertEqual(1, len(calls))
        self.assertIs(tasks.apply_default_policy, calls[0].args[0])
        self.assertTrue(calls[0].kwargs["force_async"])
        # Saving it again while it is already the default queues no second backfill.
        self.assertEqual([], self.make_default(self.xss))
        # The database refuses a second default row whatever the caller does.
        with self.assertRaises(IntegrityError), transaction.atomic():
            MitigationPolicy.objects.filter(id=self.sqli.id).update(is_default=True)

    def test_default_applied_to_existing_and_imported(self):
        services.set_finding_policy(self.finding_b, self.sqli, self.admin)  # chosen by a person
        before = status_of(self.finding_a)
        calls = self.make_default(self.xss)
        calls[0].args[0](*calls[0].args[1:], **{k: v for k, v in calls[0].kwargs.items() if k != "force_async"})
        self.assertEqual(self.xss.id, policy_of(self.finding_a))
        self.assertEqual(self.sqli.id, policy_of(self.finding_b), "a chosen policy is never replaced by the default")
        self.assertEqual(before, status_of(self.finding_a), "applying a policy changes no status or SLA field")

        test, dispatched = self.run_import()
        new_ids = set(Finding.objects.filter(test=test).values_list("id", flat=True))
        self.assertTrue(new_ids)
        self.assertEqual(1, len(dispatched))
        task, ids = dispatched[0].args
        self.assertIs(tasks.apply_default_to_findings, task)
        self.assertEqual(new_ids, set(ids))
        self.assertEqual(0, FindingMitigationPolicy.objects.filter(finding_id__in=new_ids).count())
        task(ids)
        self.assertEqual({self.xss.id}, set(FindingMitigationPolicy.objects.filter(finding_id__in=new_ids)
                                            .values_list("policy_id", flat=True)))
        self.assertEqual(len(new_ids), FindingMitigationPolicy.objects.filter(finding_id__in=new_ids).count())

        # A finding created by hand outside an import receives the default too.
        with patch("dojo.pro.workflow.signals.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            manual_finding = self.make_finding(self.test_b, "Medium", title="Created by hand")
        (task, ids), = (call.args for call in dispatch.call_args_list)
        task(ids)
        self.assertEqual(self.xss.id, policy_of(manual_finding))

    def test_backfill_is_bounded_resumes_and_runs_once_at_a_time(self):
        MitigationPolicy.objects.filter(is_default=True).update(is_default=False)
        MitigationPolicy.objects.filter(id=self.xss.id).update(is_default=True)
        extra = [self.make_finding(self.test_a, "Info", title=f"Extra {n}") for n in range(3)]
        services.set_finding_policy(extra[0], self.sqli, self.admin)
        without = Finding.objects.filter(pro_mitigation_policy__isnull=True).count()
        self.assertGreaterEqual(without, 4)
        first = services.backfill_default(max_chunks=1, chunk=2)
        self.assertEqual((2, False), (first["written"], first["complete"]))
        rest = services.backfill_default(max_chunks=100, chunk=2, after_id=first["last_id"])
        self.assertEqual((without - 2, True), (rest["written"], rest["complete"]))
        self.assertFalse(Finding.objects.filter(pro_mitigation_policy__isnull=True).exists())
        self.assertEqual(self.sqli.id, policy_of(extra[0]))
        cache.add(APPLY_LOCK_KEY, value=True, timeout=60)
        self.assertEqual({"skipped": "already running"}, services.backfill_default())

    def test_backfill_requeues_itself_until_complete(self):
        MitigationPolicy.objects.filter(is_default=True).update(is_default=False)
        MitigationPolicy.objects.filter(id=self.xss.id).update(is_default=True)
        for n in range(4):
            self.make_finding(self.test_b, "Info", title=f"Requeue {n}")
        self.assertGreaterEqual(Finding.objects.filter(pro_mitigation_policy__isnull=True).count(), 5)
        runs, after_ids = 0, []
        pending = [{"max_chunks": 1, "chunk": 2}]
        with patch("dojo.pro.workflow.tasks.dojo_dispatch_task") as dispatch:
            while pending:
                kwargs = pending.pop()
                outcome = tasks.apply_default_policy(**kwargs)
                runs += 1
                for call in dispatch.call_args_list:
                    self.assertEqual((tasks.apply_default_policy,), call.args)
                    self.assertTrue(call.kwargs.pop("force_async"))
                    self.assertEqual(outcome["last_id"], call.kwargs["after_id"])
                    after_ids.append(call.kwargs["after_id"])
                    pending.append(call.kwargs)
                dispatch.reset_mock()
                self.assertLess(runs, 20)
        self.assertGreaterEqual(runs, 3)
        self.assertEqual(sorted(after_ids), after_ids)
        self.assertFalse(Finding.objects.filter(pro_mitigation_policy__isnull=True).exists())
        self.assertTrue(outcome["complete"])

    def test_seed_is_default_only_on_a_fresh_install(self):
        seed = importlib.import_module("dojo.pro.workflow.migrations.0002_seed_general_policy").seed
        MitigationPolicy.objects.filter(title=GENERAL_POLICY_TITLE).delete()
        seed(django_apps, None)
        seeded = MitigationPolicy.objects.get(title=GENERAL_POLICY_TITLE)
        self.assertFalse(seeded.is_default, "an instance with findings gets the policy without a default")
        self.assertFalse(FindingMitigationPolicy.objects.exists())

    # ----------------------------------------------------------------------------------------------
    # pages
    # ----------------------------------------------------------------------------------------------

    def test_pages_need_sign_in_and_writes_need_the_configuration_permission(self):
        reader = Client()
        reader.force_login(self.reader)
        for url in (reverse("pro_mitigation_policies"), reverse("pro_mitigation_policy", args=[self.xss.id])):
            self.assertEqual(200, reader.get(url).status_code, url)
            self.assertEqual(302, Client().get(url).status_code, url)
        for url in (reverse("pro_mitigation_policy_add"), reverse("pro_mitigation_policy_edit", args=[self.xss.id]),
                    reverse("pro_mitigation_policy_delete", args=[self.xss.id])):
            assert_denied(self, reader.get(url), url)
            assert_denied(self, reader.post(url, {"title": "x", "description": "y"}), url)
        self.assertTrue(MitigationPolicy.objects.filter(id=self.xss.id, title=self.xss.title).exists())
        list_page = reader.get(reverse("pro_mitigation_policies")).content.decode()
        self.assertNotIn(reverse("pro_mitigation_policy_add"), list_page)

        staff = Client()
        staff.force_login(self.staff)
        response = staff.post(reverse("pro_mitigation_policy_add"),
                              {"title": "Path Traversal Mitigation", "description": "Normalise paths.", "is_default": "on"})
        created = MitigationPolicy.objects.get(title="Path Traversal Mitigation")
        self.assertRedirects(response, reverse("pro_mitigation_policy", args=[created.id]))
        self.assertEqual([created.id], list(MitigationPolicy.objects.filter(is_default=True).values_list("id", flat=True)))

    def test_delete_clears_findings(self):
        services.set_finding_policy(self.finding_a, self.xss, self.admin)
        before = status_of(self.finding_a)
        staff = Client()
        staff.force_login(self.staff)
        page = staff.get(reverse("pro_mitigation_policy_delete", args=[self.xss.id]))
        self.assertContains(page, "1 finding you can see uses this policy")
        response = staff.post(reverse("pro_mitigation_policy_delete", args=[self.xss.id]))
        self.assertRedirects(response, reverse("pro_mitigation_policies"))
        self.assertFalse(MitigationPolicy.objects.filter(id=self.xss.id).exists())
        self.assertIsNone(policy_of(self.finding_a))
        self.assertEqual(before, status_of(self.finding_a))

    def test_counts_only_findings_the_user_can_see(self):
        services.set_finding_policy(self.finding_a, self.xss, self.admin)
        services.set_finding_policy(self.finding_b, self.xss, self.admin)
        reader = Client()
        reader.force_login(self.reader)
        self.assertContains(reader.get(reverse("pro_mitigation_policy", args=[self.xss.id])),
                            "1 finding you can see uses this policy")
        admin = Client()
        admin.force_login(self.admin)
        self.assertContains(admin.get(reverse("pro_mitigation_policy", args=[self.xss.id])),
                            "2 findings you can see use this policy")

    def test_finding_card_requires_edit(self):
        url = reverse("pro_finding_mitigation_policy", args=[self.finding_a.id])
        before = status_of(self.finding_a)
        outsider = Client()
        outsider.force_login(self.outsider)
        self.assertEqual(404, outsider.post(url, {"policy": self.xss.id}).status_code)
        self.assertEqual(404, outsider.post(reverse("pro_finding_mitigation_policy", args=[999999]),
                                            {"policy": self.xss.id}).status_code)

        reader = Client()
        reader.force_login(self.reader)

        def view_only(user, obj, permission):
            return permission != Permissions.Finding_Edit and authorization.user_has_permission(
                user, obj, permission)

        with patch("dojo.pro.workflow.ui.views.user_has_permission", side_effect=view_only):
            assert_denied(self, reader.post(url, {"policy": self.xss.id}))
        self.assertIsNone(policy_of(self.finding_a))

        csrf_client = Client(enforce_csrf_checks=True)
        csrf_client.force_login(self.reader)
        self.assertEqual(403, csrf_client.post(url, {"policy": self.xss.id}).status_code)
        self.assertIsNone(policy_of(self.finding_a))

        response = reader.post(url, {"policy": self.xss.id})
        self.assertRedirects(response, reverse("view_finding", args=[self.finding_a.id]) + "#pro-mitigation-policy",
                             fetch_redirect_response=False)
        row = FindingMitigationPolicy.objects.get(finding_id=self.finding_a.id)
        self.assertEqual((self.xss.id, self.reader.id), (row.policy_id, row.set_by_id))
        self.assertEqual(before, status_of(self.finding_a))
        page = reader.get(reverse("view_finding", args=[self.finding_a.id]))
        self.assertContains(page, 'id="pro-mitigation-policy"')
        self.assertContains(page, "<strong>Encode</strong>", html=False)
        reader.post(url, {"policy": ""})
        self.assertIsNone(policy_of(self.finding_a))

    def test_filter(self):
        services.set_finding_policy(self.finding_a, self.xss, self.admin)
        services.set_finding_policy(self.finding_b, self.sqli, self.admin)
        queryset = Finding.objects.filter(id__in=[self.finding_a.id, self.finding_b.id])
        ui = FindingFilterWithoutObjectLookups({"mitigation_policy": [self.xss.id]}, queryset=queryset)
        self.assertEqual([self.finding_a.id], [f.id for f in ui.qs])
        api = APIClient()
        api.force_authenticate(self.admin)
        url = reverse("finding-list")
        response = api.get(url, {"mitigation_policy": f"{self.xss.id},{self.sqli.id}"})
        self.assertEqual(200, response.status_code)
        self.assertEqual({self.finding_a.id, self.finding_b.id}, {row["id"] for row in response.json()["results"]})
        only = api.get(url, {"mitigation_policy": str(self.sqli.id)}).json()["results"]
        self.assertEqual([self.finding_b.id], [row["id"] for row in only])

    def test_rules_action_sets_policy(self):
        clean, errors = nodes.validate_config("finding.set_mitigation_policy", {"policy": "999999"})
        self.assertTrue(errors)
        clean, errors = nodes.validate_config("finding.set_mitigation_policy", {"policy": str(self.sqli.id)})
        self.assertEqual(([], {"policy": str(self.sqli.id)}), (errors, clean))
        node = next(n for n in nodes.catalogue()["node_types"] if n["type"] == "finding.set_mitigation_policy")
        self.assertIn({"value": str(self.sqli.id), "label": self.sqli.title}, node["config_schema"][0]["options"])
        before = status_of(self.finding_a)
        rule = self.save(manual(products=[self.asset_a.id]), ("finding.set_mitigation_policy", clean))
        self.run_rule(rule)
        self.assertEqual(self.sqli.id, policy_of(self.finding_a))
        self.assertIsNone(policy_of(self.finding_b), "outside the rule's assets")
        self.assertEqual(before, status_of(self.finding_a))

    # ----------------------------------------------------------------------------------------------
    # API, audit, bounds
    # ----------------------------------------------------------------------------------------------

    def test_api_permissions(self):
        api = APIClient()
        list_url = reverse("mitigation_policies-list")
        detail_url = reverse("mitigation_policies-detail", args=[self.xss.id])
        self.assertIn(api.get(list_url).status_code, (401, 403))
        api.force_authenticate(self.reader)
        body = api.get(list_url).json()
        self.assertEqual({"id", "created", "updated", "title", "description", "is_default"}, set(body["results"][0]))
        self.assertEqual(403, api.post(list_url, {"title": "New", "description": "d"}).status_code)
        self.assertEqual(403, api.patch(detail_url, {"title": "Renamed"}).status_code)
        self.assertEqual(403, api.delete(detail_url).status_code)
        self.assertEqual(self.xss.title, MitigationPolicy.objects.get(id=self.xss.id).title)

        api.force_authenticate(self.staff)
        created = api.post(list_url, {"title": "New", "description": "d", "is_default": True}, format="json")
        self.assertEqual(201, created.status_code, created.content)
        self.assertEqual([created.json()["id"]], list(MitigationPolicy.objects.filter(is_default=True)
                                                       .values_list("id", flat=True)))
        self.assertEqual(200, api.get(reverse("mitigation_policies-delete-preview", args=[self.xss.id])).status_code)
        self.assertEqual(204, api.delete(detail_url).status_code)

    def test_changes_audited(self):
        policy_events = django_apps.get_model("pro_workflow", "MitigationPolicyEvent")
        row_events = django_apps.get_model("pro_workflow", "FindingMitigationPolicyEvent")
        self.assertIn("mitigationpolicy", audit.audit_models())
        self.assertIn("findingmitigationpolicy", audit.audit_models())
        self.xss.description = "Changed"
        services.save_policy(self.xss)
        services.set_finding_policy(self.finding_a, self.xss, self.admin)
        services.set_finding_policy(self.finding_a, self.sqli, self.admin)
        self.assertEqual(["insert", "update"], list(policy_events.objects.filter(pgh_obj_id=self.xss.id)
                                                     .order_by("pgh_id").values_list("pgh_label", flat=True)))
        self.assertEqual([("insert", self.xss.id), ("update", self.sqli.id)],
                         list(row_events.objects.filter(pgh_obj_id=self.finding_a.id).order_by("pgh_id")
                              .values_list("pgh_label", "policy_id")))

    def test_list_query_bound(self):
        admin = Client()
        admin.force_login(self.admin)
        url = reverse("pro_mitigation_policies") + "?page_size=100"
        admin.get(url)
        with CaptureQueriesContext(connection) as few:
            self.assertEqual(200, admin.get(url).status_code)
        MitigationPolicy.objects.bulk_create([MitigationPolicy(title=f"Policy {n}", description="d") for n in range(30)])
        with CaptureQueriesContext(connection) as many:
            self.assertEqual(200, admin.get(url).status_code)
        self.assertEqual(len(few), len(many))

    def test_get_has_no_writes(self):
        services.set_finding_policy(self.finding_a, self.xss, self.admin)
        urls = [reverse("pro_mitigation_policies"), reverse("pro_mitigation_policy", args=[self.xss.id]),
                reverse("pro_mitigation_policy_add"), reverse("pro_mitigation_policy_edit", args=[self.xss.id]),
                reverse("pro_mitigation_policy_delete", args=[self.xss.id])]
        admin = Client()
        admin.force_login(self.admin)
        with CaptureQueriesContext(connection) as ctx:
            for url in urls:
                self.assertEqual(200, admin.get(url).status_code, url)
        self.assertEqual([], [q["sql"] for q in ctx.captured_queries if WRITE.search(q["sql"])])
        with CaptureQueriesContext(connection) as ctx:
            self.assertEqual(200, admin.get(reverse("view_finding", args=[self.finding_a.id])).status_code)
        self.assertEqual([], [q["sql"] for q in ctx.captured_queries
                              if WRITE.search(q["sql"]) and "pro_workflow" in q["sql"]])


class MitigationPolicySignalTest(PinnedRulesListenerMixin, DojoTestCase):
    def test_import_hook_and_finding_save_only_dispatch(self):
        from dojo.pro.hooks import ImportEvent  # noqa: PLC0415 -- the event the hook receives

        event = ImportEvent(test_id=1, product_id=1, test_import_id=None, reimport=False, user_id=None,
                            new_finding_ids=(3, 1, 2), untouched_finding_ids=(9,))
        with patch("dojo.pro.workflow.signals.dojo_dispatch_task") as dispatch, \
                CaptureQueriesContext(connection) as queries, self.captureOnCommitCallbacks(execute=True):
            signals.on_import(event)
        self.assertEqual(0, len(queries))
        self.assertEqual([((tasks.apply_default_to_findings, [1, 2, 3]), {})],
                         [(call.args, call.kwargs) for call in dispatch.call_args_list])
