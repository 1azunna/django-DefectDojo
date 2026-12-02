"""
AI Governance Policies (P7 7.4; spec: dojo/pro/guide/ai-sensei.md "AI Governance Policies").

The world: two organizations; Org One holds Alpha (the viewer's asset) and Beta (hidden from the viewer), Org Two holds
Gamma. Alpha's findings carry openai 0.28.0 and 1.3.0 and langchain_core; Beta's torch; Gamma's openai.
"""
import re
from unittest.mock import patch

from django.conf import settings
from django.core.cache import cache
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.caching import reset_l1_cache
from dojo.models import (
    Dojo_User,
    Engagement,
    Finding,
    Product,
    Product_Type,
    System_Settings,
    Test,
    Test_Import,
    Test_Type,
)
from dojo.pro.attack_surface import ai, governance, tasks
from dojo.pro.attack_surface.constants import GOVERNANCE_SCAN_TYPE
from dojo.pro.attack_surface.models import AIComponentVerdict, AIGovernancePolicy, AIGovernanceSettings
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_read_only_mcp import set_read_only_mode

WRITES = re.compile(r"\b(INSERT|UPDATE|DELETE)\b")


def policy(name="P", *, scope="global", organization=None, asset=None, match_type="purl_glob", match_value="pkg:generic/*",
           decision=ai.UNAUTHORIZED, severity="", enabled=True, pk=None, save=False, justification=""):
    row = AIGovernancePolicy(name=name, scope=scope, organization=organization, asset=asset, match_type=match_type,
                             match_value=match_value, decision=decision, severity=severity, enabled=enabled,
                             justification=justification)
    if save:
        row.save()
    elif pk is not None:
        row.pk = row.id = pk
    return row


class GovernanceWorld(DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.create(username="gv-admin", is_superuser=True, is_staff=True)
        cls.viewer = Dojo_User.objects.create(username="gv-viewer")
        cls.org_admin = Dojo_User.objects.create(username="gv-org-admin")
        cls.outsider = Dojo_User.objects.create(username="gv-outsider")
        cls.test_type, _ = Test_Type.objects.get_or_create(name="GV Unit Scan")
        cls.org1 = Product_Type.objects.create(name="GV Org One")
        cls.org2 = Product_Type.objects.create(name="GV Org Two")
        cls.alpha = Product.objects.create(name="GV Alpha", prod_type=cls.org1, description="a")
        cls.beta = Product.objects.create(name="GV Beta", prod_type=cls.org1, description="b")
        cls.gamma = Product.objects.create(name="GV Gamma", prod_type=cls.org2, description="g")
        cls.alpha.authorized_users.add(cls.viewer)
        cls.org1.authorized_users.add(cls.org_admin)
        cls.alpha_test, cls.beta_test, cls.gamma_test = (cls.make_test(p) for p in (cls.alpha, cls.beta, cls.gamma))
        cls.make_finding(cls.alpha_test, "openai old", "openai", "0.28.0")
        cls.make_finding(cls.alpha_test, "openai new", "openai", "1.3.0")
        cls.make_finding(cls.alpha_test, "langchain", "langchain_core", "0.1.0")
        cls.make_finding(cls.alpha_test, "not ai", "requests", "2.0")
        cls.make_finding(cls.beta_test, "torch", "torch", "2.1.0")
        cls.make_finding(cls.gamma_test, "openai gamma", "openai", "1.0.0")

    @classmethod
    def make_test(cls, product):
        engagement = Engagement.objects.create(name=f"Eng {product.name}", product=product,
                                               target_start=timezone.now(), target_end=timezone.now())
        return Test.objects.create(engagement=engagement, test_type=cls.test_type, scan_type=cls.test_type.name,
                                   target_start=timezone.now(), target_end=timezone.now())

    @classmethod
    def make_finding(cls, test, title, component, version):
        finding = Finding(test=test, title=title, severity="High", reporter=cls.admin, active=True, verified=True,
                          description="d", mitigation="m", impact="i", component_name=component,
                          component_version=version)
        finding.save_no_options()
        return finding

    def setUp(self):
        super().setUp()
        System_Settings.objects.update(read_only_mode=False)
        cache.clear()
        reset_l1_cache()


class MatchingTest(GovernanceWorld):

    def test_exact_package_url_with_and_without_version(self):
        every = policy(match_type="purl", match_value="pkg:generic/openai")
        one = policy(match_type="purl", match_value="pkg:generic/openai@1.3.0")
        self.assertTrue(governance.matches(every, "openai", "0.28.0"))
        self.assertTrue(governance.matches(every, "openai", ""))
        self.assertTrue(governance.matches(one, "openai", "1.3.0"))
        self.assertFalse(governance.matches(one, "openai", "0.28.0"))
        self.assertFalse(governance.matches(one, "openai", ""))
        self.assertFalse(governance.matches(every, "openai-agents", "1.0"))
        self.assertFalse(governance.matches(every, "tiktoken", "1.0"))

    def test_package_url_pattern_and_version_pattern(self):
        langchain = policy(match_value="pkg:generic/langchain*")
        old = policy(match_value="pkg:generic/openai@0.*")
        one_char = policy(match_value="pkg:generic/torc?")
        self.assertTrue(governance.matches(langchain, "langchain-core", "0.1.0"))
        self.assertTrue(governance.matches(langchain, "langchain", ""))
        self.assertFalse(governance.matches(langchain, "llama-index", "1.0"))
        self.assertTrue(governance.matches(old, "openai", "0.28.0"))
        self.assertFalse(governance.matches(old, "openai", "1.3.0"))
        self.assertFalse(governance.matches(old, "openai", ""))
        self.assertTrue(governance.matches(one_char, "torch", "2.1.0"))
        self.assertFalse(governance.matches(one_char, "tor", "2.1.0"))
        self.assertTrue(governance.glob_match("a*b*c", "a-x-b-y-c"))
        self.assertFalse(governance.glob_match("a*b*c", "a-x-b-y-d"))
        self.assertTrue(governance.glob_match("*", ""))
        self.assertFalse(governance.glob_match("a[bc]", "ab"))  # only * and ? are wildcards
        self.assertTrue(governance.glob_match("a[bc]", "a[bc]"))

    def test_values_are_normalized_like_the_catalog(self):
        self.assertTrue(governance.matches(policy(match_type="purl", match_value=" PKG:generic/LangChain_Core "),
                                           "langchain-core", "0.1.0"))
        self.assertTrue(governance.matches(policy(match_value="pkg:generic/llama_index*"), "llama-index-core", "1"))

    def test_category_and_provider_match_every_version(self):
        sdk = policy(match_type="category", match_value=ai.LLM_SDK)
        openai = policy(match_type="provider", match_value="OpenAI")
        self.assertTrue(governance.matches(sdk, "openai", "0.28.0"))
        self.assertTrue(governance.matches(sdk, "anthropic", ""))
        self.assertFalse(governance.matches(sdk, "langchain-core", "0.1.0"))
        self.assertTrue(governance.matches(openai, "tiktoken", "1.0"))
        self.assertFalse(governance.matches(openai, "anthropic", "1.0"))
        self.assertFalse(governance.matches(openai, "not-in-catalog", "1.0"))

    def test_worst_case_pattern_stays_fast(self):
        import time  # noqa: PLC0415 -- this test only
        pattern = "pkg:generic/" + "*a" * 100 + "*b"
        start = time.perf_counter()
        self.assertFalse(governance.glob_match(pattern, "pkg:generic/" + "a" * 2000))
        self.assertLess(time.perf_counter() - start, 0.5)


class PrecedenceTest(GovernanceWorld):

    def decide(self, policies, product=None, name="openai", versions=("0.28.0", "1.3.0")):
        return governance.decide(policies, product or self.alpha, name, list(versions))

    def test_no_enabled_policy_matches_needs_review(self):
        result = self.decide([policy(match_type="purl", match_value="pkg:generic/anthropic", pk=1),
                              policy(match_type="provider", match_value="OpenAI", enabled=False, pk=2)])
        self.assertEqual((ai.NEEDS_REVIEW, None), (result.decision, result.policy))

    def test_most_specific_scope_wins(self):
        deny_all = policy("deny global", match_type="category", match_value=ai.LLM_SDK, pk=1)
        allow_org = policy("allow org", scope="organization", organization=self.org1, match_type="category",
                           match_value=ai.LLM_SDK, decision=ai.AUTHORIZED, pk=2)
        deny_asset = policy("deny asset", scope="asset", asset=self.alpha, match_type="category",
                            match_value=ai.LLM_SDK, pk=3)
        self.assertEqual(deny_all, self.decide([deny_all]).policy)
        self.assertEqual((ai.AUTHORIZED, allow_org), astuple(self.decide([deny_all, allow_org])))
        self.assertEqual((ai.UNAUTHORIZED, deny_asset), astuple(self.decide([allow_org, deny_asset, deny_all])))

    def test_within_a_scope_the_most_specific_match_wins(self):
        by_category = policy("c", match_type="category", match_value=ai.LLM_SDK, pk=1)
        by_provider = policy("p", match_type="provider", match_value="OpenAI", decision=ai.AUTHORIZED, pk=2)
        by_pattern = policy("g", match_value="pkg:generic/open*", decision=ai.NEEDS_REVIEW, pk=3)
        exact = policy("e", match_type="purl", match_value="pkg:generic/openai", decision=ai.AUTHORIZED, pk=4)
        self.assertEqual(by_provider, self.decide([by_category, by_provider]).policy)
        self.assertEqual(by_pattern, self.decide([by_category, by_provider, by_pattern]).policy)
        self.assertEqual(exact, self.decide([by_category, by_provider, by_pattern, exact]).policy)

    def test_ties_go_to_the_strictest_decision_then_the_lowest_id(self):
        allow = policy("allow", match_type="provider", match_value="OpenAI", decision=ai.AUTHORIZED, pk=1)
        review = policy("review", match_type="provider", match_value="OpenAI", decision=ai.NEEDS_REVIEW, pk=2)
        deny = policy("deny", match_type="provider", match_value="OpenAI", pk=3)
        deny_too = policy("deny too", match_type="provider", match_value="OpenAI", pk=4)
        self.assertEqual(review, self.decide([allow, review]).policy)
        self.assertEqual(deny, self.decide([deny_too, allow, review, deny]).policy)

    def test_the_package_takes_its_strictest_version(self):
        allow = policy("allow openai", match_type="provider", match_value="OpenAI", decision=ai.AUTHORIZED, pk=1)
        deny_old = policy("deny 0.x", match_value="pkg:generic/openai@0.*", severity="High", pk=2)
        result = self.decide([allow, deny_old])
        self.assertEqual((ai.UNAUTHORIZED, deny_old, "High", ("0.28.0",)),
                         (result.decision, result.policy, result.severity, result.versions))
        allowed = self.decide([allow, deny_old], versions=("1.3.0",))
        self.assertEqual((ai.AUTHORIZED, allow, "", ("1.3.0",)),
                         (allowed.decision, allowed.policy, allowed.severity, allowed.versions))

    def test_unauthorized_severity_defaults_to_medium_and_review_is_info(self):
        self.assertEqual("Medium", self.decide([policy(match_type="provider", match_value="OpenAI", pk=1)]).severity)
        self.assertEqual("Info", self.decide([]).severity)
        self.assertEqual("Info", self.decide([policy(decision=ai.NEEDS_REVIEW, pk=1)]).severity)

    def test_another_organizations_or_assets_policy_never_applies(self):
        other_org = policy("org two", scope="organization", organization=self.org2, match_type="provider",
                           match_value="OpenAI", pk=1)
        other_asset = policy("beta", scope="asset", asset=self.beta, match_type="provider", match_value="OpenAI", pk=2)
        self.assertEqual(ai.NEEDS_REVIEW, self.decide([other_org, other_asset]).decision)
        self.assertEqual(other_org, self.decide([other_org, other_asset], product=self.gamma).policy)
        self.assertFalse(governance.covers(other_org, self.alpha))
        self.assertTrue(governance.covers(policy(), self.alpha))


def astuple(result):
    return result.decision, result.policy


class EvaluationTest(GovernanceWorld):

    @staticmethod
    def run_asset(product, user):
        return tasks.evaluate_ai_governance_asset(product.id, user.id)

    @staticmethod
    def governance_findings(product):
        return Finding.objects.filter(test__engagement__product=product, test__test_type__name=GOVERNANCE_SCAN_TYPE)

    def verdicts(self, product):
        return {row.name: (row.decision, row.policy_name, row.severity, row.versions)
                for row in AIComponentVerdict.objects.filter(product=product)}

    def test_task_creates_findings_through_the_importer(self):
        deny = policy("No OpenAI", match_type="provider", match_value="OpenAI", justification="Use the gateway.",
                      save=True)
        self.run_asset(self.alpha, self.admin)
        finding = self.governance_findings(self.alpha).get()
        # Finding.save titlecases titles (OSS).
        self.assertEqual(("Unauthorized AI Package: Openai", "Medium", True, False, ""),
                         (finding.title, finding.severity, finding.active, finding.is_mitigated,
                          finding.component_name or ""))
        self.assertIn('"No OpenAI"', finding.description)
        self.assertIn("Justification: Use the gateway.", finding.description)
        self.assertIn("Versions: 0.28.0, 1.3.0", finding.description)
        self.assertEqual(("AI Governance", "AI Governance", self.admin),
                         (finding.test.engagement.name, finding.test.title, finding.reporter))
        self.assertEqual(1, Test_Import.objects.filter(test=finding.test).count())  # the OSS importer ran
        self.assertEqual({"openai": (ai.UNAUTHORIZED, deny.name, "Medium", "0.28.0, 1.3.0"),
                          "langchain-core": (ai.NEEDS_REVIEW, "", "Info", "0.1.0")}, self.verdicts(self.alpha))
        # Only the evaluated asset: Gamma's openai is not touched.
        self.assertFalse(self.governance_findings(self.gamma).exists())
        self.assertFalse(AIComponentVerdict.objects.filter(product=self.gamma).exists())

    def test_reimport_closes_the_finding_when_the_package_is_authorized(self):
        policy("No OpenAI", match_type="provider", match_value="OpenAI", save=True)
        self.run_asset(self.alpha, self.admin)
        finding = self.governance_findings(self.alpha).get()
        policy("Alpha may", scope="asset", asset=self.alpha, match_type="purl", match_value="pkg:generic/openai",
               decision=ai.AUTHORIZED, save=True)
        self.run_asset(self.alpha, self.admin)
        finding.refresh_from_db()
        self.assertEqual((False, True), (finding.active, finding.is_mitigated))
        self.assertEqual(2, Test_Import.objects.filter(test=finding.test).count())
        self.assertEqual(1, self.governance_findings(self.alpha).count())
        self.assertEqual(ai.AUTHORIZED, self.verdicts(self.alpha)["openai"][0])

    def test_reimport_closes_the_finding_when_the_package_disappears(self):
        policy("No agent frameworks", match_type="category", match_value=ai.AGENT_FRAMEWORK, save=True)
        self.run_asset(self.alpha, self.admin)
        finding = self.governance_findings(self.alpha).get(title__iexact="Unauthorized AI Package: langchain-core")
        Finding.objects.filter(test=self.alpha_test, component_name="langchain_core").delete()
        self.run_asset(self.alpha, self.admin)
        finding.refresh_from_db()
        self.assertEqual((False, True), (finding.active, finding.is_mitigated))
        self.assertNotIn("langchain-core", self.verdicts(self.alpha))

    def test_rerun_with_unchanged_inputs_creates_no_duplicate_and_rewrites_nothing(self):
        policy("No OpenAI", match_type="provider", match_value="OpenAI", save=True)
        self.run_asset(self.alpha, self.admin)
        stamps = dict(AIComponentVerdict.objects.filter(product=self.alpha).values_list("name", "evaluated_at"))
        result = self.run_asset(self.alpha, self.admin)
        self.assertEqual({"new": 0, "closed": 0, "untouched": 1}, result)
        self.assertEqual(1, self.governance_findings(self.alpha).count())
        self.assertEqual(1, Engagement.objects.filter(product=self.alpha, name="AI Governance").count())
        self.assertEqual(stamps, dict(AIComponentVerdict.objects.filter(product=self.alpha)
                                      .values_list("name", "evaluated_at")))

    def test_needs_review_setting_raises_info_findings(self):
        AIGovernanceSettings.objects.create(needs_review_findings=True)
        self.run_asset(self.alpha, self.admin)
        self.assertEqual({("ai package needs review: langchain-core", "Info"),
                          ("ai package needs review: openai", "Info")},
                         {(title.lower(), severity) for title, severity
                          in self.governance_findings(self.alpha).values_list("title", "severity")})

    def test_nothing_to_report_creates_no_engagement_or_test(self):
        policy("OpenAI ok", match_type="provider", match_value="OpenAI", decision=ai.AUTHORIZED, save=True)
        self.assertIsNone(self.run_asset(self.alpha, self.admin))
        self.assertFalse(Engagement.objects.filter(product=self.alpha, name="AI Governance").exists())
        self.assertEqual(ai.AUTHORIZED, self.verdicts(self.alpha)["openai"][0])

    def test_read_only_mode_skips_the_tasks(self):
        policy("No OpenAI", match_type="provider", match_value="OpenAI", save=True)
        set_read_only_mode(enabled=True)
        with patch("dojo.pro.attack_surface.tasks.dojo_dispatch_task") as dispatch:
            self.assertIsNone(tasks.evaluate_ai_governance())
            self.assertIsNone(self.run_asset(self.alpha, self.admin))
        dispatch.assert_not_called()
        self.assertFalse(AIComponentVerdict.objects.exists())
        self.assertFalse(self.governance_findings(self.alpha).exists())

    def test_fan_out_dispatches_each_asset_async_and_the_nightly_entry_runs_it(self):
        with patch("dojo.pro.attack_surface.tasks.dojo_dispatch_task") as dispatch:
            self.assertEqual(3, tasks.evaluate_ai_governance(user_id=self.admin.id))
            self.assertEqual(1, tasks.evaluate_ai_governance(product_ids=[self.beta.id]))
        self.assertEqual([((tasks.evaluate_ai_governance_asset, product.id, user_id), {"force_async": True})
                          for product, user_id in ((self.alpha, self.admin.id), (self.beta, self.admin.id),
                                                   (self.gamma, self.admin.id), (self.beta, None))],
                         [(c.args, c.kwargs) for c in dispatch.call_args_list])
        entry = settings.CELERY_BEAT_SCHEDULE["pro-ai-governance-nightly"]
        self.assertEqual("dojo.pro.attack_surface.tasks.evaluate_ai_governance", entry["task"])

    def test_nightly_run_attributes_findings_to_the_first_active_superuser(self):
        policy("No OpenAI", match_type="provider", match_value="OpenAI", save=True)
        first = Dojo_User.objects.filter(is_superuser=True, is_active=True).order_by("id").first()
        tasks.evaluate_ai_governance_asset(self.alpha.id)
        self.assertEqual(first, self.governance_findings(self.alpha).get().reporter)


def form_data(**overrides):
    data = {"name": "Policy", "scope": "global", "organization": "", "asset": "", "match_type": "provider",
            "match_value": "OpenAI", "decision": ai.UNAUTHORIZED, "severity": "", "justification": "", "enabled": "on"}
    data.update(overrides)
    return {key: value for key, value in data.items() if value is not None}


class PagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, GovernanceWorld):

    LIST = "pro_ai_governance_policies"

    def setUp(self):
        super().setUp()
        self.global_policy = policy("Global deny", match_type="provider", match_value="OpenAI", save=True)
        self.alpha_policy = policy("Alpha allow", scope="asset", asset=self.alpha, match_type="purl",
                                   match_value="pkg:generic/openai", decision=ai.AUTHORIZED, save=True)
        self.beta_policy = policy("Beta secret deny", scope="asset", asset=self.beta, match_type="category",
                                  match_value=ai.ML_FRAMEWORK, save=True)
        self.org2_policy = policy("Org Two secret", scope="organization", organization=self.org2,
                                  match_type="provider", match_value="OpenAI", save=True)

    def listing(self, user):
        self.client.force_login(user)
        response = self.client.get(reverse(self.LIST))
        self.assertEqual(200, response.status_code)
        return response

    def test_page_lists_only_the_policies_of_what_the_viewer_can_see(self):
        AIComponentVerdict.objects.create(product=self.alpha, name="openai", decision=ai.UNAUTHORIZED,
                                          policy=self.global_policy, evaluated_at=timezone.now())
        AIComponentVerdict.objects.create(product=self.beta, name="openai", decision=ai.UNAUTHORIZED,
                                          policy=self.global_policy, evaluated_at=timezone.now())
        AIComponentVerdict.objects.create(product=self.gamma, name="openai", decision=ai.UNAUTHORIZED,
                                          policy=self.global_policy, evaluated_at=timezone.now())
        response = self.listing(self.viewer)
        rows = {row["policy"].name: row for row in response.context["rows"]}
        self.assertEqual({"Global deny", "Alpha allow"}, set(rows))
        self.assertEqual(1, rows["Global deny"]["verdicts"])  # Alpha's verdict only: Beta and Gamma are hidden
        content = response.content.decode()
        for hidden in ("Beta secret deny", "Org Two secret", "GV Beta", "GV Gamma", "GV Org Two"):
            with self.subTest(hidden=hidden):
                self.assertNotIn(hidden, content)
        admin_rows = {row["policy"].name: row for row in self.listing(self.admin).context["rows"]}
        self.assertEqual(4, len(admin_rows))
        self.assertEqual(3, admin_rows["Global deny"]["verdicts"])
        self.assertEqual({"Global deny"}, {row["policy"].name for row in self.listing(self.outsider).context["rows"]})

    def test_hidden_policies_are_404_and_locations_off_is_404(self):
        self.client.force_login(self.viewer)
        for name, pk in (("pro_ai_governance_policy_edit", self.beta_policy.pk),
                         ("pro_ai_governance_policy_edit", self.org2_policy.pk),
                         ("pro_ai_governance_policy_delete", self.beta_policy.pk)):
            with self.subTest(name=name, pk=pk):
                method = self.client.post if name.endswith("delete") else self.client.get
                self.assertEqual(404, method(reverse(name, args=[pk])).status_code)
        with override_settings(V3_FEATURE_LOCATIONS=False):
            for user in (self.admin, self.viewer):
                self.client.force_login(user)
                self.assertEqual(404, self.client.get(reverse(self.LIST)).status_code)
        self.assertTrue(AIGovernancePolicy.objects.filter(pk=self.beta_policy.pk).exists())

    def test_only_a_superuser_changes_a_global_policy(self):
        edit = reverse("pro_ai_governance_policy_edit", args=[self.global_policy.pk])
        for user in (self.viewer, self.org_admin):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                assert_denied(self, self.client.get(edit))
                assert_denied(self, self.client.post(edit, form_data(name="changed")))
                assert_denied(self, self.client.post(reverse("pro_ai_governance_policy_delete",
                                                             args=[self.global_policy.pk])))
                response = self.client.post(reverse("pro_ai_governance_policy_add"), form_data(name="Mine"))
                self.assertEqual(200, response.status_code)
                self.assertIn("scope", response.context["form"].errors)
                assert_denied(self, self.client.post(reverse("pro_ai_governance_evaluate")))
                assert_denied(self, self.client.post(reverse("pro_ai_governance_settings"),
                                                     {"needs_review_findings": "on"}))
        self.global_policy.refresh_from_db()
        self.assertEqual("Global deny", self.global_policy.name)
        self.assertFalse(AIGovernancePolicy.objects.filter(name="Mine").exists())
        self.assertFalse(AIGovernanceSettings.objects.exists())

    def test_asset_and_organization_policies_need_edit_on_their_scope(self):
        add = reverse("pro_ai_governance_policy_add")
        with patch("dojo.pro.attack_surface.ui.governance.dojo_dispatch_task"):
            self.client.force_login(self.viewer)
            with self.captureOnCommitCallbacks(execute=True):
                response = self.client.post(add, form_data(name="Viewer asset", scope="asset", asset=self.alpha.pk))
            self.assertEqual(302, response.status_code, response.content[:400])
            for scope, field, target in (("asset", "asset", self.beta), ("organization", "organization", self.org1)):
                with self.subTest(scope=scope):
                    response = self.client.post(add, form_data(name="No", scope=scope, **{field: target.pk}))
                    self.assertEqual(200, response.status_code)
                    self.assertIn(field, response.context["form"].errors)
            self.client.force_login(self.org_admin)
            with self.captureOnCommitCallbacks(execute=True):
                response = self.client.post(add, form_data(name="Org one", scope="organization",
                                                           organization=self.org1.pk))
            self.assertEqual(302, response.status_code)
            # Moving the viewer's asset policy to Beta needs edit on Beta too.
            mine = AIGovernancePolicy.objects.get(name="Viewer asset")
            self.client.force_login(self.viewer)
            response = self.client.post(reverse("pro_ai_governance_policy_edit", args=[mine.pk]),
                                        form_data(name="Moved", scope="asset", asset=self.beta.pk))
            self.assertEqual(200, response.status_code)
            self.assertIn("asset", response.context["form"].errors)
        self.assertEqual({"Viewer asset", "Org one"},
                         set(AIGovernancePolicy.objects.filter(name__in=["Viewer asset", "Org one", "No", "Moved"])
                             .values_list("name", flat=True)))
        self.assertEqual((self.viewer.id, self.viewer.id), (mine.created_by_id, mine.updated_by_id))

    def test_form_validates_match_values_and_clears_what_the_scope_and_decision_do_not_use(self):
        self.client.force_login(self.admin)
        add = reverse("pro_ai_governance_policy_add")
        bad = (("purl", "pkg:npm/openai"), ("purl", "openai"), ("purl_glob", "pkg:pypi/*"),
               ("category", "not-a-category"), ("provider", "Nobody"), ("purl_glob", "pkg:generic/" + "a" * 250))
        for match_type, value in bad:
            with self.subTest(match_type=match_type, value=value):
                response = self.client.post(add, form_data(match_type=match_type, match_value=value))
                self.assertEqual(200, response.status_code)
                self.assertIn("match_value", response.context["form"].errors)
        with patch("dojo.pro.attack_surface.ui.governance.dojo_dispatch_task"), \
                self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(add, form_data(name="Clean", scope="global", asset=self.alpha.pk,
                                                       organization=self.org1.pk, decision=ai.AUTHORIZED,
                                                       severity="High", match_type="provider",
                                                       match_value="openai"))
        self.assertEqual(302, response.status_code, response.content[:400])
        clean = AIGovernancePolicy.objects.get(name="Clean")
        self.assertEqual((None, None, "", "OpenAI"),
                         (clean.organization_id, clean.asset_id, clean.severity, clean.match_value))

    def test_save_and_delete_dispatch_the_evaluation_on_commit_for_the_covered_assets(self):
        self.client.force_login(self.admin)
        with patch("dojo.pro.attack_surface.ui.governance.dojo_dispatch_task") as dispatch:
            with self.captureOnCommitCallbacks(execute=False) as callbacks:
                self.client.post(reverse("pro_ai_governance_policy_edit", args=[self.alpha_policy.pk]),
                                 form_data(name="Alpha allow", scope="asset", asset=self.alpha.pk,
                                           match_type="purl", match_value="pkg:generic/openai",
                                           decision=ai.AUTHORIZED))
            dispatch.assert_not_called()  # nothing before the commit
            for callback in callbacks:
                callback()
            with self.captureOnCommitCallbacks(execute=True):
                self.client.post(reverse("pro_ai_governance_policy_edit", args=[self.alpha_policy.pk]),
                                 form_data(name="Org two", scope="organization", organization=self.org2.pk))
                self.client.post(reverse("pro_ai_governance_policy_delete", args=[self.org2_policy.pk]))
                self.client.post(reverse("pro_ai_governance_policy_delete", args=[self.global_policy.pk]))
                self.client.post(reverse("pro_ai_governance_evaluate"))
        evaluate = tasks.evaluate_ai_governance
        self.assertEqual([
            ((evaluate,), {"product_ids": [self.alpha.id], "user_id": self.admin.id, "force_async": True}),
            # The old scope (Alpha) and the new one (Org Two: Gamma) together.
            ((evaluate,), {"product_ids": [self.alpha.id, self.gamma.id], "user_id": self.admin.id,
                           "force_async": True}),
            ((evaluate,), {"product_ids": [self.gamma.id], "user_id": self.admin.id, "force_async": True}),
            ((evaluate,), {"product_ids": None, "user_id": self.admin.id, "force_async": True}),
            ((evaluate,), {"product_ids": None, "user_id": self.admin.id, "force_async": True}),
        ], [(c.args, c.kwargs) for c in dispatch.call_args_list])
        self.assertFalse(AIGovernancePolicy.objects.filter(pk__in=[self.org2_policy.pk, self.global_policy.pk])
                         .exists())

    def test_settings_switch_saves_and_dispatches(self):
        self.client.force_login(self.admin)
        with patch("dojo.pro.attack_surface.ui.governance.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("pro_ai_governance_settings"), {"needs_review_findings": "on"})
        self.assertEqual(302, response.status_code)
        self.assertTrue(AIGovernanceSettings.load().needs_review_findings)
        self.assertEqual(1, dispatch.call_count)

    def test_get_writes_nothing_and_query_count_does_not_grow_with_policies(self):
        self.client.force_login(self.viewer)
        url = reverse(self.LIST)
        self.client.get(url)
        with CaptureQueriesContext(connection) as before:
            self.client.get(url)
        for index in range(15):
            policy(f"Alpha extra {index}", scope="asset", asset=self.alpha, match_type="provider",
                   match_value="OpenAI", save=True)
            AIComponentVerdict.objects.create(product=self.alpha, name=f"pkg-{index}", decision=ai.UNAUTHORIZED,
                                              policy=self.alpha_policy, evaluated_at=timezone.now())
        with CaptureQueriesContext(connection) as after:
            response = self.client.get(url)
        self.assertEqual(17, len(response.context["rows"]))
        self.assertEqual(len(before.captured_queries), len(after.captured_queries))
        self.assertEqual([], [q["sql"][:80] for q in after.captured_queries
                              if WRITES.search(q["sql"]) and "django_session" not in q["sql"]])


@override_settings(PRO_RBAC_ENABLED=True)
class RbacOnTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world("gvrbac")

    def test_reader_and_writer_see_maintainer_changes_outsider_gets_404(self):
        # The built-in roles (dojo/pro/rbac/builtins.py) give Product_Edit and Product_Type_Edit to Maintainer and up.
        asset_policy = policy("A1 deny", scope="asset", asset=self.a1, match_type="provider", match_value="OpenAI",
                              save=True)
        edit = reverse("pro_ai_governance_policy_edit", args=[asset_policy.pk])
        add = reverse("pro_ai_governance_policy_add")
        for user in (self.direct["Reader"], self.direct["Writer"]):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                self.assertEqual(["A1 deny"], [row["policy"].name for row in
                                               self.client.get(reverse("pro_ai_governance_policies")).context["rows"]])
                assert_denied(self, self.client.get(edit))
                assert_denied(self, self.client.post(edit, form_data(name="x", scope="asset", asset=self.a1.pk)))
                response = self.client.post(add, form_data(name="Theirs", scope="asset", asset=self.a1.pk))
                self.assertEqual(200, response.status_code)
                self.assertIn("asset", response.context["form"].errors)
        for user in (self.group_pt, self.pt_writer):  # Reader and Writer on PT1
            with self.subTest(user=user.username):
                self.client.force_login(user)
                response = self.client.post(add, form_data(name="Theirs", scope="organization",
                                                           organization=self.pt1.pk))
                self.assertEqual(200, response.status_code)
                self.assertIn("organization", response.context["form"].errors)
        with patch("dojo.pro.attack_surface.ui.governance.dojo_dispatch_task"), \
                self.captureOnCommitCallbacks(execute=True):
            self.client.force_login(self.direct["Maintainer"])
            self.assertEqual(302, self.client.post(edit, form_data(name="Maintainer's", scope="asset",
                                                                   asset=self.a1.pk)).status_code)
            self.client.force_login(self.global_group_maintainer)
            self.assertEqual(302, self.client.post(add, form_data(name="PT1 maintainer", scope="organization",
                                                                  organization=self.pt1.pk)).status_code)
        asset_policy.refresh_from_db()
        self.assertEqual("Maintainer's", asset_policy.name)
        self.assertFalse(AIGovernancePolicy.objects.filter(name="Theirs").exists())
        self.assertTrue(AIGovernancePolicy.objects.filter(name="PT1 maintainer", organization=self.pt1).exists())
        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.get(edit).status_code)
        self.assertEqual([], [row["policy"].name for row in
                              self.client.get(reverse("pro_ai_governance_policies")).context["rows"]])


class InventoryVerdictTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, GovernanceWorld):

    def test_inventory_shows_the_verdicts_of_the_viewers_packages(self):
        deny = policy("No OpenAI", match_type="provider", match_value="OpenAI", justification="Use the gateway.",
                      save=True)
        for product in (self.alpha, self.beta):
            tasks.evaluate_ai_governance_asset(product.id, self.admin.id)
        self.client.force_login(self.viewer)
        response = self.client.get(reverse("pro_ai_inventory"))
        rows = {row["ai_name"]: row for row in response.context["page"].object_list}
        self.assertEqual({"openai": ai.UNAUTHORIZED, "langchain-core": ai.NEEDS_REVIEW},
                         {name: row["authorization"] for name, row in rows.items()})
        self.assertEqual(("No OpenAI", "Use the gateway.", "0.28.0, 1.3.0"),
                         (rows["openai"]["verdict_policy"], rows["openai"]["verdict_justification"],
                          rows["openai"]["verdict_versions"]))
        self.assertEqual({"authorized": 0, "unauthorized": 1, "needs_review": 1},
                         {pill["key"]: pill["value"] for pill in response.context["pills"]})
        unauthorized = self.client.get(reverse("pro_ai_inventory"), {"authorization": ai.UNAUTHORIZED})
        self.assertEqual(["openai"], [row["ai_name"] for row in unauthorized.context["page"].object_list])
        self.assertContains(response, reverse("pro_ai_governance_policies"))
        deny.delete()
        # Beta's torch is not the viewer's: never listed, never counted.
        self.assertNotIn("torch", response.content.decode())

    def test_inventory_query_count_does_not_grow_with_verdicts(self):
        policy("No OpenAI", match_type="provider", match_value="OpenAI", save=True)
        tasks.evaluate_ai_governance_asset(self.alpha.id, self.admin.id)
        self.client.force_login(self.viewer)
        url = reverse("pro_ai_inventory")
        self.client.get(url)
        with CaptureQueriesContext(connection) as before:
            self.client.get(url)
        for name in ("anthropic", "transformers", "llama_index", "mistralai", "crewai"):
            self.make_finding(self.alpha_test, name, name, "1.0")
        tasks.evaluate_ai_governance_asset(self.alpha.id, self.admin.id)
        with CaptureQueriesContext(connection) as after:
            response = self.client.get(url)
        self.assertEqual(7, response.context["total"])
        self.assertEqual(len(before.captured_queries), len(after.captured_queries))
