"""
The AGENT SHIELD section, its Overview and Agent Targets (P7 7.3, 7.5; spec: dojo/pro/guide/ai-sensei.md "Agent Shield
section, Overview and Agent Targets").

Users: a superuser, an AI Inventory viewer (a member of one asset, Locations on), and a user who can see no item of the
section (not a superuser, Locations off). The world has AI-package findings and AI provider keys on the viewer's asset
and on an asset the viewer cannot see, and Prompt Activity events inside and outside the 7-day window.
"""
from datetime import timedelta

from django.core.cache import cache
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, Engagement, Finding, Product, Product_Type, Test, Test_Type, UserContactInfo
from dojo.pro.ai_guardrails.constants import Action, Event, Target
from dojo.pro.ai_guardrails.models import PromptEvent
from dojo.pro.attack_surface import ai
from dojo.pro.shell import defaults, presets
from dojo.pro.shell import services as shell_services
from dojo.pro.shell.constants import PREFS_KEY
from dojo.pro.shell.models import DefaultProfile, SidebarPreset, UiDefaults
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied

SECTION_ITEMS = ["agent_shield.overview", "agent_shield.ai_inventory", "agent_shield.agent_targets",
                 "agent_shield.prompt_activity", "agent_shield.ai_guardrails", "agent_shield.governance_policies"]
OLD_KEYS = {"attack_surface.ai_inventory": "agent_shield.ai_inventory",
            "attack_surface.prompt_activity": "agent_shield.prompt_activity",
            "configuration.ai_guardrails": "agent_shield.ai_guardrails"}
GUARDRAIL_TILES = ("agents", "users", "events", "blocked", "warned")
ADMINS_ONLY = "Only administrators can see this count."


class AgentShieldWorld(DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.create(username="as-admin", is_superuser=True, is_staff=True)
        cls.viewer = Dojo_User.objects.create(username="as-viewer")
        cls.outsider = Dojo_User.objects.create(username="as-outsider")
        cls.alice = Dojo_User.objects.create(username="as-alice")
        cls.bob = Dojo_User.objects.create(username="as-bob")
        cls.test_type, _ = Test_Type.objects.get_or_create(name="AS Unit Scan")
        org = Product_Type.objects.create(name="AS Org")
        cls.alpha = Product.objects.create(name="AS Alpha", prod_type=org, description="a")
        cls.hidden = Product.objects.create(name="AS Hidden", prod_type=org, description="h")
        cls.alpha.authorized_users.add(cls.viewer)
        alpha_test, hidden_test = cls.make_test(cls.alpha), cls.make_test(cls.hidden)
        cls.make_finding(alpha_test, "openai", "openai")
        cls.make_finding(alpha_test, "langchain", "langchain_core")
        cls.make_finding(alpha_test, "alpha key", None).tags.add(ai.AI_SECRET_TAG)
        cls.make_finding(hidden_test, "torch", "torch")
        cls.make_finding(hidden_test, "hidden key", None).tags.add(ai.AI_SECRET_TAG)

    @classmethod
    def make_test(cls, product):
        engagement = Engagement.objects.create(name=f"Eng {product.name}", product=product,
                                               target_start=timezone.now(), target_end=timezone.now())
        return Test.objects.create(engagement=engagement, test_type=cls.test_type, scan_type=cls.test_type.name,
                                   target_start=timezone.now(), target_end=timezone.now())

    @classmethod
    def make_finding(cls, test, title, component):
        finding = Finding(test=test, title=title, severity="High", reporter=cls.admin, active=True, verified=True,
                          description="d", mitigation="m", impact="i", component_name=component,
                          component_version="1.0" if component else None)
        finding.save_no_options()
        return finding

    def setUp(self):
        super().setUp()
        cache.clear()
        reset_l1_cache()

    @staticmethod
    def event(user, decision, days_ago, agent="claude_code"):
        return PromptEvent.objects.create(occurred_at=timezone.now() - timedelta(days=days_ago), user=user,
                                          agent=agent, event=Event.USER_PROMPT_SUBMIT, target=Target.PROMPT,
                                          decision=decision, policy_name="P", content_hash="0" * 64)

    @staticmethod
    def fresh(user):
        # A new user object: defaults.effective caches on the instance.
        return Dojo_User.objects.get(pk=user.pk)

    def nav(self, user):
        return shell_services.build_nav(user=self.fresh(user))

    def section_keys(self, user):
        return [section["key"] for section in self.nav(user)["sections"]]

    def items(self, user):
        nav = self.nav(user)
        section = next((s for s in nav["sections"] if s["key"] == "agent_shield"), None)
        return {} if section is None else {node["key"]: node for node in shell_services._walk(section["items"])}

    def leaf_keys(self, user):
        return [node["key"] for _section, node in shell_services.iter_leaves(self.nav(user))]

    def get(self, user, name, *args, data=None):
        self.client.force_login(user)
        return self.client.get(reverse(name, args=args), data or {})


class AgentShieldNavTest(AgentShieldWorld):

    def test_superuser_sees_the_section_after_sensei_with_every_item(self):
        sections = self.section_keys(self.admin)
        self.assertEqual(sections.index("sensei") + 1, sections.index("agent_shield"))
        self.assertEqual(sections.index("agent_shield") + 1, sections.index("connect"))
        items = self.items(self.admin)
        self.assertEqual(SECTION_ITEMS, list(items))
        self.assertEqual("Agent Shield", self.nav(self.admin)["sections"][sections.index("agent_shield")]["label"])
        # 7.4 replaced the locked placeholder with the real page.
        self.assertFalse(items["agent_shield.governance_policies"]["locked"])
        self.assertEqual("/settings/ai-governance-policies", items["agent_shield.governance_policies"]["href"])
        self.assertEqual("beta", items["agent_shield.overview"]["tag"])
        self.client.force_login(self.admin)
        for key in SECTION_ITEMS:
            with self.subTest(item=key):
                self.assertEqual(200, self.client.get(items[key]["href"]).status_code)

    def test_ai_inventory_viewer_sees_overview_inventory_targets_and_governance_policies(self):
        items = self.items(self.viewer)
        self.assertEqual(["agent_shield.overview", "agent_shield.ai_inventory", "agent_shield.agent_targets",
                          "agent_shield.governance_policies"], list(items))
        self.client.force_login(self.viewer)
        for key in ("agent_shield.overview", "agent_shield.ai_inventory", "agent_shield.agent_targets",
                    "agent_shield.governance_policies"):
            with self.subTest(item=key):
                self.assertEqual(200, self.client.get(items[key]["href"]).status_code)
        for name in ("pro_ai_guardrails_activity", "pro_ai_guardrails"):
            with self.subTest(page=name):
                assert_denied(self, self.client.get(reverse(name)), name)

    def test_user_who_can_see_no_item_gets_no_section_and_the_pages_are_404(self):
        with override_settings(V3_FEATURE_LOCATIONS=False):
            self.assertNotIn("agent_shield", self.section_keys(self.viewer))
            self.assertNotIn("agent_shield", self.section_keys(self.outsider))
            for name in ("pro_agent_shield", "pro_agent_targets"):
                with self.subTest(page=name):
                    self.assertEqual(404, self.get(self.viewer, name).status_code)
            # A superuser still has Prompt Activity and AI Guardrails; AI Inventory and its placeholder are gone.
            self.assertEqual(["agent_shield.overview", "agent_shield.agent_targets", "agent_shield.prompt_activity",
                              "agent_shield.ai_guardrails"], list(self.items(self.admin)))
            self.assertEqual(200, self.get(self.admin, "pro_agent_shield").status_code)

    def test_moved_items_left_attack_surface_and_configuration_and_keep_their_urls(self):
        keys = self.leaf_keys(self.admin)
        for old, new in OLD_KEYS.items():
            with self.subTest(old=old):
                self.assertNotIn(old, keys)
                self.assertIn(new, keys)
        self.assertEqual("/location/ai-inventory", reverse("pro_ai_inventory"))
        self.assertEqual("/ai-guardrails/activity", reverse("pro_ai_guardrails_activity"))
        self.assertEqual("/settings/ai-guardrails", reverse("pro_ai_guardrails"))
        self.assertEqual("/agent-shield", reverse("pro_agent_shield"))
        self.assertEqual("/agent-shield/agent-targets", reverse("pro_agent_targets"))
        hub = shell_services.settings_hub(self.nav(self.admin))
        elsewhere = next(group for group in hub["groups"] if group["key"] == "elsewhere")
        tile = next(tile for tile in elsewhere["tiles"] if tile["key"] == "agent_shield.ai_guardrails")
        self.assertEqual(("Agent Shield", "/settings/ai-guardrails"), (tile["section_tag"], tile["href"]))

    def test_old_keys_in_a_sidebar_preset_still_hide_the_moved_items(self):
        # The registry before 7.3: no AGENT SHIELD section, the moved items under their old keys.
        registry_then = sorted({key for key in presets.preset_keys() if "agent_shield" not in key} | set(OLD_KEYS))
        preset = SidebarPreset.objects.create(name="Before 7.3", owner=self.admin,
                                              hidden_keys=["attack_surface.ai_inventory", "configuration.ai_guardrails"],
                                              known_keys=registry_then)
        shell_services.update_shell_prefs(self.fresh(self.admin), {"sidebar_preset": preset.pk})
        keys = self.leaf_keys(self.admin)
        self.assertNotIn("agent_shield.ai_inventory", keys)
        self.assertNotIn("agent_shield.ai_guardrails", keys)
        self.assertIn("agent_shield.prompt_activity", keys)
        # The editor shows them hidden and not new; Duplicate stores the new keys.
        response = self.get(self.admin, "pro_sidebar_preset", preset.pk)
        rows = {row["key"]: row for section in response.context["editor"]["sections"] for row in section["rows"]}
        for new in ("agent_shield.ai_inventory", "agent_shield.ai_guardrails"):
            with self.subTest(row=new):
                self.assertTrue(rows[new]["hidden"])
                self.assertFalse(rows[new]["is_new"])
        self.assertFalse(rows["agent_shield.prompt_activity"]["hidden"])
        self.assertTrue(rows["agent_shield.overview"]["is_new"])
        copy = presets.duplicate_preset(self.fresh(self.admin), preset)
        self.assertEqual({"agent_shield.ai_inventory", "agent_shield.ai_guardrails"}, set(copy.hidden_keys))

    def test_old_landing_keys_resolve_for_the_instance_a_profile_and_the_user(self):
        UiDefaults.objects.create(pk=1, landing_page="attack_surface.prompt_activity")
        cache.clear()
        reset_l1_cache()
        landing = defaults.resolve_landing(self.fresh(self.admin))
        self.assertEqual(("agent_shield.prompt_activity", "/ai-guardrails/activity", defaults.SOURCE_INSTANCE),
                         (landing["key"], landing["href"], landing["source"]))
        profile = DefaultProfile.objects.create(name="Old profile", landing_page="configuration.ai_guardrails")
        profile.users.add(self.admin)
        landing = defaults.resolve_landing(self.fresh(self.admin))
        self.assertEqual(("agent_shield.ai_guardrails", "/settings/ai-guardrails", defaults.SOURCE_PROFILE),
                         (landing["key"], landing["href"], landing["source"]))
        response = self.get(self.admin, "pro_default_profile", profile.pk)
        self.assertEqual("agent_shield.ai_guardrails", response.context["profile_form"]["landing_page"])
        UserContactInfo.objects.update_or_create(
            user=self.admin, defaults={"user_state_details": {PREFS_KEY: {"landing_page": "attack_surface.ai_inventory"}}})
        landing = defaults.resolve_landing(self.fresh(self.admin))
        self.assertEqual(("agent_shield.ai_inventory", "/location/ai-inventory", defaults.SOURCE_USER),
                         (landing["key"], landing["href"], landing["source"]))

    def test_pins_of_the_moved_pages_still_resolve(self):
        pins = [{"to": "/location/ai-inventory", "query": {}}, {"to": "/ai-guardrails/activity", "query": {}},
                {"to": "/settings/ai-guardrails", "query": {}}]
        shell_services.update_shell_prefs(self.fresh(self.admin), {"pins": pins})
        self.assertEqual(["agent_shield.ai_inventory", "agent_shield.prompt_activity", "agent_shield.ai_guardrails"],
                         [node["key"] for node in self.nav(self.admin)["pinned"]])


class AgentShieldOverviewTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, AgentShieldWorld):

    def tiles(self, response):
        return {tile["key"]: tile for tile in response.context["tiles"]}

    def test_superuser_sees_guardrail_figures_for_the_last_seven_days(self):
        self.event(self.alice, Action.BLOCK, 1)
        self.event(self.alice, Action.WARN, 2)
        self.event(self.bob, Action.LOG, 6)
        self.event(self.bob, Action.BLOCK, 8)  # outside the window
        self.event(self.viewer, Action.BLOCK, 30)  # outside the window
        response = self.get(self.admin, "pro_agent_shield")
        tiles = self.tiles(response)
        self.assertEqual({"agents": 1, "users": 2, "events": 3, "blocked": 1, "warned": 1},
                         {key: tiles[key]["value"] for key in GUARDRAIL_TILES})
        self.assertEqual(["Claude Code"], response.context["agents"])
        self.assertFalse(response.context["empty"])

    def test_others_see_guardrail_figures_unavailable_and_the_ledger_is_not_read(self):
        self.event(self.alice, Action.BLOCK, 1)
        self.client.force_login(self.viewer)
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(reverse("pro_agent_shield"))
        tiles = self.tiles(response)
        for key in GUARDRAIL_TILES:
            with self.subTest(tile=key):
                self.assertIsNone(tiles[key]["value"])
                self.assertEqual(ADMINS_ONLY, tiles[key]["reason"])
        self.assertIsNone(response.context["agents"])
        self.assertFalse([q["sql"] for q in queries.captured_queries if "pro_ai_guardrails_promptevent" in q["sql"]])

    def test_inventory_counts_are_the_viewers_own(self):
        counts = {}
        for user in (self.admin, self.viewer, self.outsider):
            tiles = self.tiles(self.get(user, "pro_agent_shield"))
            counts[user.username] = (tiles["ai_packages"]["value"], tiles["ai_keys"]["value"])
        self.assertEqual({"as-admin": (3, 2), "as-viewer": (2, 1), "as-outsider": (0, 0)}, counts)

    def test_unavailable_metrics_are_shown_unavailable_never_zero(self):
        tiles = self.tiles(self.get(self.admin, "pro_agent_shield"))
        for key in ("collectors", "scanned_hosts"):
            with self.subTest(tile=key):
                self.assertIsNone(tiles[key]["value"])
                self.assertTrue(tiles[key]["reason"])
        pillars = {pillar["key"]: pillar for pillar in self.get(self.admin, "pro_agent_shield").context["pillars"]}
        self.assertEqual(["posture", "test", "govern"], list(pillars))
        # Govern is a count since 7.4 (AgentShieldOverviewTest.test_govern_counts_the_viewers_unauthorized_packages).
        for key, pillar in ((key, pillars[key]) for key in ("posture", "test")):
            with self.subTest(pillar=key):
                self.assertIsNone(pillar["value"])
                self.assertTrue(pillar["reason"])
        with override_settings(V3_FEATURE_LOCATIONS=False):
            tiles = self.tiles(self.get(self.admin, "pro_agent_shield"))
        for key in ("ai_packages", "ai_keys"):
            with self.subTest(tile=key, locations=False):
                self.assertIsNone(tiles[key]["value"])
                self.assertEqual("AI Inventory is off while Locations is off.", tiles[key]["reason"])

        def slow(execute, sql, params, many, context):
            if sql.lstrip().startswith("SELECT") and "dojo_finding" in sql:
                context["cursor"].execute("SELECT pg_sleep(1)")
            return execute(sql, params, many, context)

        self.client.force_login(self.viewer)
        with self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), connection.execute_wrapper(slow):
            response = self.client.get(reverse("pro_agent_shield"))
        self.assertEqual(200, response.status_code)
        tiles = self.tiles(response)
        for key in ("ai_packages", "ai_keys"):
            with self.subTest(tile=key, timeout=True):
                self.assertIsNone(tiles[key]["value"])
                self.assertEqual("The AI Inventory took too long to count.", tiles[key]["reason"])

    def test_govern_counts_the_viewers_unauthorized_packages(self):
        from dojo.pro.attack_surface.models import AIComponentVerdict  # noqa: PLC0415 -- this test only

        for product, name in ((self.alpha, "openai"), (self.alpha, "langchain-core"), (self.hidden, "torch")):
            AIComponentVerdict.objects.create(product=product, name=name, decision=ai.UNAUTHORIZED,
                                              evaluated_at=timezone.now())
        counts = {}
        for user in (self.admin, self.viewer, self.outsider):
            pillars = {p["key"]: p for p in self.get(user, "pro_agent_shield").context["pillars"]}
            counts[user.username] = pillars["govern"]["value"]
        self.assertEqual({"as-admin": 3, "as-viewer": 2, "as-outsider": 0}, counts)
        with override_settings(V3_FEATURE_LOCATIONS=False):
            pillars = {p["key"]: p for p in self.get(self.admin, "pro_agent_shield").context["pillars"]}
        self.assertIsNone(pillars["govern"]["value"])
        self.assertEqual("AI Inventory is off while Locations is off.", pillars["govern"]["reason"])

    def test_empty_state_only_for_a_superuser_with_nothing_seen(self):
        with override_settings(V3_FEATURE_LOCATIONS=False):
            response = self.get(self.admin, "pro_agent_shield")
            self.assertTrue(response.context["empty"])
            self.assertEqual(reverse("pro_ai_guardrails_tab", args=["setup"]), response.context["setup_url"])
            self.event(self.alice, Action.LOG, 1)
            self.assertFalse(self.get(self.admin, "pro_agent_shield").context["empty"])
        PromptEvent.objects.all().delete()
        self.assertFalse(self.get(self.admin, "pro_agent_shield").context["empty"])  # the inventory has items
        self.assertFalse(self.get(self.outsider, "pro_agent_shield").context["empty"])

    def test_overview_query_count_does_not_grow_with_events_or_inventory(self):
        self.client.force_login(self.admin)
        url = reverse("pro_agent_shield")
        self.event(self.alice, Action.BLOCK, 1)
        self.client.get(url)
        with CaptureQueriesContext(connection) as before:
            self.client.get(url)
        for index in range(40):
            self.event(self.bob if index % 2 else self.alice, Action.WARN, index % 7, agent=f"agent-{index % 3}")
        test = self.make_test(self.alpha)
        for name in ("anthropic", "transformers", "llama-index", "mistralai"):
            self.make_finding(test, name, name)
        with CaptureQueriesContext(connection) as after:
            response = self.client.get(url)
        self.assertEqual(len(before.captured_queries), len(after.captured_queries))
        self.assertEqual(7, self.tiles(response)["ai_packages"]["value"])
        self.assertLessEqual(len(after.captured_queries), 30)


class AgentTargetsTest(AgentShieldWorld):

    def test_agent_targets_shows_the_empty_state_and_invents_nothing(self):
        for user in (self.admin, self.viewer):
            with self.subTest(user=user.username):
                response = self.get(user, "pro_agent_targets")
                self.assertEqual(200, response.status_code)
                self.assertEqual([], response.context["targets"])
                self.assertContains(response, "No agent targets yet.")
        self.assertContains(self.get(self.admin, "pro_sensei"), f'href="{reverse("pro_agent_targets")}"')
