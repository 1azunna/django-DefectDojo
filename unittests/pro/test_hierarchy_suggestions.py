"""Asset Hierarchy (phase 4): Advisor > Hierarchy suggestion checks, their fixes, Check Now, the v2 API, edges, pages."""
import json
from datetime import timedelta
from unittest.mock import patch

from crum import get_current_user
from django.contrib.auth.models import Permission
from django.db import connection
from django.db.models.signals import pre_save
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from drf_spectacular.drainage import GENERATOR_STATS
from drf_spectacular.settings import spectacular_settings

from dojo.authorization import query_filters
from dojo.authorization.roles_permissions import Action, permission_to_action
from dojo.models import Dojo_User, Engagement, Product, Product_Type
from dojo.pro.hierarchy import checks, edges, services, suggestions
from dojo.pro.hierarchy.models import (
    AssetLink,
    ChangePlan,
    EdgeSuggestion,
    HierarchyCheckRun,
    HierarchyHealthSettings,
    HierarchySuggestion,
    Origin,
)
from dojo.pro.shell import services as shell
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedRulesListenerMixin
from unittests.pro.test_hierarchy import WRITES
from unittests.pro.test_hierarchy_api import HierarchyApiMixin

API = "/api/v2/hierarchy/"
SUGGESTIONS = f"{API}suggestions/"
# Pro's HierarchySuggestionList and HierarchySuggestionDetail properties (the v2 schema).
LIST_KEYS = {"id", "check", "check_version", "kind", "status", "step", "informational", "previewable", "scope_type",
             "scope_id", "target_key", "params", "facts", "assets_affected", "confidence", "fallback_title",
             "fallback_rationale", "dismiss_reason", "remind_at", "reappeared_from", "status_changed_at", "created_at",
             "updated_at", "last_seen_at", "applied"}
DETAIL_KEYS = LIST_KEYS | {"source_changes", "review_state", "keep_tidy_rule", "created_rule", "dismiss_note",
                           "options", "dimensions", "prevention", "plans", "draft", "phone_apply_max_assets"}
DRAFT_KEYS = {"id", "revision", "edits", "review", "plan", "expires_at"}
SETTINGS_KEYS = {*suggestions.THRESHOLDS, "disabled_checks", "flat_structure_instance", "notify", "sensei_names",
                 "sensei_names_shared", "flat_structure_organizations", "checks", "last_check_at", "last_sweep_at",
                 "last_incremental_sweep_at"}
CONTAINER_IMAGES_OFF = {"detail": "Container Image Locations is not enabled.", "code": "feature_disabled",
                        "feature": "container_images"}


class SuggestionMixin(HierarchyApiMixin):

    """
    The hierarchy world (AH Org One / Two), plus: AH Fam Org (service families: ah-payments with -prod and -staging,
    ah-billing -prod, -dev and -v2 with no service asset, ah-orders with -prod already under it and -qa not,
    ah-lonely-prod, ah-search), AH Flat Org (webshop-a/b/c, gateway-a/b, misc: no links) and AH Empty Org. The editor
    and editor2 can edit the three; the outsider nothing.
    """

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.editor2 = Dojo_User.objects.create(username="ah-editor2")
        cls.fam = Product_Type.objects.create(name="AH Fam Org")
        cls.flat = Product_Type.objects.create(name="AH Flat Org")
        cls.empty = Product_Type.objects.create(name="AH Empty Org")
        for org in (cls.fam, cls.flat, cls.empty):
            org.authorized_users.add(cls.editor, cls.editor2)

        def asset(name, org):
            return Product.objects.create(name=name, prod_type=org, description=name)

        cls.fam_assets = {name: asset(name, cls.fam) for name in (
            "ah-payments", "ah-payments-prod", "ah-payments-staging", "ah-billing-prod", "ah-billing-dev",
            "ah-billing-v2", "ah-orders", "ah-orders-prod", "ah-orders-qa", "ah-lonely-prod", "ah-search")}
        services.set_parent(cls.fam_assets["ah-orders-prod"], cls.fam_assets["ah-orders"], user=None)
        cls.flat_assets = {name: asset(name, cls.flat) for name in (
            "webshop-a", "webshop-b", "webshop-c", "gateway-a", "gateway-b", "misc")}

    def setUp(self):
        super().setUp()
        HierarchyHealthSettings.objects.update_or_create(pk=1, defaults={"flat_org_min_assets": 5})

    def ids(self, *names):
        pool = {**self.fam_assets, **self.flat_assets}
        return sorted(pool[name].id for name in names)

    def run_checks(self, scope_type="instance", scope_id=None):
        run = HierarchyCheckRun.objects.create(scope_type=scope_type, scope_id=scope_id)
        return checks.run(run.id)

    def found(self, check, organization=None, *, status=None):
        rows = HierarchySuggestion.objects.filter(check_key=check)
        if organization is not None:
            rows = rows.filter(organization=organization)
        if status is not None:
            rows = rows.filter(status=status)
        return rows

    def one(self, check, organization, **kwargs):
        rows = list(self.found(check, organization, **kwargs))
        self.assertEqual(1, len(rows), [(s.check_key, s.kind, s.status) for s in rows])
        return rows[0]

    def groups(self, suggestion):
        return [(g["name"], g["existing_id"], sorted(g["members"])) for g in suggestion.groups]

    def hide(self, user, *products, edit_only=False):
        """``products`` are hidden from ``user`` (or, with ``edit_only``, visible but not editable), as an RBAC plugin."""
        key = "product.get_authorized_products"
        original = query_filters.get_auth_filter(key)
        hidden = [p.id for p in products]

        def restricted(permission, user=None, _original=original):
            rows = _original(permission, user=user)
            acting = user if user is not None else get_current_user()
            if acting is not None and acting.pk == hidden_from and (
                    not edit_only or permission_to_action(permission) != Action.View):
                return rows.exclude(id__in=hidden)
            return rows

        hidden_from = user.pk
        query_filters.register_auth_filter(key, restricted, override=True)
        self.addCleanup(query_filters.register_auth_filter, key, original, override=True)

    def get(self, user, path, **query):
        return self.api(user).get(path, query)

    def post(self, user, path, body=None):
        return self.api(user).post(path, body or {}, format="json")

    def preview(self, user, suggestion, edits=None):
        return self.post(user, f"{SUGGESTIONS}{suggestion.id}/preview/", {"edits": edits or {}})

    def apply(self, user, suggestion, draft):
        """POST apply, capturing the plan's background half without running it."""
        with patch("dojo.pro.hierarchy.plans.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            response = self.post(user, f"{SUGGESTIONS}{suggestion.id}/apply/",
                                 {"draft_id": draft["id"], "revision": draft["revision"]})
        return response, [call.args for call in dispatch.call_args_list]

    def run_dispatched(self, dispatched):
        for task, *args in dispatched:
            with self.captureOnCommitCallbacks(execute=True):
                task(*args)

    def client_for(self, user):
        client = self.client_class()
        client.force_login(user)
        return client

    def assert_denied(self, response):
        """OSS renders PermissionDenied with the 403 page and status 400 (dojo.views.custom_unauthorized_view)."""
        self.assertEqual(400, response.status_code)
        self.assertTemplateUsed(response, "403.html")

    def flat_suggestion(self):
        self.run_checks("organization", self.flat.id)
        return self.one("h2", self.flat)


class SuggestionRulesTest(SuggestionMixin, DojoTestCase):

    """Each check on fixture data."""

    def test_name_families_place_each_variant_under_its_service(self):
        self.run_checks("organization", self.fam.id)
        suggestion = self.one("h3", self.fam)
        self.assertEqual(("name_families", "open", False, "medium", f"org:{self.fam.id}"),
                         (suggestion.kind, suggestion.status, suggestion.informational, suggestion.confidence,
                          suggestion.target_key))
        # ah-billing has no service asset: a new parent; ah-orders and ah-payments exist and are reused. ah-orders-prod
        # is already under ah-orders; ah-lonely-prod has one variant only; ah-search none.
        self.assertEqual([("ah-billing", None, self.ids("ah-billing-prod", "ah-billing-dev", "ah-billing-v2")),
                          ("ah-orders", self.fam_assets["ah-orders"].id, self.ids("ah-orders-qa")),
                          ("ah-payments", self.fam_assets["ah-payments"].id,
                           self.ids("ah-payments-prod", "ah-payments-staging"))],
                         self.groups(suggestion))
        self.assertEqual(6, suggestion.assets_affected)
        self.assertEqual({"families": 3, "groups": 1, "placeable": 6}, {k: suggestion.params[k] for k in
                                                                        ("families", "groups", "placeable")})
        self.assertEqual({"environment": 3, "version": 1},
                         next(f["params"]["kinds"] for f in suggestion.facts if f["key"] == "family_kinds"))
        self.assertFalse(self.found("h2", self.fam).exists())  # 2 of its 11 assets are linked: over 10%, not flat

    def test_large_flat_organization_groups_unlinked_assets_by_name(self):
        suggestion = self.flat_suggestion()
        self.assertEqual(("flat_organization", "medium", False, 5), (suggestion.kind, suggestion.confidence,
                                                                     suggestion.informational,
                                                                     suggestion.assets_affected))
        self.assertEqual([("gateway", None, self.ids("gateway-a", "gateway-b")),
                          ("webshop", None, self.ids("webshop-a", "webshop-b", "webshop-c"))],
                         self.groups(suggestion))
        self.assertEqual({"count": 6, "linked": 0, "groups": 2, "placeable": 5},
                         {k: suggestion.params[k] for k in ("count", "linked", "groups", "placeable")})
        # Two assets with a parent link out of six is 33% parented, over flat_org_max_parented_percent (10): resolved.
        services.set_parent(self.flat_assets["gateway-b"], self.flat_assets["gateway-a"], user=None)
        self.run_checks("organization", self.flat.id)
        suggestion.refresh_from_db()
        self.assertEqual("resolved", suggestion.status)
        self.assertFalse(self.found("h2", self.flat, status="open").exists())

    def test_empty_and_stale_containers(self):
        old = timezone.now() - timedelta(days=200)
        Product.objects.filter(id__in=self.ids("webshop-a", "webshop-b")).update(created=old)
        self.make_test(self.flat_assets["webshop-b"])  # a test updated now: webshop-b is not stale
        self.run_checks()
        empty = self.one("h5", self.empty)
        self.assertEqual(("empty_organization", True, "info", 0, {"organization": {"id": self.empty.id,
                                                                                   "name": "AH Empty Org"}}),
                         (empty.kind, empty.informational, empty.confidence, empty.assets_affected, empty.params))
        stale = self.one("h5", self.flat)
        self.assertEqual(("stale_assets", 1, 90), (stale.kind, stale.assets_affected, stale.params["days"]))
        rows = self.get(self.editor, f"{SUGGESTIONS}{stale.id}/rows/").json()
        self.assertEqual([self.flat_assets["webshop-a"].id], [r["id"] for r in rows["results"]])
        self.assertFalse(self.found("h5", self.fam).exists())  # assets created now are not stale

    def test_priority_data_and_engagement_sprawl(self):
        Product.objects.filter(prod_type=self.flat).exclude(name="misc").update(
            business_criticality="high", user_records=10, revenue=5)
        Product.objects.filter(name="gateway-a").update(revenue=None)
        HierarchyHealthSettings.objects.filter(pk=1).update(sprawl_min_engagements=3)
        for i in range(3):
            Engagement.objects.create(name=f"AH CI {i}", product=self.flat_assets["gateway-b"], engagement_type="CI/CD",
                                      target_start=timezone.now(), target_end=timezone.now())
        for i in range(3):  # as many engagements, none of them CI/CD: not sprawl
            Engagement.objects.create(name=f"AH interactive {i}", product=self.flat_assets["misc"],
                                      target_start=timezone.now(), target_end=timezone.now())
        self.run_checks("organization", self.flat.id)
        priority = self.one("h6", self.flat)
        self.assertEqual(("priority_data", 2, 6), (priority.kind, priority.params["count"], priority.params["total"]))
        rows = self.get(self.editor, f"{SUGGESTIONS}{priority.id}/rows/").json()
        self.assertEqual(["gateway-a", "misc"], [r["name"] for r in rows["results"]])
        self.assertEqual({"business_criticality": 1, "user_records": 1, "revenue": 2}, rows["filters"])
        only = self.get(self.editor, f"{SUGGESTIONS}{priority.id}/rows/", filter="business_criticality").json()
        self.assertEqual(["misc"], [r["name"] for r in only["results"]])
        sprawl = self.one("h10", self.flat)
        self.assertEqual(("engagement_sprawl", 1), (sprawl.kind, sprawl.assets_affected))
        rows = self.get(self.editor, f"{SUGGESTIONS}{sprawl.id}/rows/").json()
        self.assertEqual([("gateway-b", 3)], [(r["name"], r["ci_engagements"]) for r in rows["results"]])

    def test_unmapped_records_per_connector_for_superusers(self):
        from dojo.pro.connectors.constants import RecordState  # noqa: PLC0415 -- test-only import
        from dojo.pro.connectors.models import UpstreamConnector, UpstreamRecord  # noqa: PLC0415 -- test-only import
        from dojo.tool_config.models import Tool_Configuration  # noqa: PLC0415 -- test-only import
        from dojo.tool_type.models import Tool_Type  # noqa: PLC0415 -- test-only import

        tool = Tool_Configuration.objects.create(name="AH Cobalt", tool_type=Tool_Type.objects.create(name="AH Tool"),
                                                 url="https://tool.example.com")
        connector = UpstreamConnector.objects.create(tool_configuration=tool, connector_key="cobalt")
        for i, state in enumerate((RecordState.NEW, RecordState.NEW, RecordState.GOOD)):
            UpstreamRecord.objects.create(connector=connector, vendor_id=f"v{i}", vendor_name=f"AH record {i}",
                                          state=state)
        self.run_checks("connector_config", connector.id)
        suggestion = self.one("h17", None)
        self.assertEqual(("unmapped_records", "connector_config", connector.id, 2, {"connector_name": "AH Cobalt",
                                                                                     "count": 2}),
                         (suggestion.kind, suggestion.scope_type, suggestion.scope_id, suggestion.assets_affected,
                          suggestion.params))
        self.assertEqual(200, self.get(self.admin, f"{SUGGESTIONS}{suggestion.id}/").status_code)
        self.assertEqual(404, self.get(self.editor, f"{SUGGESTIONS}{suggestion.id}/").status_code)
        rows = self.get(self.admin, f"{SUGGESTIONS}{suggestion.id}/rows/").json()
        self.assertEqual(["AH record 0", "AH record 1"], [r["name"] for r in rows["results"]])

    def test_disabled_checks_and_flat_structure_stop_and_hide(self):
        suggestion = self.flat_suggestion()
        self.assertIn(suggestion.id, [s["id"] for s in self.get(self.editor, SUGGESTIONS).json()["results"]])
        response = self.post(self.admin, f"{API}health/settings/flat_structure/", {"organization": self.flat.id,
                                                                                  "flat": True})
        self.assertEqual((200, {"organization": self.flat.id, "flat": True}), (response.status_code, response.json()))
        self.assertNotIn(suggestion.id, [s["id"] for s in self.get(self.editor, SUGGESTIONS).json()["results"]])
        self.run_checks("organization", self.flat.id)  # h2 does not run there: its suggestion is left as it is
        suggestion.refresh_from_db()
        self.assertEqual("open", suggestion.status)
        self.post(self.admin, f"{API}health/settings/flat_structure/", {"organization": self.flat.id, "flat": False})
        self.assertEqual(200, self.api(self.admin).patch(f"{API}health/settings/", {"disabled_checks": ["h2"]},
                                                         format="json").status_code)
        self.assertNotIn(suggestion.id, [s["id"] for s in self.get(self.admin, SUGGESTIONS).json()["results"]])
        services.set_parent(self.flat_assets["gateway-b"], self.flat_assets["gateway-a"], user=None)
        self.run_checks("organization", self.flat.id)
        suggestion.refresh_from_db()
        self.assertEqual("open", suggestion.status)  # not run, so not resolved either


class SuggestionVisibilityTest(SuggestionMixin, DojoTestCase):

    def test_organization_editors_and_superusers_only(self):
        self.run_checks()
        fam = self.one("h3", self.fam)
        org1 = self.one("h6", self.org1)
        self.org1.authorized_users.remove(self.editor)  # the editor keeps the other organizations
        editor_ids = {s["id"] for s in self.get(self.editor, SUGGESTIONS).json()["results"]}
        self.assertIn(fam.id, editor_ids)
        self.assertNotIn(org1.id, editor_ids)
        self.assertEqual(404, self.get(self.editor, f"{SUGGESTIONS}{org1.id}/").status_code)
        self.assertIn(org1.id, {s["id"] for s in self.get(self.admin, SUGGESTIONS, limit=250).json()["results"]})
        # The outsider edits no organization: every endpoint is a 403 permission_denied, the page too.
        for path in (SUGGESTIONS, f"{SUGGESTIONS}{fam.id}/", f"{API}health/", f"{API}health/settings/"):
            response = self.get(self.outsider, path)
            self.assertEqual((403, "permission_denied"), (response.status_code, response.json()["code"]), path)
        # A view-only role on Org One cannot edit it: no suggestion of it.
        self.read_only(self.reader)
        self.assertEqual(403, self.get(self.reader, SUGGESTIONS).status_code)

    def test_hidden_assets_are_never_named(self):
        suggestion = self.flat_suggestion()
        self.hide(self.editor, self.flat_assets["webshop-c"])
        groups = self.get(self.editor, f"{SUGGESTIONS}{suggestion.id}/groups/").json()
        self.assertEqual({"count", "members_total", "results"}, set(groups))
        webshop = next(g for g in groups["results"] if g["name"] == "webshop")
        self.assertEqual((2, 2, ["webshop-a", "webshop-b"]),
                         (webshop["members"], webshop["members_included"], [e["name"] for e in webshop["examples"]]))
        self.assertNotIn("members_visible", webshop)
        self.assertEqual(4, groups["members_total"])
        members = self.get(self.editor, f"{SUGGESTIONS}{suggestion.id}/groups/{webshop['gid']}/members/").json()
        self.assertEqual(({"count", "results"}, 2, ["webshop-a", "webshop-b"]),
                         (set(members), members["count"], [m["name"] for m in members["results"]]))
        draft = self.preview(self.editor, suggestion).json()
        plan = ChangePlan.objects.get(id=draft["plan"]["id"])
        self.assertNotIn(self.flat_assets["webshop-c"].id, [op["asset"]["id"] for op in plan.ops
                                                             if op["op"] == "set_parent"])
        self.assertEqual([], draft["review"]["left_out"])  # nothing names or counts the asset they cannot see
        # An asset of the group they cannot see is not one they may exclude or move: refused like an unknown one.
        response = self.preview(self.editor, suggestion, {"members_excluded": [self.flat_assets["webshop-c"].id]})
        self.assertEqual((400, f"Asset {self.flat_assets['webshop-c'].id} is not a member of this suggestion."),
                         (response.status_code, response.json()["detail"]))
        # Rows: only the assets they can see, and no count of the others.
        rows = self.get(self.editor, f"{SUGGESTIONS}{self.one('h6', self.flat).id}/rows/").json()
        self.assertEqual(({"count", "filters", "results"}, 5), (set(rows), rows["count"]))
        self.assertNotIn("webshop-c", [r["name"] for r in rows["results"]])

    def test_counts_are_computed_over_the_viewers_assets(self):
        flat = self.flat_suggestion()
        priority = self.one("h6", self.flat)
        self.assertEqual(({"count": 6, "linked": 0, "placeable": 5}, 5, 6),  # stored: every asset
                         ({k: flat.params[k] for k in ("count", "linked", "placeable")}, flat.assets_affected,
                          priority.assets_affected))
        self.hide(self.editor, self.flat_assets["webshop-c"])
        listed = {s["id"]: s for s in self.get(self.editor, SUGGESTIONS, limit=100).json()["results"]}
        detail = self.get(self.editor, f"{SUGGESTIONS}{flat.id}/").json()
        for body in (listed[flat.id], detail):
            with self.subTest(body="list" if body is listed[flat.id] else "detail"):
                self.assertEqual(({"organization": {"id": self.flat.id, "name": "AH Flat Org"}, "count": 5, "linked": 0,
                                   "groups": 2, "placeable": 4}, 4),
                                 (body["params"], body["assets_affected"]))
                self.assertEqual([{"key": "flat_organization", "params": {
                    "organization": {"id": self.flat.id, "name": "AH Flat Org"}, "count": 5, "linked": 0}},
                    {"key": "grouping_dimension", "params": {"dimension": "name", "coverage_percent": 80}}],
                    body["facts"])
                self.assertEqual("5 assets in AH Flat Org have no structure: 0 have a parent or child",
                                 body["fallback_title"])
        self.assertEqual(({"organization": {"id": self.flat.id, "name": "AH Flat Org"}, "count": 5, "total": 5}, 5,
                          "5 of the 5 assets in AH Flat Org lack priority data"),
                         (listed[priority.id]["params"], listed[priority.id]["assets_affected"],
                          listed[priority.id]["fallback_title"]))
        # The superuser sees every asset: the same numbers as the check.
        admin = self.get(self.admin, f"{SUGGESTIONS}{flat.id}/").json()
        self.assertEqual(({"count": 6, "placeable": 5}, 5), ({k: admin["params"][k] for k in ("count", "placeable")},
                                                            admin["assets_affected"]))
        # The page: the editor's numbers.
        page = self.client_for(self.editor).get(reverse("pro_advisor_hierarchy")).content.decode()
        self.assertIn("5 assets in AH Flat Org have no structure", page)
        self.assertIn("5 of the 5 assets in AH Flat Org lack priority data", page)
        self.assertNotIn("6 assets in AH Flat Org", page)
        self.assertNotIn("of the 6 assets", page)
        detail_page = self.client_for(self.editor).get(reverse("pro_advisor_hierarchy_suggestion", args=[flat.id]))
        self.assertContains(detail_page, '<dd class="tabular-nums">4</dd>')

    def test_a_suggestion_that_holds_only_through_hidden_assets_is_hidden(self):
        self.run_checks("organization", self.flat.id)
        self.run_checks("organization", self.fam.id)
        flat, fam = self.one("h2", self.flat), self.one("h3", self.fam)
        # The editor sees 4 of the 6 Flat Org assets: under flat_org_min_assets (5), so no Large Flat Organization.
        self.hide(self.editor, self.flat_assets["webshop-c"], self.flat_assets["misc"],
                  self.fam_assets["ah-orders-prod"])
        ids = {s["id"] for s in self.get(self.editor, SUGGESTIONS, limit=100).json()["results"]}
        self.assertNotIn(flat.id, ids)
        self.assertIn(fam.id, ids)
        self.assertEqual(404, self.get(self.editor, f"{SUGGESTIONS}{flat.id}/").status_code)
        self.assertEqual(404, self.get(self.editor, f"{SUGGESTIONS}{flat.id}/groups/").status_code)
        self.assertEqual(404, self.preview(self.editor, flat).status_code)
        touching = self.get(self.editor, f"{SUGGESTIONS}touching/", organizations=str(self.flat.id), limit=5).json()
        self.assertNotIn(flat.id, [s["id"] for s in touching["results"]])
        tabs = self.get(self.editor, f"{API}health/").json()["tabs"]
        self.assertEqual(len(ids), tabs["open"])
        self.assertEqual(404, self.client_for(self.editor).get(
            reverse("pro_advisor_hierarchy_suggestion", args=[flat.id])).status_code)
        self.assertIn(flat.id, {s["id"] for s in self.get(self.admin, SUGGESTIONS, limit=100).json()["results"]})
        # ah-orders is a family through ah-orders-prod, which the editor cannot see: that group is not theirs.
        groups = self.get(self.editor, f"{SUGGESTIONS}{fam.id}/groups/").json()
        self.assertEqual(["ah-billing", "ah-payments"], [g["name"] for g in groups["results"]])
        # editor2 sees every asset: ah-orders (qa unplaced, prod already under ah-orders) is a family for them.
        groups = self.get(self.editor2, f"{SUGGESTIONS}{fam.id}/groups/").json()
        self.assertEqual(["ah-billing", "ah-orders", "ah-payments"], [g["name"] for g in groups["results"]])
        detail = self.get(self.editor, f"{SUGGESTIONS}{fam.id}/").json()
        self.assertEqual(({"families": 2, "groups": 1, "placeable": 5}, 5),
                         ({k: detail["params"][k] for k in ("families", "groups", "placeable")},
                          detail["assets_affected"]))

    def test_a_draft_previewed_before_losing_sight_of_members_is_not_shown(self):
        suggestion = self.flat_suggestion()
        excluded, placed = self.flat_assets["webshop-b"], self.flat_assets["webshop-c"]
        draft = self.preview(self.editor, suggestion, {"members_excluded": [excluded.id]}).json()
        plan = ChangePlan.objects.get(id=draft["plan"]["id"])
        self.assertEqual((4, 4), (draft["review"]["moves"], draft["plan"]["summary"]["parents_changed"]))
        self.assertEqual([excluded.id], draft["edits"]["members_excluded"])
        self.assertIn(placed.id, [op["asset"]["id"] for op in plan.ops if op["op"] == "set_parent"])
        # The reviewer loses sight of the member they excluded and of one the plan places (the organization stays a
        # Large Flat Organization for them: 4 assets, at least 3).
        HierarchyHealthSettings.objects.filter(pk=1).update(flat_org_min_assets=3)
        self.hide(self.editor, excluded, placed)
        detail = self.get(self.editor, f"{SUGGESTIONS}{suggestion.id}/").json()
        self.assertEqual((None, None), (detail["draft"], detail["review_state"]))
        self.assertEqual([plan.id], [p["id"] for p in detail["plans"]])
        self.assertEqual(3, detail["plans"][0]["summary"]["parents_changed"])  # recounted: webshop-c left out
        self.assertEqual(4, plan.summary["parents_changed"])  # what is stored, never shown
        body = json.dumps(detail)
        for hidden in (excluded, placed):
            self.assertNotIn(hidden.name, body)
            self.assertNotIn(f'"id": {hidden.id},', body)
            self.assertNotIn(f"[{hidden.id}]", body)
        groups = self.get(self.editor, f"{SUGGESTIONS}{suggestion.id}/groups/").json()
        self.assertNotIn("webshop", [g["name"] for g in groups["results"]])  # one member left: not a group for them
        page = self.client_for(self.editor).get(reverse("pro_advisor_hierarchy_suggestion", args=[suggestion.id]))
        content = page.content.decode()
        self.assertIn("data-advisor-review hidden", content)
        self.assertIn("data-advisor-review-moves>0<", content)
        for hidden in (excluded, placed):
            self.assertNotIn(hidden.name, content)
        response, dispatched = self.apply(self.editor, suggestion, draft)
        self.assertEqual((400, "draft_expired", []), (response.status_code, response.json().get("code"), dispatched))
        # A new preview over what they see now is shown again, its numbers theirs.
        fresh = self.preview(self.editor, suggestion).json()
        self.assertEqual((2, 2), (fresh["review"]["moves"], fresh["plan"]["summary"]["parents_changed"]))
        self.assertEqual(fresh["id"], self.get(self.editor, f"{SUGGESTIONS}{suggestion.id}/").json()["draft"]["id"])

    def test_another_organizations_suggestion_is_not_found(self):
        suggestion = self.flat_suggestion()
        self.flat.authorized_users.remove(self.editor2)
        for method, path, body in (("get", f"{SUGGESTIONS}{suggestion.id}/", None),
                                   ("get", f"{SUGGESTIONS}{suggestion.id}/groups/", None),
                                   ("get", f"{SUGGESTIONS}{suggestion.id}/rows/", None),
                                   ("post", f"{SUGGESTIONS}{suggestion.id}/preview/", {"edits": {}}),
                                   ("post", f"{SUGGESTIONS}{suggestion.id}/apply/", {"draft_id": 1, "revision": 1}),
                                   ("post", f"{SUGGESTIONS}{suggestion.id}/dismiss/", {"reason": "intentional"}),
                                   ("post", f"{SUGGESTIONS}{suggestion.id}/snooze/", {}),
                                   ("post", f"{SUGGESTIONS}{suggestion.id}/restore/", {}),
                                   ("post", f"{SUGGESTIONS}{suggestion.id}/undo/", {})):
            with self.subTest(path=path):
                client = self.api(self.editor2)
                response = client.get(path) if method == "get" else client.post(path, body, format="json")
                self.assertEqual(404, response.status_code)
        suggestion.refresh_from_db()
        self.assertEqual("open", suggestion.status)
        self.assertFalse(ChangePlan.objects.exists())


class SuggestionLifecycleTest(SuggestionMixin, DojoTestCase):

    def test_dismiss_snooze_restore_persist_and_suppress(self):
        self.run_checks("organization", self.empty.id)
        suggestion = self.one("h5", self.empty)
        url = f"{SUGGESTIONS}{suggestion.id}/"
        response = self.post(self.editor, f"{url}dismiss/", {"reason": "intentional", "note": "kept on purpose",
                                                             "remind": True})
        self.assertEqual(200, response.status_code, response.content)
        body = response.json()
        self.assertEqual(("dismissed", "intentional", "kept on purpose"),
                         (body["status"], body["dismiss_reason"], body["dismiss_note"]))
        suggestion.refresh_from_db()
        self.assertAlmostEqual(90, (suggestion.remind_at - timezone.now()).days, delta=1)
        self.assertEqual([], self.get(self.editor, SUGGESTIONS, check="h5").json()["results"])
        self.assertEqual([suggestion.id], [s["id"] for s in self.get(self.editor, SUGGESTIONS, tab="dismissed",
                                                                     check="h5").json()["results"]])
        self.run_checks("organization", self.empty.id)  # still empty: it stays dismissed, seen again
        suggestion.refresh_from_db()
        self.assertEqual("dismissed", suggestion.status)
        HierarchySuggestion.objects.filter(id=suggestion.id).update(remind_at=timezone.now() - timedelta(minutes=1))
        self.run_checks("organization", self.empty.id)  # its 90 days are over: open again
        suggestion.refresh_from_db()
        self.assertEqual(("open", None, ""), (suggestion.status, suggestion.remind_at, suggestion.dismiss_reason))
        body = self.post(self.editor, f"{url}snooze/", {"days": 7}).json()
        self.assertEqual("snoozed", body["status"])
        suggestion.refresh_from_db()
        self.assertAlmostEqual(7, (suggestion.remind_at - timezone.now()).days, delta=1)
        self.assertEqual([], self.get(self.editor, SUGGESTIONS, check="h5").json()["results"])
        self.assertEqual([suggestion.id], [s["id"] for s in self.get(self.editor, SUGGESTIONS, tab="dismissed",
                                                                     check="h5").json()["results"]])
        self.assertEqual("open", self.post(self.editor, f"{url}restore/").json()["status"])
        response = self.post(self.editor, f"{url}restore/")
        self.assertEqual((409, "not_open"), (response.status_code, response.json()["code"]))
        response = self.post(self.editor, f"{url}dismiss/", {"reason": "because"})
        self.assertEqual(400, response.status_code)
        self.assertIn("reason", response.json())

    def test_resolved_when_gone_and_reopened_as_a_new_suggestion(self):
        self.run_checks("organization", self.empty.id)
        first = self.one("h5", self.empty)
        Product.objects.create(name="AH now there", prod_type=self.empty, description="d")
        self.run_checks("organization", self.empty.id)
        first.refresh_from_db()
        self.assertEqual("resolved", first.status)
        Product.objects.filter(name="AH now there").delete()
        self.run_checks("organization", self.empty.id)
        second = self.one("h5", self.empty, status="open")
        self.assertEqual(first.id, second.reappeared_from_id)


class SuggestionApplyTest(PinnedRulesListenerMixin, SuggestionMixin, DojoTestCase):

    def test_accept_writes_exactly_the_suggested_change_through_a_change_plan(self):
        suggestion = self.flat_suggestion()
        before_links, before_assets = self.all_links(), set(Product.objects.values_list("id", "name", "prod_type_id"))
        response = self.preview(self.editor, suggestion)
        self.assertEqual(200, response.status_code, response.content)
        draft = response.json()
        self.assertEqual(DRAFT_KEYS, set(draft))
        self.assertEqual((1, False, 2, 5), (draft["revision"], draft["review"]["empty"],
                                            len(draft["review"]["created"]), draft["review"]["moves"]))
        plan = ChangePlan.objects.get(id=draft["plan"]["id"])
        self.assertEqual(("advisor", "draft", suggestion.id, self.editor.id),
                         (plan.source, plan.status, plan.suggestion_id, plan.created_by_id))
        self.assertEqual([("create_asset", "gateway"), ("set_parent", "gateway-a"), ("set_parent", "gateway-b"),
                          ("create_asset", "webshop"), ("set_parent", "webshop-a"), ("set_parent", "webshop-b"),
                          ("set_parent", "webshop-c")],
                         [(op["op"], op.get("name") or Product.objects.get(id=op["asset"]["id"]).name)
                          for op in plan.ops])
        self.assertEqual((before_links, before_assets),
                         (self.all_links(), set(Product.objects.values_list("id", "name", "prod_type_id"))))
        # The suggestion's own plan cannot be applied from the Change Plans endpoint.
        refused = self.post(self.editor, f"{API}plans/{plan.id}/apply/")
        self.assertEqual((400, "advisor_plan"), (refused.status_code, refused.json()["code"]))
        response, dispatched = self.apply(self.editor, suggestion, draft)
        self.assertEqual(202, response.status_code, response.content)
        self.assertEqual(("applying", suggestion.id), (response.json()["status"], response.json()["suggestion"]))
        suggestion.refresh_from_db()
        self.assertEqual("applying", suggestion.status)
        with CaptureQueriesContext(connection) as ctx:
            self.run_dispatched(dispatched)
        plan.refresh_from_db()
        suggestion.refresh_from_db()
        self.assertEqual(("applied", "applied"), (plan.status, suggestion.status), plan.result)
        self.assertEqual(plan.id, suggestion.applied["plan"])
        gateway, webshop = (Product.objects.get(name=n, prod_type=self.flat) for n in ("gateway", "webshop"))
        added = {(gateway.id, "parent", m) for m in self.ids("gateway-a", "gateway-b")} | {
            (webshop.id, "parent", m) for m in self.ids("webshop-a", "webshop-b", "webshop-c")}
        self.assertEqual(before_links | added, self.all_links())
        self.assertEqual(before_assets | {(gateway.id, "gateway", self.flat.id), (webshop.id, "webshop", self.flat.id)},
                         set(Product.objects.values_list("id", "name", "prod_type_id")))
        # Written by the services under the Organization lock, in the plan's audit context.
        self.assertTrue(any('FROM "dojo_product_type"' in q["sql"] and "FOR UPDATE" in q["sql"]
                            for q in ctx.captured_queries))
        event = AssetLink.pgh_event_model.objects.filter(pgh_obj_id=AssetLink.objects.get(
            target=self.flat_assets["gateway-a"]).id, pgh_label="insert").get()
        self.assertEqual(plan.id, event.pgh_context.metadata.get("change_plan"))
        self.run_checks("organization", self.flat.id)  # fixed: no flat organization any more, nothing new opens
        self.assertFalse(self.found("h2", self.flat, status="open").exists())

    def test_edits_leave_groups_out_and_rename_new_parents(self):
        suggestion = self.flat_suggestion()
        gids = {g["name"]: g["gid"] for g in suggestion.groups}
        draft = self.preview(self.editor, suggestion, {"groups_excluded": [gids["webshop"]],
                                                       "group_renames": {gids["gateway"]: "API Gateway"},
                                                       "members_excluded": [self.flat_assets["gateway-b"].id]}).json()
        response, dispatched = self.apply(self.editor, suggestion, draft)
        self.assertEqual(202, response.status_code, response.content)
        self.run_dispatched(dispatched)
        suggestion.refresh_from_db()
        self.assertEqual("partly_applied", suggestion.status)
        gateway = Product.objects.get(name="API Gateway")
        self.assertEqual({(gateway.id, "parent", self.flat_assets["gateway-a"].id)},
                         {link for link in self.all_links() if link[2] in self.ids(*self.flat_assets)})
        self.assertFalse(Product.objects.filter(name__in=["webshop", "gateway"]).exists())

    def test_apply_needs_edit_on_every_asset_the_plan_changes(self):
        suggestion = self.flat_suggestion()
        draft = self.preview(self.editor, suggestion).json()
        before = self.all_links()
        self.hide(self.editor, self.flat_assets["webshop-b"], edit_only=True)  # still visible, no longer editable
        response, dispatched = self.apply(self.editor, suggestion, draft)
        self.assertEqual(400, response.status_code, response.content)
        self.assertEqual([("set_parent", "forbidden")], sorted({(e["op"], e["code"]) for e in response.json()["errors"]}))
        self.assertEqual([], dispatched)
        suggestion.refresh_from_db()
        self.assertEqual("open", suggestion.status)
        self.assertEqual(before, self.all_links())

    def test_draft_revision_ownership_and_refused_previews(self):
        suggestion = self.flat_suggestion()
        first = self.preview(self.editor, suggestion).json()
        second = self.preview(self.editor, suggestion).json()
        self.assertEqual((first["id"], 2), (second["id"], second["revision"]))
        self.assertEqual("discarded", ChangePlan.objects.get(id=first["plan"]["id"]).status)
        other = self.preview(self.editor2, suggestion).json()
        for user, draft in ((self.editor, first), (self.editor, other), (self.editor2, second)):
            response, dispatched = self.apply(user, suggestion, draft)
            with self.subTest(user=user.username, draft=draft["id"], revision=draft["revision"]):
                self.assertEqual((400, "draft_expired"), (response.status_code, response.json()["code"]))
                self.assertEqual([], dispatched)
        # A refused preview moves the revision on and discards the plan: the earlier review cannot be applied.
        response = self.preview(self.editor, suggestion, {"groups_excluded": ["nope"]})
        self.assertEqual((400, "invalid"), (response.status_code, response.json()["code"]))
        self.assertEqual("discarded", ChangePlan.objects.get(id=second["plan"]["id"]).status)
        response, _dispatched = self.apply(self.editor, suggestion, second)
        self.assertEqual((400, "draft_expired"), (response.status_code, response.json()["code"]))
        informational = self.one("h6", self.flat)
        response = self.preview(self.editor, informational)
        self.assertEqual((400, "not_previewable"), (response.status_code, response.json()["code"]))
        # Applying twice: the second finds the suggestion applying.
        draft = self.preview(self.editor, suggestion).json()
        self.assertEqual(202, self.apply(self.editor, suggestion, draft)[0].status_code)
        response, _dispatched = self.apply(self.editor, suggestion, draft)
        self.assertEqual(400, response.status_code)

    def test_drift_since_the_review_makes_the_plan_stale_and_reopens(self):
        suggestion = self.flat_suggestion()
        draft = self.preview(self.editor, suggestion).json()
        services.set_parent(self.flat_assets["webshop-a"], self.flat_assets["misc"], user=None)
        response, dispatched = self.apply(self.editor, suggestion, draft)
        self.assertEqual(409, response.status_code, response.content)
        self.assertTrue(response.json()["drift"])
        self.assertEqual([], dispatched)
        suggestion.refresh_from_db()
        self.assertEqual("open", suggestion.status)
        self.assertEqual("stale", ChangePlan.objects.get(id=draft["plan"]["id"]).status)

    def test_undo_builds_the_inverse_plan_and_is_not_offered_again(self):
        suggestion = self.flat_suggestion()
        draft = self.preview(self.editor, suggestion).json()
        self.run_dispatched(self.apply(self.editor, suggestion, draft)[1])
        response = self.post(self.editor, f"{SUGGESTIONS}{suggestion.id}/undo/", {"restore_connector_setting": True})
        self.assertEqual(201, response.status_code, response.content)
        undo = ChangePlan.objects.get(id=response.json()["id"])
        self.assertEqual(("undo", suggestion.id, draft["plan"]["id"]), (undo.source, undo.suggestion_id,
                                                                        undo.inverse_of_id))
        with patch("dojo.pro.hierarchy.plans.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(202, self.post(self.editor, f"{API}plans/{undo.id}/apply/").status_code)
        self.run_dispatched([call.args for call in dispatch.call_args_list])
        suggestion.refresh_from_db()
        self.assertEqual("undone", suggestion.status)
        self.assertFalse(AssetLink.objects.filter(target_id__in=self.ids(*self.flat_assets)).exists())
        self.run_checks("organization", self.flat.id)
        self.assertFalse(self.found("h2", self.flat, status="open").exists())


class SuggestionCheckNowTest(PinnedRulesListenerMixin, SuggestionMixin, DojoTestCase):

    def check_now(self, user, **body):
        with patch("dojo.pro.hierarchy.suggestions.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            response = self.post(user, f"{API}health/check/", body)
        return response, dispatch.call_args_list

    def test_permissions_and_dispatch_through_celery(self):
        response, calls = self.check_now(self.admin)
        self.assertEqual(200, response.status_code, response.content)
        run = HierarchyCheckRun.objects.get(id=response.json()["id"])
        self.assertEqual(("instance", None, "queued", self.admin.id),
                         (run.scope_type, run.scope_id, run.status, run.requested_by_id))
        self.assertEqual(1, len(calls))
        self.assertEqual("dojo.pro.hierarchy.tasks.run_hierarchy_checks", calls[0].args[0].name)
        self.assertEqual(((run.id,), {"force_async": True}), (calls[0].args[1:], calls[0].kwargs))
        self.assertFalse(HierarchySuggestion.objects.exists())  # nothing ran in the request
        self.assertEqual("completed", calls[0].args[0](run.id))
        self.assertTrue(self.found("h3", self.fam).exists())
        for user, body, code in ((self.editor, {}, 403), (self.editor, {"scope_type": "instance"}, 403),
                                 (self.editor, {"scope_type": "connector_config", "scope_id": 1}, 403),
                                 (self.outsider, {"scope_type": "organization", "scope_id": self.fam.id}, 403),
                                 (self.editor, {"scope_type": "organization"}, 400),
                                 (self.editor, {"scope_type": "galaxy", "scope_id": 1}, 400)):
            with self.subTest(user=user.username, body=body):
                response, calls = self.check_now(user, **body)
                self.assertEqual(code, response.status_code, response.content)
                self.assertEqual([], calls)
        self.assertIn("scope_id", self.check_now(self.editor, scope_type="organization")[0].json())
        self.org1.authorized_users.remove(self.editor)
        response, calls = self.check_now(self.editor, scope_type="organization", scope_id=self.org1.id)
        self.assertEqual((403, []), (response.status_code, calls))
        response, calls = self.check_now(self.editor, scope_type="organization", scope_id=self.fam.id)
        self.assertEqual((200, "organization", self.fam.id), (response.status_code, response.json()["scope_type"],
                                                              response.json()["scope_id"]))
        self.assertEqual(1, len(calls))

    def test_one_run_per_scope_and_five_minutes_for_non_superusers(self):
        response, calls = self.check_now(self.editor, scope_type="organization", scope_id=self.fam.id)
        queued = response.json()["id"]
        response, again = self.check_now(self.editor, scope_type="organization", scope_id=self.fam.id)
        self.assertEqual((200, []), (response.status_code, again))
        self.assertEqual(queued, response.json()["id"])
        calls[0].args[0](queued)
        response, calls = self.check_now(self.editor, scope_type="organization", scope_id=self.fam.id)
        self.assertEqual((429, "throttled", []), (response.status_code, response.json()["code"], calls))
        self.assertIn("check_available_at", response.json())
        response, calls = self.check_now(self.admin, scope_type="organization", scope_id=self.fam.id)
        self.assertEqual((200, 1), (response.status_code, len(calls)))  # superusers are exempt
        HierarchyCheckRun.objects.update(created_at=timezone.now() - timedelta(minutes=6))
        HierarchyCheckRun.objects.filter(status="queued").update(status="completed")
        self.assertEqual(200, self.check_now(self.editor, scope_type="organization", scope_id=self.fam.id)[0]
                         .status_code)

    def test_a_failing_organization_is_isolated(self):
        def fail_for_fam(sender, instance, **kwargs):
            if instance.organization_id == self.fam.id:
                message = "boom"
                raise RuntimeError(message)

        pre_save.connect(fail_for_fam, sender=HierarchySuggestion, dispatch_uid="ah4-fail")
        self.addCleanup(pre_save.disconnect, sender=HierarchySuggestion, dispatch_uid="ah4-fail")
        with self.assertLogs("dojo.pro.hierarchy.checks", level="ERROR"):
            run = self.run_checks()
        self.assertEqual("partial", run.status)
        self.assertIn({"scope_type": "organization", "scope_id": self.fam.id, "code": "error"}, run.result["errors"])
        self.assertFalse(self.found("h3", self.fam).exists())
        self.assertTrue(self.found("h2", self.flat).exists())  # the other organizations were checked
        self.assertTrue(self.found("h5", self.empty).exists())

    def test_run_figures_are_the_viewers_own(self):
        response, calls = self.check_now(self.editor, scope_type="organization", scope_id=self.fam.id)
        calls[0].args[0](response.json()["id"])
        own = HierarchyCheckRun.objects.get(id=response.json()["id"])
        self.run_checks()  # a later instance run: the instance's last_check_at moves past the editor's own check
        health = self.get(self.editor, f"{API}health/").json()
        self.assertEqual(own.id, health["last_run"]["id"])
        self.assertLess(own.finished_at, HierarchyHealthSettings.load().last_check_at)
        self.assertEqual({"organizations_checked": 1, "organizations_skipped": 0, "connectors_checked": 0,
                          "connectors_skipped": 0, "skipped_checks": [], "errors": []}, health["last_run"]["result"])
        self.assertEqual(own.finished_at.isoformat().replace("+00:00", "Z"), health["last_check_at"])
        admin = self.get(self.admin, f"{API}health/").json()
        self.assertIn("opened", admin["last_run"]["result"])
        self.assertEqual(HierarchyHealthSettings.load().last_check_at.isoformat().replace("+00:00", "Z"),
                         admin["last_check_at"])
        page = self.client_for(self.editor).get(reverse("pro_advisor_hierarchy")).content.decode()
        self.assertIn("1 organization checked", page)
        self.assertNotIn(" opened, ", page)

    def test_a_scope_stops_at_the_run_deadline(self):
        class Clock:

            """A clock one second later at every reading (checks._now, the run deadline's seam)."""

            def __init__(self):
                self.now = 0.0

            def __call__(self):
                self.now += 1.0
                return self.now

        # Deadline at 1 + 6 = 7: the scope starts at 2, and its statements read 3, 4, 5, 6, then 7 (none left).
        with self.settings(PRO_HIERARCHY_CHECK_DEADLINE_S=6), patch("dojo.pro.hierarchy.checks._now", Clock()):
            run = self.run_checks("organization", self.flat.id)
        self.assertEqual("partial", run.status)
        self.assertEqual([{"scope_type": "organization", "scope_id": self.flat.id, "code": "deadline"}],
                         run.result["errors"])
        self.assertEqual((0, 0, 0), (run.result["organizations_checked"], run.result["opened"],
                                     run.result["organizations_skipped"]))
        self.assertFalse(HierarchySuggestion.objects.filter(organization=self.flat).exists())  # rolled back
        # With the time it needs, the same scope completes.
        with self.settings(PRO_HIERARCHY_CHECK_DEADLINE_S=600), patch("dojo.pro.hierarchy.checks._now", Clock()):
            run = self.run_checks("organization", self.flat.id)
        self.assertEqual(("completed", []), (run.status, run.result["errors"]))
        self.assertTrue(HierarchySuggestion.objects.filter(organization=self.flat).exists())

    def test_work_is_bounded(self):
        suggestion = self.flat_suggestion()
        before = self.groups(suggestion)
        # Past the name read cap the name checks skip the organization and leave its suggestion as it is (unchecked,
        # webshop-c, renamed, would leave the webshop group).
        Product.objects.filter(id=self.flat_assets["webshop-c"].id).update(name="zeta-c")
        with patch("dojo.pro.hierarchy.checks.MAX_CHECK_ASSETS", 3):
            run = self.run_checks("organization", self.flat.id)
        self.assertEqual("partial", run.status)
        self.assertEqual({("h2", self.flat.id, "too_many_assets"), ("h3", self.flat.id, "too_many_assets")},
                         {(s["check"], s["scope_id"], s["code"]) for s in run.result["skipped_checks"]})
        suggestion.refresh_from_db()
        self.assertEqual(("open", before), (suggestion.status, self.groups(suggestion)))
        self.run_checks("organization", self.flat.id)
        suggestion.refresh_from_db()
        self.assertEqual(["gateway", "webshop"], [g["name"] for g in suggestion.groups])
        self.assertEqual(2, len(suggestion.groups[1]["members"]))
        # Past the deadline no organization is started.
        with self.settings(PRO_HIERARCHY_CHECK_DEADLINE_S=0):
            run = self.run_checks()
        self.assertEqual(("partial", 0), (run.status, run.result["organizations_checked"]))
        self.assertEqual(Product_Type.objects.count(), run.result["organizations_skipped"])
        # One organization's checks run the same statements however many assets it holds.
        config = HierarchyHealthSettings.load()

        def statements():
            with CaptureQueriesContext(connection) as ctx:
                for check in checks.ORGANIZATION_CHECKS.values():
                    check(self.flat, config, set())
            return len(ctx.captured_queries)

        few = statements()
        for i in range(30):
            Product.objects.create(name=f"gateway-x{i}", prod_type=self.flat, description="x")
        self.assertEqual(few, statements())


class SuggestionApiTest(PinnedRulesListenerMixin, SuggestionMixin, DojoTestCase):

    def test_list_and_detail_in_pros_shapes_with_bounded_pages(self):
        self.run_checks()
        body = self.get(self.admin, SUGGESTIONS, limit=2).json()
        self.assertEqual({"count", "next", "previous", "results"}, set(body))
        self.assertEqual(2, len(body["results"]))
        self.assertEqual(LIST_KEYS, set(body["results"][0]))
        affected = [s["assets_affected"] for s in self.get(self.admin, SUGGESTIONS, limit=250).json()["results"]]
        self.assertEqual(sorted(affected, reverse=True), affected)
        self.assertIsNotNone(body["next"])
        self.assertEqual(body["count"], len(self.get(self.admin, SUGGESTIONS, limit=5000).json()["results"]))
        self.assertEqual(["h3"], sorted({s["check"] for s in self.get(self.admin, SUGGESTIONS, actionable=True,
                                                                       check="h3").json()["results"]}))
        fam = self.one("h3", self.fam)
        detail = self.get(self.editor, f"{SUGGESTIONS}{fam.id}/").json()
        self.assertEqual(DETAIL_KEYS, set(detail))
        self.assertEqual((None, [], 50), (detail["draft"], detail["plans"], detail["phone_apply_max_assets"]))
        self.assertEqual([{"key": "environment", "groups": 3}, {"key": "version", "groups": 1}], detail["dimensions"])
        draft = self.preview(self.editor, fam).json()
        detail = self.get(self.editor, f"{SUGGESTIONS}{fam.id}/").json()
        self.assertEqual((draft["id"], [draft["plan"]["id"]]), (detail["draft"]["id"], [p["id"] for p in
                                                                                          detail["plans"]]))
        self.assertIsNone(self.get(self.editor2, f"{SUGGESTIONS}{fam.id}/").json()["draft"])  # drafts are per viewer
        touching = self.get(self.editor, f"{SUGGESTIONS}touching/", organizations=str(self.fam.id), limit=5).json()
        self.assertEqual({"count", "results"}, set(touching))
        self.assertEqual({self.fam.id}, {s["scope_id"] for s in touching["results"]})
        assets = self.get(self.editor, f"{SUGGESTIONS}touching/", assets=str(self.fam_assets["ah-search"].id)).json()
        self.assertEqual(touching["count"], assets["count"])
        self.assertEqual(400, self.get(self.editor, f"{SUGGESTIONS}touching/", assets="x").status_code)
        self.assertEqual(400, self.get(self.editor, f"{SUGGESTIONS}{fam.id}/groups/", limit=201).status_code)

    def test_health_measures_and_settings(self):
        Product.objects.filter(prod_type=self.flat).update(business_criticality="high", user_records=1, revenue=1)
        health = self.get(self.editor, f"{API}health/").json()
        self.assertEqual({"measures", "open", "tabs", "top", "last_check_at", "last_run", "check_available_at",
                          "arrival"}, set(health))
        visible = Product.objects.filter(prod_type__in=[self.org1, self.org2, self.fam, self.flat]).count()
        self.assertEqual({"total_assets": visible, "placed": visible, "priority_complete": 6}, health["measures"])
        self.assertEqual({"open": 0, "applied": 0, "dismissed": 0}, health["tabs"])
        settings = self.get(self.admin, f"{API}health/settings/").json()
        self.assertEqual(SETTINGS_KEYS, set(settings))
        self.assertEqual([c.key for c in checks.CHECKS], [c["key"] for c in settings["checks"]])
        self.assertEqual({"h2", "h3", "h5", "h6", "h9", "h10", "h17"},
                         {c["key"] for c in settings["checks"] if c["available"]})
        self.assertTrue(all(c["reason"] for c in settings["checks"] if not c["available"]))
        response = self.api(self.editor).patch(f"{API}health/settings/", {"stale_days": 5}, format="json")
        self.assertEqual(403, response.status_code)
        self.assertEqual("permission_denied", response.json()["code"])
        response = self.api(self.admin).patch(f"{API}health/settings/", {"stale_days": 5,
                                                                          "disabled_checks": ["h99"]}, format="json")
        self.assertEqual(400, response.status_code)
        self.assertIn("disabled_checks", response.json())
        response = self.api(self.admin).patch(f"{API}health/settings/", {"stale_days": 5}, format="json")
        self.assertEqual((200, 5), (response.status_code, response.json()["stale_days"]))
        response = self.post(self.admin, f"{API}health/settings/flat_structure/", {"organization": self.org1.id,
                                                                                  "flat": True})
        self.assertEqual(200, response.status_code)
        self.assertEqual(404, self.post(self.admin, f"{API}health/settings/flat_structure/",
                                        {"organization": 999999, "flat": True}).status_code)
        organizations = self.get(self.editor, f"{API}health/organizations/", search="AH F").json()
        self.assertEqual({"count": 2, "results": [{"id": self.fam.id, "name": "AH Fam Org"},
                                                  {"id": self.flat.id, "name": "AH Flat Org"}]}, organizations)

    def test_settings_routes_are_for_superusers_only(self):
        settings = f"{API}health/settings/"
        flat = f"{API}health/settings/flat_structure/"
        requests = (("get", settings, None), ("patch", settings, {"stale_days": 7}),
                    ("post", flat, {"organization": self.flat.id, "flat": True}), ("post", flat, {"flat": True}))
        for method, path, body in requests:
            with self.subTest(method=method, path=path, body=body):
                response = getattr(self.api(self.editor), method)(path, body, format="json")
                self.assertEqual((403, {"detail": "Only a superuser can see or change the hierarchy suggestion "
                                                  "settings.", "code": "permission_denied"}),
                                 (response.status_code, response.json()))
        config = HierarchyHealthSettings.load()
        self.assertEqual((90, False, []), (config.stale_days, config.flat_structure_instance,
                                           list(config.flat_structure_organizations.all())))
        for method, path, body in requests:
            with self.subTest(method=method, path=path, body=body, user="admin"):
                response = getattr(self.api(self.admin), method)(path, body, format="json")
                self.assertEqual(200, response.status_code, response.content)
        config = HierarchyHealthSettings.load()
        self.assertEqual((7, True, [self.flat.id]), (config.stale_days, config.flat_structure_instance,
                                                     [o.id for o in config.flat_structure_organizations.all()]))
        # The page shows the checks' availability, not whether a superuser turned one off.
        HierarchyHealthSettings.objects.filter(pk=1).update(disabled_checks=["h10"])
        page = self.client_for(self.editor).get(reverse("pro_advisor_hierarchy")).content.decode()
        row = page[page.index('data-check="h10"'):page.index('data-check="h11"')]
        self.assertIn("Available", row)
        self.assertNotIn(">Off<", row)
        admin_page = self.client_for(self.admin).get(reverse("pro_advisor_hierarchy")).content.decode()
        self.assertIn(">Off<", admin_page[admin_page.index('data-check="h10"'):admin_page.index('data-check="h11"')])

    def test_reads_write_nothing_and_run_under_the_statement_timeout(self):
        suggestion = self.flat_suggestion()
        self.preview(self.editor, suggestion)
        gid = suggestion.groups[0]["gid"]
        priority = self.one("h6", self.flat)
        reads = (SUGGESTIONS, f"{SUGGESTIONS}{suggestion.id}/", f"{SUGGESTIONS}{suggestion.id}/groups/",
                 f"{SUGGESTIONS}{suggestion.id}/groups/{gid}/members/", f"{SUGGESTIONS}{priority.id}/rows/",
                 f"{SUGGESTIONS}touching/", f"{API}health/", f"{API}health/organizations/")
        for user, path in (*((self.editor, path) for path in reads), (self.admin, f"{API}health/settings/")):
            with self.subTest(path=path), CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.get(user, path).status_code)
            self.assertEqual([], [q["sql"][:80] for q in ctx.captured_queries if WRITES.search(q["sql"])])

        def slow(execute, sql, params, many, context):
            if sql.startswith("SELECT") and "pro_hierarchy_hierarchysuggestion" in sql:
                context["cursor"].execute("SELECT pg_sleep(1)")
            return execute(sql, params, many, context)

        for path in reads:
            with self.subTest(path=path), self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), \
                    self.assertNoLogs("django.request", level="WARNING"), connection.execute_wrapper(slow):
                response = self.get(self.editor, path)
            if path.endswith("organizations/"):
                continue  # reads no suggestion
            self.assertEqual((503, "timeout"), (response.status_code, response.json().get("code")))

    def test_endpoints_this_build_has_no_data_for(self):
        suggestion = self.flat_suggestion()
        # P8 8.4 built pairs, label, shadow and precision (unittests.pro.test_hierarchy_cleanup).
        for method, path in (("post", f"{SUGGESTIONS}{suggestion.id}/placement/"),
                             ("get", f"{SUGGESTIONS}{suggestion.id}/discovery/"),
                             ("post", f"{SUGGESTIONS}{suggestion.id}/prevention/"),
                             ("get", f"{API}health/organize/"), ("get", f"{API}health/telemetry/")):
            with self.subTest(path=path):
                client = self.api(self.admin)
                response = client.get(path) if method == "get" else client.post(path, {}, format="json")
                self.assertEqual((404, "not_available"), (response.status_code, response.json().get("code")))
                self.assertIn("not available in this build", response.json()["detail"])

    def test_schema_includes_the_routes_in_pros_shapes(self):
        GENERATOR_STATS.reset()
        schema = spectacular_settings.DEFAULT_GENERATOR_CLASS().get_schema(request=None, public=True)
        self.assertEqual([], list(GENERATOR_STATS._error_cache))
        self.assertEqual([], [str(w) for w in GENERATOR_STATS._warn_cache])
        operations = {path: {method: op["operationId"] for method, op in item.items()}
                      for path, item in schema["paths"].items()
                      if path.startswith((f"{API}suggestions/", f"{API}health/"))}
        self.assertEqual({
            f"{API}suggestions/": {"get": "hierarchy_suggestions_list"},
            f"{API}suggestions/touching/": {"get": "hierarchy_suggestions_touching_retrieve"},
            f"{API}suggestions/{{id}}/": {"get": "hierarchy_suggestions_retrieve"},
            f"{API}suggestions/{{id}}/groups/": {"get": "hierarchy_suggestions_groups_retrieve"},
            f"{API}suggestions/{{id}}/groups/{{gid}}/members/": {"get": "hierarchy_suggestions_groups_members_retrieve"},
            f"{API}suggestions/{{id}}/rows/": {"get": "hierarchy_suggestions_rows_retrieve"},
            f"{API}suggestions/{{id}}/preview/": {"post": "hierarchy_suggestions_preview_create"},
            f"{API}suggestions/{{id}}/apply/": {"post": "hierarchy_suggestions_apply_create"},
            f"{API}suggestions/{{id}}/dismiss/": {"post": "hierarchy_suggestions_dismiss_create"},
            f"{API}suggestions/{{id}}/snooze/": {"post": "hierarchy_suggestions_snooze_create"},
            f"{API}suggestions/{{id}}/restore/": {"post": "hierarchy_suggestions_restore_create"},
            f"{API}suggestions/{{id}}/undo/": {"post": "hierarchy_suggestions_undo_create"},
            # P8 8.4 (unittests.pro.test_hierarchy_cleanup).
            f"{API}suggestions/{{id}}/groups/{{gid}}/name/": {"get": "hierarchy_suggestions_groups_name_retrieve"},
            f"{API}suggestions/{{id}}/rows/{{row}}/name/": {"get": "hierarchy_suggestions_rows_name_retrieve"},
            f"{API}suggestions/{{id}}/pairs/{{pair}}/": {"get": "hierarchy_suggestions_pairs_retrieve"},
            f"{API}suggestions/{{id}}/pairs/{{pair}}/not_copies/": {
                "post": "hierarchy_suggestions_pairs_not_copies_create"},
            f"{API}suggestions/{{id}}/pairs/{{pair}}/restore/": {"post": "hierarchy_suggestions_pairs_restore_create"},
            f"{API}suggestions/{{id}}/label/": {"get": "hierarchy_suggestions_label_retrieve",
                                                "post": "hierarchy_suggestions_label_create"},
            f"{API}health/precision/": {"get": "hierarchy_health_precision_retrieve"},
            f"{API}health/shadow/": {"get": "hierarchy_health_shadow_retrieve",
                                     "post": "hierarchy_health_shadow_create"},
            f"{API}health/": {"get": "hierarchy_health_retrieve"},
            f"{API}health/check/": {"post": "hierarchy_health_check_create"},
            f"{API}health/organizations/": {"get": "hierarchy_health_organizations_retrieve"},
            f"{API}health/settings/": {"get": "hierarchy_health_settings_retrieve",
                                       "patch": "hierarchy_health_settings_partial_update"},
            f"{API}health/settings/flat_structure/": {"post": "hierarchy_health_settings_flat_structure_create"},
        }, operations)
        components = schema["components"]["schemas"]
        self.assertEqual(LIST_KEYS, set(components["HierarchySuggestionList"]["properties"]))
        self.assertEqual(DETAIL_KEYS, set(components["HierarchySuggestionDetail"]["properties"]))
        self.assertEqual(DRAFT_KEYS, set(components["HierarchySuggestionDraft"]["properties"]))
        self.assertEqual(["open", "applying", "applied", "partly_applied", "undone", "snoozed", "dismissed",
                          "resolved"], components["HierarchySuggestionList"]["properties"]["status"]["enum"])
        self.assertEqual({"draft_id", "revision"}, set(components["HierarchySuggestionApplyRequest"]["required"]))
        self.assertEqual(["reason"], components["HierarchySuggestionDismissRequest"]["required"])
        # The group, member and row reads: their real shapes, with nothing that counts what the reader cannot see.
        for name in ("HierarchySuggestionGroups", "HierarchySuggestionGroup", "HierarchySuggestionMembers",
                     "HierarchySuggestionRows"):
            self.assertIn(name, components)
        self.assertEqual({"count", "members_total", "results"},
                         set(components["HierarchySuggestionGroups"]["properties"]))
        self.assertNotIn("members_visible", components["HierarchySuggestionGroup"]["properties"])
        self.assertEqual({"count", "results"}, set(components["HierarchySuggestionMembers"]["properties"]))
        self.assertEqual({"count", "filters", "results"}, set(components["HierarchySuggestionRows"]["properties"]))
        for path, ref in ((f"{API}suggestions/{{id}}/groups/", "HierarchySuggestionGroups"),
                          (f"{API}suggestions/{{id}}/groups/{{gid}}/members/", "HierarchySuggestionMembers"),
                          (f"{API}suggestions/{{id}}/rows/", "HierarchySuggestionRows")):
            operation = schema["paths"][path]["get"]
            self.assertEqual(f"#/components/schemas/{ref}",
                             operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"])
            self.assertNotIn("hidden", operation["description"])
        for name in ("HierarchySuggestionSnoozeRequest", "HierarchySuggestionEditsRequest",
                     "HierarchySuggestionUndoRequest", "HierarchyCheckRequest", "HierarchyHealthSettings",
                     "PatchedHierarchyHealthSettingsRequest", "HierarchyFlatStructureRequest", "HierarchyTouching",
                     "PaginatedHierarchySuggestionListList"):
            self.assertIn(name, components)


class EdgeSuggestionTest(SuggestionMixin, DojoTestCase):

    @override_settings(V3_FEATURE_LOCATIONS=False)
    def test_edge_suggestions_report_unavailable(self):
        # Container images are recorded only while the Locations feature is on: off, the source is unavailable.
        reason = ("No container image data: container images are recorded only while the Locations feature is on, "
                  "so no edge can be suggested.")
        self.assertEqual((False, reason), edges.availability())
        with self.assertRaises(edges.EdgeSuggestionsUnavailableError):
            edges.generate()
        for method, path in (("get", "/api/vue/edge_suggestions"), ("get", "/api/vue/edge_suggestions/summary"),
                             ("post", "/api/vue/edge_suggestions/1/accept"),
                             ("post", "/api/vue/edge_suggestions/1/dismiss"),
                             ("post", "/api/vue/edge_suggestions/1/reopen")):
            with self.subTest(path=path):
                client = self.client_for(self.admin)  # Pro's UI endpoints: the page's session
                response = client.get(path) if method == "get" else client.post(path, {}, content_type="application/json")
                self.assertEqual((403, CONTAINER_IMAGES_OFF), (response.status_code, response.json()))
        self.run_checks()
        self.assertFalse(EdgeSuggestion.objects.exists())
        self.assertFalse(AssetLink.objects.filter(relationship="deploys_to").exists())
        page = self.client_for(self.editor).get(reverse("pro_advisor_hierarchy"))
        self.assertContains(page, "No container image data: container images are recorded only while the Locations")

    def test_edge_suggestions_available_with_locations_on(self):
        # With Locations on the source is the Attack Surface's container images: available, and with no image built
        # from an asset there is nothing to suggest (an empty list, never the unavailable notice).
        self.assertEqual((True, ""), edges.availability())
        self.assertEqual(0, edges.generate())
        client = self.client_for(self.admin)
        self.assertEqual({"count": 0, "results": []}, client.get("/api/vue/edge_suggestions").json())
        self.assertEqual({"suggested": 0}, client.get("/api/vue/edge_suggestions/summary").json())
        self.assertEqual(404, client.post("/api/vue/edge_suggestions/1/accept", {},
                                          content_type="application/json").status_code)
        page = self.client_for(self.editor).get(reverse("pro_advisor_hierarchy"))
        self.assertNotContains(page, "data-advisor-edges-unavailable")
        self.assertContains(page, "No edge suggestions.")
        self.assertFalse(EdgeSuggestion.objects.exists())

    def test_accept_dismiss_and_reopen_go_through_the_services(self):
        builder, runner = self.flat_assets["webshop-a"], self.flat_assets["gateway-a"]
        suggestion = EdgeSuggestion.objects.create(source=builder, target=runner, evidence_count=1,
                                                   evidence=[{"repository": "r", "tag": "1", "short_digest": "abc"}])
        with self.assertRaises(services.HierarchyPermissionError):
            edges.accept(suggestion, self.outsider)
        edges.dismiss(suggestion, self.editor, "not now")
        suggestion.refresh_from_db()
        self.assertEqual(("dismissed", "not now"), (suggestion.status, suggestion.dismiss_reason))
        edges.reopen(suggestion, self.editor)
        edges.accept(suggestion, self.editor)
        suggestion.refresh_from_db()
        self.assertEqual("accepted", suggestion.status)
        link = AssetLink.objects.get(relationship="deploys_to")
        self.assertEqual((builder.id, runner.id, Origin.CONTAINER_EVIDENCE, self.editor.id),
                         (link.source_id, link.target_id, link.origin, link.created_by_id))
        across = EdgeSuggestion.objects.create(source=builder, target=self.other)  # another organization: refused
        with self.assertRaisesMessage(services.HierarchyError, "cannot cross organizations"):
            edges.accept(across, self.admin)
        self.assertEqual(1, AssetLink.objects.filter(relationship="deploys_to").count())


class SuggestionPagesTest(SuggestionMixin, DojoTestCase):

    def test_pages_and_nav_gating(self):
        suggestion = self.flat_suggestion()
        for user, allowed in ((self.admin, True), (self.editor, True), (self.outsider, False)):
            with self.subTest(user=user.username):
                response = self.client_for(user).get(reverse("pro_advisor_hierarchy"))
                if allowed:
                    self.assertEqual(200, response.status_code)
                else:
                    self.assert_denied(response)
                shown = {node["key"] for _section, node in shell.iter_leaves(shell.build_nav(user=user))}
                self.assertEqual(allowed, "advisor_hierarchy" in shown)
        page = self.client_for(self.editor).get(reverse("pro_advisor_hierarchy_suggestion", args=[suggestion.id]))
        self.assertContains(page, "data-advisor-preview")
        self.assertContains(page, "webshop-a")
        self.flat.authorized_users.remove(self.editor2)
        self.assertEqual(404, self.client_for(self.editor2).get(
            reverse("pro_advisor_hierarchy_suggestion", args=[suggestion.id])).status_code)
        self.assert_denied(self.client_for(self.editor).get(reverse("pro_advisor_hierarchy_settings")))
        response = self.client_for(self.admin).post(reverse("pro_advisor_hierarchy_settings"), {
            **{name: getattr(HierarchyHealthSettings.load(), name) for name in suggestions.THRESHOLDS},
            "stale_days": 45, "disabled_checks": ["h10"]})
        self.assertEqual(302, response.status_code)
        self.assertEqual((45, ["h10"]), (HierarchyHealthSettings.load().stale_days,
                                         HierarchyHealthSettings.load().disabled_checks))

    def test_sensei_advisor_unlocks_hierarchy_for_permitted_users(self):
        page = self.client_for(self.admin).get(reverse("pro_advisor"))
        self.assertContains(page, f'href="{reverse("pro_advisor_hierarchy")}" data-advisor-hierarchy')
        # May open the Advisor (its configuration permission) and edits no organization.
        analyst = Dojo_User.objects.create(username="ah-analyst")
        analyst.user_permissions.add(Permission.objects.get(codename="add_advisoranalysis",
                                                            content_type__app_label="pro_sensei"))
        page = self.client_for(analyst).get(reverse("pro_advisor"))
        self.assertEqual(200, page.status_code)
        self.assertContains(page, 'disabled title="You need permission to edit an organization." data-advisor-hierarchy')
        self.assertNotContains(page, f'href="{reverse("pro_advisor_hierarchy")}"')
