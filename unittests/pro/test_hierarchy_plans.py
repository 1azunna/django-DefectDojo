"""Asset Hierarchy (phase 3): Change Plans: dry run, state machine, apply, permissions, redaction, API, CSV, pages."""
import contextlib
import csv
import io
import json
import re
import time
from datetime import timedelta
from unittest.mock import patch

from crum import get_current_user
from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.db import connection
from django.db.models.signals import post_save
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from drf_spectacular.drainage import GENERATOR_STATS
from drf_spectacular.settings import spectacular_settings
from rest_framework.authtoken.models import Token

from dojo.authorization import query_filters
from dojo.authorization.roles_permissions import Action, permission_to_action
from dojo.models import Product, Product_Type, SLA_Configuration
from dojo.pro.hierarchy import plans, queries, services, tasks
from dojo.pro.hierarchy.models import AssetLink, ChangePlan
from dojo.pro.prioritization.models import PrioritizationEngine
from dojo.product_attributes.models import Product_Lifecycle
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedRulesListenerMixin
from unittests.pro.test_hierarchy import WRITES
from unittests.pro.test_hierarchy_api import CROSS_ORGANIZATION, HierarchyApiMixin

PLANS = "/api/v2/hierarchy/plans/"
CYCLE = ("Relationship 'parent' would create a cycle: an asset cannot be linked below one of its own descendants")
FORBIDDEN = "No permission to edit this asset."
SUPPORTED = "create_organization, create_asset, set_organization, set_parent, set_fields"
DIFF_KEYS = {"version", "ops", "changes", "errors", "warnings", "organizations_created", "organization_changes",
             "assets_created", "assets_removed", "assets_kept", "parent_links_removed", "memberships",
             "recalculation", "summary", "touches_hidden_assets"}
# Pro's PlanList keys (the v2 schema); PlanDetail adds ops, diff and result.
LIST_KEYS = {"id", "name", "status", "source", "summary", "inverse_of", "suggestion", "created_by", "created_at",
             "applied_by", "apply_started_at", "applied_at", "updated_at"}
SUMMARY_KEYS = {"ops", "errors", "carried", "warnings", "assets_kept", "assets_moved", "assets_created",
                "assets_removed", "assets_renamed", "fields_changed", "ops_not_allowed", "parents_changed",
                "ops_with_changes", "memberships_added", "memberships_removed", "ops_without_changes",
                "memberships_promoted", "parent_links_removed", "organizations_created", "organizations_renamed",
                "organizations_updated", "organizations_recalculated"}


def text_of(response):
    """A response's text, streamed or not."""
    if response.streaming:
        return b"".join(response.streaming_content).decode()
    return response.content.decode()


def upload(text, name="assets.csv"):
    data = io.BytesIO(text.encode())
    data.name = name
    return data


class PlanMixin(HierarchyApiMixin):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        # Partial: an asset-level member of Branch and Spare only (not of Root, Branch's parent, nor of Leaf).
        cls.branch.authorized_users.add(cls.partial)
        cls.spare.authorized_users.add(cls.partial)

    def create(self, user, ops, name="plan"):
        return self.api(user).post(PLANS, {"name": name, "ops": ops}, format="json")

    def make(self, user, ops, name="plan"):
        response = self.create(user, ops, name)
        self.assertEqual(201, response.status_code, response.content)
        return ChangePlan.objects.get(id=response.json()["id"])

    def post(self, user, plan, action, body=None):
        return self.api(user).post(f"{PLANS}{plan.id}/{action}/", body or {}, format="json")

    def apply(self, user, plan):
        """POST apply, capturing what it dispatches (the background half) without running it."""
        with patch("dojo.pro.hierarchy.plans.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            response = self.post(user, plan, "apply")
        return response, [call.args for call in dispatch.call_args_list]

    def run_dispatched(self, dispatched):
        for task, *args in dispatched:
            with self.captureOnCommitCallbacks(execute=True):
                task(*args)

    def apply_now(self, user, plan):
        response, dispatched = self.apply(user, plan)
        self.assertEqual(202, response.status_code, response.content)
        self.run_dispatched(dispatched)
        plan.refresh_from_db()
        return plan

    def state(self):
        products = Product.objects.order_by("id")
        return (self.links(), list(products.values_list("id", "name", "prod_type_id", "business_criticality",
                                                         "user_records", "technical_contact_id")),
                sorted(Product_Type.objects.values_list("name", flat=True)),
                {p.id: sorted(t.name for t in p.tags.all()) for p in products.prefetch_related("tags")})

    def errors(self, plan_or_body):
        diff = plan_or_body.diff if isinstance(plan_or_body, ChangePlan) else plan_or_body["diff"]
        return [(e["op_index"], e["code"], e["field"], e["message"]) for e in diff["errors"]]


class PlanDryRunTest(PinnedRulesListenerMixin, PlanMixin, DojoTestCase):

    def test_dry_run_writes_nothing(self):
        before = self.state()
        ops = [{"op": "create_organization", "name": "AH Plan Org"},
               {"op": "create_asset", "name": "AH New", "organization": {"match": {"name": "AH Plan Org"}},
                "description": "d"},
               {"op": "set_organization", "asset": self.branch.id, "organization": self.org2.id},
               {"op": "set_parent", "asset": self.spare.id, "parent": self.root.id},
               {"op": "set_fields", "asset": self.spare.id, "fields": {"business_criticality": "high",
                                                                      "tags_add": ["pci"]}}]
        with CaptureQueriesContext(connection) as ctx:
            response = self.create(self.admin, ops)
        self.assertEqual(201, response.status_code, response.content)
        self.assertEqual("draft", response.json()["status"])
        self.assertEqual(before, self.state())
        tables = {re.search(r'(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+"?(\w+)', q["sql"], re.IGNORECASE).group(1)
                  for q in ctx.captured_queries if WRITES.search(q["sql"])}
        self.assertEqual({"pro_hierarchy_changeplan"}, tables)  # the draft itself (its event is a trigger's)

    def test_each_supported_op_valid(self):
        ops = [{"op": "set_fields", "asset": self.spare.id, "fields": {
                   "business_criticality": "high", "user_records": 10, "revenue": "12.5", "external_audience": True,
                   "technical_contact": {"match": {"username": "ah-editor"}}, "tags_add": ["pci"]}},
               {"op": "set_parent", "asset": {"match": {"name": "ah spare"}}, "parent": {"id": self.root.id}},
               {"op": "create_asset", "name": "AH New", "organization": {"match": {"name": "AH Plan Org"}},
                "description": "made by a plan"},
               {"op": "create_organization", "name": "AH Plan Org"},
               {"op": "set_organization", "asset": self.branch.id, "organization": self.org2.id}]
        body = self.create(self.admin, ops).json()
        diff = body["diff"]
        self.assertEqual(DIFF_KEYS, set(diff))
        self.assertEqual([], diff["errors"])
        self.assertEqual([("set_fields", "change", True), ("set_parent", "change", True),
                          ("create_asset", "change", True), ("create_organization", "change", True),
                          ("set_organization", "change", True)],
                         [(o["op"], o["status"], o["allowed"]) for o in diff["ops"]])
        self.assertEqual([{"op_index": 3, "name": "AH Plan Org"}], diff["organizations_created"])
        self.assertEqual([{"op_index": 2, "name": "AH New", "organization_id": None,
                           "organization_name": "AH Plan Org"}], diff["assets_created"])
        changes = {(c["asset_name"], c["field"]): (c["from"], c["to"], c["from_label"], c["to_label"],
                                                   c.get("via_asset_name")) for c in diff["changes"]}
        self.assertEqual({
            ("AH Branch", "organization"): (self.org1.id, self.org2.id, "AH Org One", "AH Org Two", None),
            ("AH Leaf", "organization"): (self.org1.id, self.org2.id, "AH Org One", "AH Org Two", "AH Branch"),
            ("AH Spare", "parent"): (None, self.root.id, "", "AH Root", None),
            ("AH Spare", "business_criticality"): (None, "high", "", "High", None),
            ("AH Spare", "user_records"): (None, 10, "", "10", None),
            ("AH Spare", "revenue"): (None, "12.50", "", "12.50", None),
            ("AH Spare", "external_audience"): (False, True, "No", "Yes", None),
            ("AH Spare", "technical_contact"): (None, self.editor.id, "", "ah-editor", None),
            ("AH Spare", "tags"): ([], ["pci"], "", "pci", None),
        }, changes)
        # Moving Branch removes the parent link that would cross Organizations; Leaf moves along with it.
        self.assertEqual([{"op_index": 4, "relationship": "parent", "source_id": self.root.id, "source_name": "AH Root",
                           "target_id": self.branch.id, "target_name": "AH Branch"}], diff["parent_links_removed"])
        summary = diff["summary"]
        self.assertEqual(SUMMARY_KEYS, set(summary))
        self.assertEqual({"ops": 5, "fields_changed": 6, "parents_changed": 1, "assets_moved": 2,
                          "carried": 1, "assets_created": 1, "organizations_created": 1, "parent_links_removed": 1,
                          "ops_with_changes": 5, "organizations_recalculated": 2},
                         {k: v for k, v in summary.items() if v})
        self.assertEqual({"organizations": [{"id": self.org1.id, "name": "AH Org One"},
                                            {"id": self.org2.id, "name": "AH Org Two"}],
                          "sla_recalculated": 0, "assets_reprioritized": 1}, diff["recalculation"])
        # The stored operations carry every resolved reference as an id; the created objects keep their names.
        self.assertEqual({"op": "set_parent", "asset": {"id": self.spare.id}, "parent": {"id": self.root.id}},
                         body["ops"][1])
        self.assertEqual({"match": {"name": "AH Plan Org"}}, body["ops"][2]["organization"])
        self.assertEqual({"id": self.editor.id}, body["ops"][0]["fields"]["technical_contact"])

    def test_each_supported_op_invalid(self):
        Product.objects.create(name="AH Dup", prod_type=self.org1, description="d")
        Product.objects.create(name="ah dup", prod_type=self.org1, description="d")
        cases = [
            ({}, ("invalid", "op", f"Unknown operation. Use one of: {SUPPORTED}.")),
            ({"op": "set_parent", "child": self.spare.id, "parent": self.root.id},
             ("invalid", "asset", "This field may not be null.")),
            ({"op": "set_parent", "asset": self.spare.id, "new_parent": self.root.id},
             ("invalid", "parent", "Name the parent, or null to detach.")),
            ({"op": "set_parent", "asset": 999999, "parent": None},
             ("not_found", "asset", "'999999' was not found, or you cannot see it.")),
            ({"op": "set_parent", "asset": {"match": {"name": "Ah Dup"}}, "parent": None},
             ("ambiguous", "asset", "'Ah Dup' matches more than one asset when case is ignored. Use its id.")),
            ({"op": "set_fields", "asset": self.spare.id, "fields": {"technical_contact": "wolf"}},
             ("invalid", "technical_contact", 'Use an id, or {"match": {"username": "..."}} when the id is not known.')),
            ({"op": "set_fields", "asset": self.spare.id, "fields": {"business_criticality": "urgent"}},
             ("invalid", "business_criticality", '"urgent" is not a valid choice.')),
            ({"op": "set_fields", "asset": self.spare.id, "fields": {"user_records": -1}},
             ("invalid", "user_records", "Ensure this value is a whole number of 0 or more.")),
            ({"op": "set_fields", "asset": self.spare.id, "fields": {"sla_configuration": {"match": {"name": "x"}}}},
             ("not_found", "sla_configuration", "'x' was not found, or you cannot see it.")),
            ({"op": "set_fields", "asset": self.spare.id, "fields": {"nope": 1}},
             ("invalid", "nope", "Unknown field. Use any of: " + ", ".join(plans.FIELDS) + ".")),
            ({"op": "set_organization", "asset": self.spare.id, "organization": {"match": {"name": "No Such Org"}}},
             ("not_found", "organization", "'No Such Org' was not found, or you cannot see it.")),
            ({"op": "create_organization", "name": "AH Org One"},
             ("invalid", "name", "An organization with this name already exists.")),
            ({"op": "create_asset", "name": "AH Root", "organization": self.org1.id, "description": "d"},
             ("invalid", "name", "An asset with this name already exists.")),
            ({"op": "create_asset", "name": "AH Blank", "organization": self.org1.id, "description": " "},
             ("invalid", "description", "This field may not be blank.")),
        ]
        body = self.create(self.admin, [op for op, _ in cases]).json()
        self.assertEqual([(i, *expected) for i, (_, expected) in enumerate(cases)], self.errors(body))
        for error in body["diff"]["errors"]:
            self.assertEqual((None, ""), (error["asset_id"], error["asset_name"]))  # Pro: no asset on a bad reference
        self.assertEqual(["error"] * len(cases), [o["status"] for o in body["diff"]["ops"]])
        # Rule errors name the asset the operation is about.
        body = self.create(self.admin, [{"op": "set_parent", "asset": self.root.id, "parent": self.leaf.id},
                                        {"op": "set_parent", "asset": self.spare.id, "parent": self.other.id}]).json()
        self.assertEqual([(0, "cycle", "parent", CYCLE), (1, "cross_organization", "parent", CROSS_ORGANIZATION)],
                         self.errors(body))
        self.assertEqual([(self.root.id, "AH Root"), (self.spare.id, "AH Spare")],
                         [(e["asset_id"], e["asset_name"]) for e in body["diff"]["errors"]])

    def test_unsupported_ops_rejected_in_pro_shape(self):
        ops = [{"op": op, "asset": self.spare.id} for op in plans.PRO_ONLY_OPS]
        ops += [{"op": "set_fields", "asset": self.spare.id, "fields": {"asset_type": "repository"}},
                {"op": "create_organization", "name": "AH Typed", "org_type": "team"}]
        plan = self.make(self.admin, ops)
        expected = [{"op": op, "code": "unsupported", "field": "op",
                     "message": f"'{op}' is not supported here. Use one of: {SUPPORTED}.", "asset_id": None,
                     "op_index": i, "asset_name": ""} for i, op in enumerate(plans.PRO_ONLY_OPS)]
        n = len(plans.PRO_ONLY_OPS)
        expected += [{"op": "set_fields", "code": "unsupported", "field": "asset_type",
                      "message": "Asset types are not supported here.", "asset_id": None, "op_index": n,
                      "asset_name": ""},
                     {"op": "create_organization", "code": "unsupported", "field": "org_type",
                      "message": "Organization types are not supported here.", "asset_id": None, "op_index": n + 1,
                      "asset_name": ""}]
        self.assertEqual(expected, plan.diff["errors"])
        response, dispatched = self.apply(self.admin, plan)
        self.assertEqual(400, response.status_code)
        self.assertEqual("This plan has errors, so it cannot be applied. Fix the operations and create a new plan.",
                         response.json()["detail"])
        self.assertEqual([], dispatched)

    def test_ops_validated_in_pro_order_with_earlier_ops(self):
        # Listed backwards: the parent named first is created later, in an Organization the plan creates last.
        ops = [{"op": "set_parent", "asset": {"match": {"name": "AH Child New"}},
                "parent": {"match": {"name": "AH Parent New"}}},
               {"op": "set_parent", "asset": self.spare.id, "parent": {"match": {"name": "AH Parent New"}}},
               {"op": "create_asset", "name": "AH Child New", "organization": {"match": {"name": "AH Fresh Org"}},
                "description": "d"},
               {"op": "create_asset", "name": "AH Parent New", "organization": {"match": {"name": "AH Fresh Org"}},
                "description": "d"},
               {"op": "set_organization", "asset": self.spare.id, "organization": {"match": {"name": "AH Fresh Org"}}},
               {"op": "create_organization", "name": "AH Fresh Org"}]
        plan = self.make(self.admin, ops)
        self.assertEqual([], plan.diff["errors"])  # Spare is moved before its parent is checked (same Organization)
        plan = self.apply_now(self.admin, plan)
        self.assertEqual("applied", plan.status, plan.result)
        fresh = Product_Type.objects.get(name="AH Fresh Org")
        parent = Product.objects.get(name="AH Parent New")
        self.assertEqual((fresh.id, fresh.id), (parent.prod_type_id, Product.objects.get(id=self.spare.id).prod_type_id))
        self.assertEqual(parent.id, self.parent_of(Product.objects.get(name="AH Child New")))
        self.assertEqual(parent.id, self.parent_of(self.spare))
        # An earlier operation's parent is part of the loop check of a later one.
        # Contained under Leaf, then Root under Contained: a loop only because of the first operation.
        body = self.create(self.admin, [{"op": "set_parent", "asset": self.contained.id, "parent": self.leaf.id},
                                        {"op": "set_parent", "asset": self.root.id, "parent": self.contained.id}]).json()
        self.assertEqual([(1, "cycle", "parent", CYCLE)], self.errors(body))
        body = self.create(self.admin, [{"op": "set_parent", "asset": self.root.id, "parent": self.contained.id}]).json()
        self.assertEqual([], self.errors(body))

    def test_stored_ops_dry_run_again_unchanged(self):
        lifecycle = Product_Lifecycle.objects.get_or_create(value="ah-retire", defaults={"name": "AH Retire"})[0]
        ops = [{"op": "set_fields", "asset": {"match": {"name": "AH Spare"}}, "fields": {
                    "lifecycle": "ah-retire", "team_manager": {"match": {"username": "ah-owner"}},
                    "sla_configuration": {"match": {"name": SLA_Configuration.objects.get(id=1).name}}}},
               {"op": "set_parent", "asset": {"match": {"name": "AH Spare"}}, "parent": {"match": {"name": "AH Root"}}}]
        plan = self.make(self.editor, ops)
        self.assertEqual({"lifecycle": lifecycle.id, "team_manager": {"id": self.owner.id}, "sla_configuration": {"id": 1}},
                         plan.ops[0]["fields"])
        self.assertEqual(plan.diff, plans.DryRun(self.editor).run(plan.ops))
        self.assertEqual("applied", self.apply_now(self.editor, plan).status, plan.result)
        spare = Product.objects.get(id=self.spare.id)
        self.assertEqual((lifecycle.id, self.owner.id, self.root.id),
                         (spare.lifecycle_id, spare.team_manager_id, self.parent_of(spare)))

    def test_move_carries_the_subtree_and_parent_checks_the_new_organization(self):
        # Moving Branch to Org Two takes Leaf along, so Leaf may then be nested under Other (Org Two).
        plan = self.make(self.editor, [
            {"op": "set_parent", "asset": self.leaf.id, "parent": self.other.id},
            {"op": "set_organization", "asset": self.branch.id, "organization": self.org2.id}])
        self.assertEqual([], plan.diff["errors"])
        # Without the children Leaf stays behind in Org One, and the same parent crosses Organizations.
        plan = self.make(self.editor, [
            {"op": "set_parent", "asset": self.leaf.id, "parent": self.other.id},
            {"op": "set_organization", "asset": self.branch.id, "organization": self.org2.id,
             "move_children": False}])
        self.assertEqual([(0, "cross_organization", "parent", CROSS_ORGANIZATION)], self.errors(plan))


class PlanStateMachineTest(PlanMixin, DojoTestCase):

    def test_draft_applied_and_illegal_transitions(self):
        plan = self.make(self.editor, [{"op": "set_parent", "asset": self.spare.id, "parent": self.root.id}])
        response, dispatched = self.apply(self.editor, plan)
        self.assertEqual(202, response.status_code, response.content)
        self.assertEqual(("applying", self.editor.username), (response.json()["status"],
                                                              response.json()["applied_by"]["username"]))
        self.assertEqual(1, len(dispatched))
        # While applying: nothing can be applied, discarded or rebuilt.
        for action in ("apply", "discard", "rebuild"):
            self.assertEqual(400, self.post(self.editor, plan, action).status_code, action)
        self.run_dispatched(dispatched)
        plan.refresh_from_db()
        self.assertEqual("applied", plan.status)
        self.assertEqual(self.root.id, self.parent_of(self.spare))
        self.assertEqual({"applied_ops": [0], "failed_ops": [], "not_applied_ops": [], "organizations_created": [],
                          "assets_created": []}, plan.result)
        for action, detail in (("apply", "Only a draft plan can be applied."),
                               ("discard", "Only a draft or stale plan can be discarded."),
                               ("rebuild", "Only a draft, stale or failed plan can be rebuilt.")):
            response = self.post(self.editor, plan, action)
            self.assertEqual((400, {"detail": detail}), (response.status_code, response.json()), action)
        # The task run twice changes nothing: the plan is no longer applying.
        self.run_dispatched(dispatched)
        plan.refresh_from_db()
        self.assertEqual("applied", plan.status)

    def test_discard_and_rebuild(self):
        plan = self.make(self.editor, [{"op": "set_parent", "asset": self.spare.id, "parent": self.root.id}])
        response = self.post(self.editor, plan, "discard")
        self.assertEqual((200, "discarded"), (response.status_code, response.json()["status"]))
        self.assertEqual(400, self.apply(self.editor, plan)[0].status_code)
        self.assertEqual(400, self.post(self.editor, plan, "undo").status_code)
        self.assertEqual(400, self.post(self.editor, plan, "discard").status_code)
        # A draft is rebuilt from every operation but the excluded ones, and is then discarded.
        draft = self.make(self.editor, [{"op": "set_parent", "asset": self.spare.id, "parent": self.root.id},
                                        {"op": "set_fields", "asset": self.spare.id,
                                         "fields": {"business_criticality": "low"}}])
        response = self.post(self.editor, draft, "rebuild", {"exclude_ops": [1]})
        self.assertEqual(201, response.status_code, response.content)
        self.assertEqual(("draft", 1), (response.json()["status"], len(response.json()["ops"])))
        draft.refresh_from_db()
        self.assertEqual("discarded", draft.status)
        self.assertEqual(None, self.parent_of(self.spare))  # nothing applied

    def test_stale_on_drift_then_rebuild(self):
        plan = self.make(self.editor, [{"op": "set_parent", "asset": self.spare.id, "parent": self.root.id},
                                       {"op": "set_fields", "asset": self.spare.id,
                                        "fields": {"business_criticality": "low"}}])
        Product.objects.filter(id=self.spare.id).update(business_criticality="high")
        before = self.state()
        response, dispatched = self.apply(self.editor, plan)
        self.assertEqual(409, response.status_code)
        body = response.json()
        self.assertEqual({"detail", "drift"}, set(body))
        self.assertEqual([{"kind": "change", "op_index": 1, "asset_id": self.spare.id, "asset_name": "AH Spare",
                           "field": "business_criticality", "recorded_from": None, "current_from": "high",
                           "recorded_to": "low", "current_to": "low"}], body["drift"])
        self.assertEqual([], dispatched)
        self.assertEqual(before, self.state())
        plan.refresh_from_db()
        self.assertEqual("stale", plan.status)
        self.assertEqual(400, self.apply(self.editor, plan)[0].status_code)
        response = self.post(self.editor, plan, "rebuild")
        self.assertEqual(201, response.status_code)
        rebuilt = ChangePlan.objects.get(id=response.json()["id"])
        plan.refresh_from_db()
        self.assertEqual(("discarded", "draft"), (plan.status, rebuilt.status))
        self.assertEqual("applied", self.apply_now(self.editor, rebuilt).status)
        self.assertEqual(("low", self.root.id), (Product.objects.get(id=self.spare.id).business_criticality,
                                                 self.parent_of(self.spare)))

    def test_locked_asset_holds_the_plan_as_draft(self):
        sla = SLA_Configuration.objects.create(name="AH Faster", description="d")
        plan = self.make(self.editor, [{"op": "set_fields", "asset": self.spare.id,
                                        "fields": {"sla_configuration": {"match": {"name": "AH Faster"}}}}])
        self.assertEqual([("sla_configuration", sla.id)], [(c["field"], c["to"]) for c in plan.diff["changes"]])
        Product.objects.filter(id=self.spare.id).update(async_updating=True)
        response, dispatched = self.apply(self.editor, plan)
        self.assertEqual(409, response.status_code)
        self.assertEqual({"detail", "locked"}, set(response.json()))
        plan.refresh_from_db()
        self.assertEqual(("draft", []), (plan.status, dispatched))

    def test_undo_creates_reverse_draft(self):
        services.set_parent(self.spare, self.root, user=None)
        plan = self.apply_now(self.editor, self.make(self.editor, [
            {"op": "set_organization", "asset": self.branch.id, "organization": self.org2.id},
            {"op": "set_parent", "asset": self.spare.id, "parent": None},
            {"op": "set_fields", "asset": self.spare.id, "fields": {"business_criticality": "high",
                                                                   "tags_add": ["pci"]}}]))
        self.assertEqual("applied", plan.status, plan.result)
        response = self.post(self.editor, plan, "undo")
        self.assertEqual(201, response.status_code, response.content)
        body = response.json()
        self.assertEqual(("draft", "undo", plan.id), (body["status"], body["source"], body["inverse_of"]))
        self.assertEqual([], body["diff"]["errors"])
        undo = ChangePlan.objects.get(id=body["id"])
        self.assertEqual("applied", self.apply_now(self.editor, undo).status, undo.result)
        self.assertEqual((self.org1.id, self.org1.id), (Product.objects.get(id=self.branch.id).prod_type_id,
                                                        Product.objects.get(id=self.leaf.id).prod_type_id))
        self.assertEqual((self.root.id, self.branch.id, self.root.id),
                         (self.parent_of(self.branch), self.parent_of(self.leaf), self.parent_of(self.spare)))
        spare = Product.objects.get(id=self.spare.id)
        self.assertEqual((None, []), (spare.business_criticality, [t.name for t in spare.tags.all()]))


class PlanApplyTest(PinnedRulesListenerMixin, PlanMixin, DojoTestCase):

    def test_apply_is_all_or_nothing(self):
        plan = self.make(self.editor, [{"op": "set_parent", "asset": self.spare.id, "parent": self.root.id},
                                       {"op": "set_fields", "asset": self.spare.id,
                                        "fields": {"business_criticality": "high"}}])
        before = self.state()

        def refuse(sender, instance, **kwargs):
            if instance.pk == self.spare.id and instance.business_criticality == "high":
                msg = "refused by the test"
                raise PermissionDenied(msg)

        post_save.connect(refuse, sender=Product, dispatch_uid="ah3-refuse")
        self.addCleanup(post_save.disconnect, sender=Product, dispatch_uid="ah3-refuse")
        plan = self.apply_now(self.editor, plan)
        # The parent link written first is rolled back with the field that failed after it.
        self.assertEqual(before, self.state())
        self.assertEqual("failed", plan.status)
        self.assertEqual({"error": "refused by the test", "applied_ops": [], "failed_ops": [1],
                          "not_applied_ops": [0]}, plan.result)
        self.assertEqual(400, self.post(self.editor, plan, "discard").status_code)
        # Review the Remaining: a new draft of what it did not apply; the failed plan keeps its record.
        response = self.post(self.editor, plan, "rebuild")
        self.assertEqual((201, 2), (response.status_code, len(response.json()["ops"])))
        plan.refresh_from_db()
        self.assertEqual("failed", plan.status)

    def test_revalidates_under_the_lock_when_data_changed_after_apply(self):
        plan = self.make(self.editor, [{"op": "set_parent", "asset": self.spare.id, "parent": self.branch.id}])
        response, dispatched = self.apply(self.editor, plan)
        self.assertEqual(202, response.status_code)
        # Between the request's check and the background write, Branch moves to Org Two.
        branch = Product.objects.get(id=self.branch.id)
        services.move_to_organization(branch, self.org2, move_children=True, user=None)
        before = self.state()
        self.run_dispatched(dispatched)
        plan.refresh_from_db()
        self.assertEqual(before, self.state())
        self.assertEqual("failed", plan.status)
        self.assertEqual([(0, "cross_organization", "parent", CROSS_ORGANIZATION)],
                         [(e["op_index"], e["code"], e["field"], e["message"]) for e in plan.result["errors"]])
        self.assertEqual(([], [0], []), (plan.result["applied_ops"], plan.result["failed_ops"],
                                         plan.result["not_applied_ops"]))
        # A value that drifted (the op still valid) makes the plan stale instead, and nothing is written.
        plan = self.make(self.editor, [{"op": "set_fields", "asset": self.spare.id,
                                        "fields": {"business_criticality": "low"}}])
        response, dispatched = self.apply(self.editor, plan)
        Product.objects.filter(id=self.spare.id).update(business_criticality="medium")
        self.run_dispatched(dispatched)
        plan.refresh_from_db()
        self.assertEqual(("stale", "medium"), (plan.status, Product.objects.get(id=self.spare.id).business_criticality))
        self.assertEqual("medium", plan.result["drift"][0]["current_from"])

    def test_execute_locks_every_organization_before_reading_links(self):
        plan = self.make(self.admin, [{"op": "set_parent", "asset": self.spare.id, "parent": self.root.id},
                                      {"op": "set_fields", "asset": self.other.id,
                                       "fields": {"business_criticality": "low"}}])
        response, dispatched = self.apply(self.admin, plan)
        self.assertEqual(202, response.status_code)
        with CaptureQueriesContext(connection) as ctx:
            self.run_dispatched(dispatched)
        statements = [q["sql"] for q in ctx.captured_queries]
        first_link = next(i for i, sql in enumerate(statements) if "pro_hierarchy_assetlink" in sql)
        locked = set()
        for sql in statements[:first_link]:
            if "FOR UPDATE" in sql and "dojo_product_type" in sql:
                self.assertRegex(sql, r'ORDER BY (1|"dojo_product_type"\."id") ASC FOR UPDATE')
                locked |= {int(i) for i in re.findall(r"\d+", sql.split(" IN (", 1)[1].split(")")[0])}
        self.assertEqual({self.org1.id, self.org2.id}, locked)
        plan.refresh_from_db()
        self.assertEqual("applied", plan.status)

    def test_apply_writes_under_one_audit_context(self):
        plan = self.apply_now(self.editor, self.make(self.editor, [
            {"op": "set_parent", "asset": self.spare.id, "parent": self.root.id}]))
        event = AssetLink.pgh_event_model.objects.filter(pgh_obj_id=AssetLink.objects.get(target=self.spare).id,
                                                         pgh_label="insert").get()
        metadata = event.pgh_context.metadata if event.pgh_context else {}
        self.assertEqual(plan.id, metadata.get("change_plan"))


class PlanPermissionTest(PlanMixin, DojoTestCase):

    def test_create_needs_edit_on_an_asset(self):
        self.read_only(self.reader)
        for user in (self.reader, self.outsider):
            response = self.create(user, [])
            self.assertEqual((403, "permission_denied"), (response.status_code, response.json().get("code")))
        self.assertEqual(401, self.api().post(PLANS, {"name": "x", "ops": []}, format="json").status_code)
        self.assertEqual({"detail", "code"}, set(self.api().get(PLANS).json()))
        self.assertEqual(0, ChangePlan.objects.count())

    def test_permission_matrix(self):
        op = {"op": "set_parent", "asset": self.branch.id, "parent": self.spare.id}
        # Partial cannot edit Root, Branch's current parent: the operation is forbidden; its change replaces a parent
        # Partial cannot see, so it is left out of what they see (no count), and the plan says it touches such assets.
        partial = self.make(self.partial, [op])
        self.assertEqual([(0, "forbidden", "parent", FORBIDDEN)], self.errors(partial))
        diff = self.create(self.partial, [op]).json()["diff"]
        self.assertEqual(([], True, 0), (diff["changes"], diff["touches_hidden_assets"], diff["summary"]["parents_changed"]))
        self.assertFalse(partial.diff["ops"][0]["allowed"])
        self.assertEqual(400, self.apply(self.partial, partial)[0].status_code)
        # The editor of everything applies the change Partial may not make.
        self.assertEqual("applied", self.apply_now(self.editor, self.make(self.editor, [op])).status)
        self.assertEqual(self.spare.id, self.parent_of(self.branch))
        # An allowed plan of Partial's own assets applies.
        own = self.make(self.partial, [{"op": "set_fields", "asset": self.spare.id,
                                        "fields": {"business_criticality": "medium"}}])
        self.assertEqual("applied", self.apply_now(self.partial, own).status)
        # Only the author, the applier and superusers see a plan; for anyone else it does not exist.
        for user, visible in ((self.partial, True), (self.admin, True), (self.editor, False), (self.outsider, False)):
            response = self.api(user).get(f"{PLANS}{own.id}/")
            self.assertEqual(200 if visible else 404, response.status_code, user.username)
            for action in ("discard", "apply", "rebuild", "undo"):
                if not visible:
                    self.assertEqual(404, self.post(user, own, action).status_code)
        self.assertIn(own.id, [p["id"] for p in self.api(self.partial).get(PLANS).json()["results"]])
        self.assertEqual(0, self.api(self.outsider).get(PLANS).json()["count"])
        # A superuser applies another user's plan and becomes its applier, who then sees it too.
        draft = self.make(self.partial, [{"op": "set_fields", "asset": self.spare.id,
                                          "fields": {"business_criticality": "low"}}])
        self.assertEqual("applied", self.apply_now(self.admin, draft).status)
        draft.refresh_from_db()
        self.assertEqual(self.admin.id, draft.applied_by_id)

    def test_token_authentication(self):
        token = Token.objects.create(user=self.editor)
        client = self.api()
        client.credentials(HTTP_AUTHORIZATION=f"Token {token.key}")
        response = client.post(PLANS, {"name": "tok", "ops": [{"op": "set_parent", "asset": self.spare.id,
                                                              "parent": self.root.id}]}, format="json")
        self.assertEqual(201, response.status_code, response.content)
        self.assertEqual(self.editor.username, response.json()["created_by"]["username"])
        self.assertEqual(1, client.get(PLANS).json()["count"])
        client.credentials(HTTP_AUTHORIZATION="Token wrong")
        self.assertEqual(401, client.get(PLANS).status_code)

    def test_hidden_assets_are_not_found_and_never_named(self):
        # By id or by name, a hidden asset answers exactly like one that does not exist.
        body = self.create(self.partial, [{"op": "set_parent", "asset": self.spare.id, "parent": self.other.id},
                                          {"op": "set_parent", "asset": self.spare.id, "parent": 999999},
                                          {"op": "set_parent", "asset": self.spare.id,
                                           "parent": {"match": {"name": "AH Other"}}}]).json()
        self.assertEqual([(0, "not_found", "parent", f"'{self.other.id}' was not found, or you cannot see it."),
                          (1, "not_found", "parent", "'999999' was not found, or you cannot see it."),
                          (2, "not_found", "parent", "'AH Other' was not found, or you cannot see it.")],
                         self.errors(body))
        # Moving Branch carries Leaf and cuts Root -> Branch: Partial may see neither, so the plan names neither.
        self.org2.authorized_users.add(self.partial)
        response = self.create(self.partial, [{"op": "set_organization", "asset": self.branch.id,
                                               "organization": self.org2.id}])
        text = response.content.decode()
        for hidden in ("AH Leaf", "AH Root", "AH Org One", f'"from": {self.org1.id}', f'"asset_id": {self.leaf.id}',
                       f'"source_id": {self.root.id}'):
            self.assertNotIn(hidden, text)
        body = response.json()
        # Nor does the stored plan: what its author could not view is never recorded.
        stored = json.dumps(ChangePlan.objects.get(id=body["id"]).diff)
        for hidden in ("AH Leaf", "AH Root", "AH Org One", f'"asset_id": {self.leaf.id}', f'"source_id": {self.root.id}'):
            self.assertNotIn(hidden, stored)
        self.assertEqual([(0, "forbidden", "asset", FORBIDDEN)], self.errors(body))
        # Branch leaves Org One, which Partial cannot see: the change is left out, not shown with a blank origin.
        self.assertEqual(([], [], True), (body["diff"]["changes"], body["diff"]["parent_links_removed"],
                                          body["diff"]["touches_hidden_assets"]))

    def test_detail_redacts_what_the_viewer_can_no_longer_see(self):
        plan = self.make(self.editor, [{"op": "set_organization", "asset": self.branch.id,
                                        "organization": self.org2.id}])
        self.assertIn("AH Leaf", json.dumps(plan.diff))
        self.assertEqual(2, plan.summary["assets_moved"])
        # The editor loses Org One and keeps Branch only: Leaf, Root and Org One leave every response.
        self.org1.authorized_users.remove(self.editor)
        self.branch.authorized_users.add(self.editor)
        client = self.api(self.editor)
        for url in (f"{PLANS}{plan.id}/", f"{PLANS}{plan.id}/export.csv/", f"{PLANS}{plan.id}/export.csv/?format=json"):
            text = client.get(url).content.decode()
            for hidden in ("AH Leaf", "AH Root", "AH Org One"):
                self.assertNotIn(hidden, text, url)
        detail = client.get(f"{PLANS}{plan.id}/").json()
        # Branch's move names Org One (now hidden), so it is left out with Leaf's: nothing moved that they can see.
        self.assertEqual((0, True), (detail["summary"]["assets_moved"], detail["diff"]["touches_hidden_assets"]))
        self.assertEqual([], detail["diff"]["parent_links_removed"])
        page = self.client
        page.force_login(self.editor)
        content = page.get(reverse("pro_hierarchy_plan", args=[plan.id])).content.decode()
        for hidden in ("AH Leaf", "AH Root", "AH Org One"):
            self.assertNotIn(hidden, content)


class PlanRedactionTest(PlanMixin, DojoTestCase):

    """What concerns an asset the viewer cannot see is left out of a plan, never blanked, and nothing counts it."""

    def hide_from_editor(self, product):
        key = "product.get_authorized_products"
        original = query_filters.get_auth_filter(key)

        def restricted(permission, user=None, _original=original):
            rows = _original(permission, user=user)
            acting = user if user is not None else get_current_user()
            return rows.exclude(id=product.id) if acting is not None and acting.pk == self.editor.pk else rows

        query_filters.register_auth_filter(key, restricted, override=True)
        self.addCleanup(query_filters.register_auth_filter, key, original, override=True)

    def test_entries_on_hidden_assets_are_left_out_and_not_counted(self):
        from dojo.pro.hierarchy import suggestions  # noqa: PLC0415 -- the phase-4 caller of the redaction

        ops = [{"op": "set_fields", "asset": self.leaf.id, "fields": {"user_records": 2}},
               {"op": "set_parent", "asset": self.leaf.id, "parent": self.other.id},  # refused: cross organization
               {"op": "set_fields", "asset": self.spare.id, "fields": {"user_records": 1}}]
        note = {"op": "set_fields", "code": "note", "field": "asset", "op_index": None, "asset_id": self.leaf.id,
                "asset_name": "AH Leaf", "message": "AH Leaf is noted."}
        plan = plans.create_plan(self.editor, "redaction", ops, notes=[note])
        self.assertEqual((3, 1, 1, 2), tuple(plan.summary[k] for k in ("ops", "errors", "warnings", "fields_changed")))
        self.hide_from_editor(self.leaf)
        client = self.api(self.editor)
        detail = client.get(f"{PLANS}{plan.id}/").json()
        self.assertEqual([plan.ops[2]], detail["ops"])  # the third operation is the first they see
        diff = detail["diff"]
        self.assertEqual(([(0, self.spare.id)], [(0, self.spare.id, "user_records")], [], [], True),
                         ([(o["index"], o["asset_id"]) for o in diff["ops"]],
                          [(c["op_index"], c["asset_id"], c["field"]) for c in diff["changes"]],
                          diff["errors"], diff["warnings"], diff["touches_hidden_assets"]))
        shown = {"ops": 1, "errors": 0, "warnings": 0, "fields_changed": 1, "ops_with_changes": 1}
        self.assertEqual(shown, {k: detail["summary"][k] for k in shown})
        text = json.dumps(detail)
        for hidden in ("AH Leaf", f'"asset_id": {self.leaf.id}', f'"id": {self.leaf.id}', '"op_index": 1',
                       '"op_index": 2', '"index": 1', '"index": 2'):  # no entry, and no number that counts one
            self.assertNotIn(hidden, text)
        listed = next(p for p in client.get(PLANS).json()["results"] if p["id"] == plan.id)
        self.assertEqual(shown, {k: listed["summary"][k] for k in shown})
        csv_text = client.get(f"{PLANS}{plan.id}/export.csv/?format=json").content.decode()
        self.assertEqual([("field", 0, self.spare.id)],
                         [(r["kind"], r["op_index"], r["asset_id"]) for r in json.loads(csv_text)])
        self.assertNotIn("AH Leaf", client.get(f"{PLANS}{plan.id}/export.csv/").content.decode())
        self.assertEqual(shown, {k: suggestions.plan_ref(plan, self.editor)["summary"][k] for k in shown})
        page = self.client
        page.force_login(self.editor)
        content = page.get(reverse("pro_hierarchy_plan", args=[plan.id])).content.decode()
        self.assertNotIn("AH Leaf", content)
        self.assertIn("data-plan-hidden-assets", content)  # said once, with no count
        # The superuser sees the whole plan.
        self.assertEqual(3, self.api(self.admin).get(f"{PLANS}{plan.id}/").json()["summary"]["ops"])
        # Rebuilding takes the operations the editor sees, numbered as they see them: leaving out their 0 (stored 2)
        # leaves nothing, the two operations on Leaf included.
        response = self.post(self.editor, plan, "rebuild", {"exclude_ops": [0]})
        self.assertEqual(201, response.status_code, response.content)
        self.assertEqual([], ChangePlan.objects.get(id=response.json()["id"]).ops)

    def test_recalculation_figures_count_only_visible_assets(self):
        SLA_Configuration.objects.create(name="AH Redaction SLA", description="d")
        plan = self.make(self.editor, [
            {"op": "set_fields", "asset": self.leaf.id, "fields": {
                "business_criticality": "high", "sla_configuration": {"match": {"name": "AH Redaction SLA"}}}},
            {"op": "set_fields", "asset": self.spare.id, "fields": {"user_records": 3}},
            {"op": "set_organization", "asset": self.spare.id, "organization": self.org2.id}])  # recalculates both
        stored = plan.diff["recalculation"]
        self.assertEqual((2, 1), (stored["assets_reprioritized"], stored["sla_recalculated"]))
        self.hide_from_editor(self.leaf)
        recalculation = self.api(self.editor).get(f"{PLANS}{plan.id}/").json()["diff"]["recalculation"]
        self.assertEqual((1, 0), (recalculation["assets_reprioritized"], recalculation["sla_recalculated"]))
        self.assertEqual(set(), {"assets_reprioritized_assets", "sla_recalculated_assets"} & set(recalculation))
        page = self.client
        page.force_login(self.editor)
        content = page.get(reverse("pro_hierarchy_plan", args=[plan.id])).content.decode()
        figures = re.findall(r"<dt>(Reprioritized|SLA Recalculated)</dt><dd[^>]*>([^<]*)</dd>", content)
        self.assertEqual([("Reprioritized", "1"), ("SLA Recalculated", "0")], figures)
        # A plan stored before the assets behind the figures were kept: no figure for anyone but superusers.
        for key in ("assets_reprioritized_assets", "sla_recalculated_assets"):
            plan.diff["recalculation"].pop(key)
        plan.save(update_fields=["diff"])
        recalculation = self.api(self.editor).get(f"{PLANS}{plan.id}/").json()["diff"]["recalculation"]
        self.assertEqual((None, None), (recalculation["assets_reprioritized"], recalculation["sla_recalculated"]))
        content = page.get(reverse("pro_hierarchy_plan", args=[plan.id])).content.decode()
        self.assertEqual([("Reprioritized", "—"), ("SLA Recalculated", "—")],
                         re.findall(r"<dt>(Reprioritized|SLA Recalculated)</dt><dd[^>]*>([^<]*)</dd>", content))
        admin = self.api(self.admin).get(f"{PLANS}{plan.id}/").json()["diff"]["recalculation"]
        self.assertEqual((2, 1), (admin["assets_reprioritized"], admin["sla_recalculated"]))

    def test_apply_refusals_never_name_what_the_applier_cannot_see(self):
        hidden_id = str(self.leaf.id)
        # A fresh dry run refuses the operation on Leaf ('<id>' not found): the refusal says only that.
        fresh = self.make(self.editor, [{"op": "set_fields", "asset": self.spare.id, "fields": {"user_records": 1}},
                                        {"op": "set_fields", "asset": self.leaf.id, "fields": {"user_records": 2}}])
        # The stored diff has an error on Leaf (cross organization).
        stored = self.make(self.editor, [{"op": "set_parent", "asset": self.leaf.id, "parent": self.other.id}])
        # Spare is recalculating: a locked warning; the plan also changes Leaf.
        SLA_Configuration.objects.create(name="AH Locked SLA", description="d")
        locked = self.make(self.editor, [
            {"op": "set_fields", "asset": self.leaf.id, "fields": {"user_records": 4}},
            {"op": "set_fields", "asset": self.spare.id, "fields": {"sla_configuration": {"match": {
                "name": "AH Locked SLA"}}}}])
        # Spare is recalculating, and the plan's only mention of Leaf is a note: its fresh dry run is clean, so the
        # refusal is the locked one.
        noted = plans.create_plan(self.editor, "noted", [{"op": "set_fields", "asset": self.spare.id, "fields": {
            "sla_configuration": {"match": {"name": "AH Locked SLA"}}}}], notes=[{
                "op": "set_fields", "code": "note", "field": "asset", "op_index": None, "asset_id": self.leaf.id,
                "asset_name": "AH Leaf", "message": "Noted."}])
        Product.objects.filter(id=self.spare.id).update(async_updating=True)
        self.hide_from_editor(self.leaf)
        for plan in (fresh, stored, locked, noted):
            response, dispatched = self.apply(self.editor, plan)
            with self.subTest(plan=plan.ops):
                self.assertEqual((400, {"detail": plans.hidden_refusal_message(), "code": "hidden_assets"}, []),
                                 (response.status_code, response.json(), dispatched))
                self.assertNotIn(hidden_id, response.content.decode())
        # Without anything hidden, the locked refusal lists its operation as the viewer numbers it.
        visible = self.make(self.editor, [{"op": "set_fields", "asset": self.spare.id, "fields": {
            "sla_configuration": {"match": {"name": "AH Locked SLA"}}}}])
        response, _dispatched = self.apply(self.editor, visible)
        self.assertEqual((409, [(0, self.spare.id)]),
                         (response.status_code, [(e["op_index"], e["asset_id"]) for e in response.json()["locked"]]))

    def test_undo_notes_name_nothing_the_viewer_cannot_see(self):
        # Moving Contained to Org Two cuts Root contains Contained: undo cannot restore that link and notes it.
        plan = self.apply_now(self.editor, self.make(self.editor, [
            {"op": "set_organization", "asset": self.contained.id, "organization": self.org2.id}]))
        undo = self.post(self.editor, plan, "undo").json()
        note = next(w for w in undo["diff"]["warnings"] if w["code"] == "link_not_restored")
        self.assertEqual((self.contained.id, self.root.id, "AH Root", "contains",
                          "This contains link is not restored: only connectors and suggestions create it."),
                         (note["asset_id"], note["source_id"], note["source_name"], note["relationship"],
                          note["message"]))
        # Once Root is hidden from the editor, neither the undo they build nor the one they read names it.
        self.hide_from_editor(self.root)
        for body in (self.api(self.editor).get(f"{PLANS}{undo['id']}/").json(),
                     self.post(self.editor, plan, "undo").json()):
            with self.subTest(undo=body["id"]):
                self.assertEqual([], [w for w in body["diff"]["warnings"] if w["code"] == "link_not_restored"])
                self.assertNotIn("AH Root", json.dumps(body))
                self.assertNotIn(f'"source_id": {self.root.id}', json.dumps(body))
        # A note stored before notes carried the source's id is left out for everyone but superusers.
        legacy = ChangePlan.objects.get(id=undo["id"])
        legacy.diff["warnings"] = [{k: v for k, v in w.items() if k not in {"source_id", "source_name"}}
                                   for w in legacy.diff["warnings"]]
        legacy.save(update_fields=["diff"])
        # Partial sees Org One and Org Two (Contained, the note's asset, now in Org Two) and Root: only the missing
        # source id leaves the note out.
        self.org1.authorized_users.add(self.partial)
        self.org2.authorized_users.add(self.partial)
        legacy.created_by = self.partial
        legacy.save(update_fields=["created_by"])
        warnings = self.api(self.partial).get(f"{PLANS}{legacy.id}/").json()["diff"]["warnings"]
        self.assertEqual([], [w for w in warnings if w["code"] == "link_not_restored"])

    def test_organization_kept_notes_follow_organization_visibility(self):
        plan = self.apply_now(self.admin, self.make(self.admin, [
            {"op": "create_organization", "name": "AH Kept Org"},
            {"op": "set_fields", "asset": self.spare.id, "fields": {"user_records": 9}}]))
        undo = plans.undo(plan, self.admin)
        kept = Product_Type.objects.get(name="AH Kept Org")
        note = next(w for w in undo.diff["warnings"] if w["code"] == "organization_kept")
        self.assertEqual((kept.id, "AH Kept Org", "This organization, which the plan created, is left in place."),
                         (note["organization_id"], note["organization_name"], note["message"]))
        ChangePlan.objects.filter(id=undo.id).update(created_by=self.editor)  # the editor reads it as its author
        body = self.api(self.editor).get(f"{PLANS}{undo.id}/").json()
        self.assertEqual([], [w for w in body["diff"]["warnings"] if w["code"] == "organization_kept"])
        self.assertNotIn("AH Kept Org", json.dumps(body))
        kept.authorized_users.add(self.editor)
        body = self.api(self.editor).get(f"{PLANS}{undo.id}/").json()
        self.assertEqual(["organization_kept"], [w["code"] for w in body["diff"]["warnings"]])


class PlanReadTest(PinnedRulesListenerMixin, PlanMixin, DojoTestCase):

    def test_list_shape_pagination_and_status_filter(self):
        for i in range(3):
            self.make(self.editor, [], name=f"p{i}")
        discarded = self.make(self.editor, [], name="gone")
        self.post(self.editor, discarded, "discard")
        response = self.api(self.editor).get(PLANS, {"limit": 2, "offset": 1})
        body = response.json()
        self.assertEqual((4, ["p2", "p1"]), (body["count"], [p["name"] for p in body["results"]]))
        self.assertEqual({"count", "next", "previous", "results"}, set(body))
        self.assertEqual(LIST_KEYS, set(body["results"][0]))
        self.assertIsNone(body["results"][0]["suggestion"])
        self.assertEqual(["gone"], [p["name"] for p in self.api(self.editor).get(PLANS, {"status": "discarded"})
                                    .json()["results"]])
        self.assertEqual(400, self.api(self.editor).get(PLANS, {"status": "nope"}).status_code)
        ChangePlan.objects.bulk_create([ChangePlan(name=f"bulk{i}", created_by=self.editor) for i in range(250)])
        self.assertEqual(250, len(self.api(self.editor).get(PLANS, {"limit": 1000}).json()["results"]))
        detail = self.api(self.editor).get(f"{PLANS}{discarded.id}/").json()
        self.assertEqual(LIST_KEYS | {"ops", "diff", "result"}, set(detail))

    def test_list_query_count_is_constant(self):
        self.make(self.editor, [], name="first")
        client = self.api(self.editor)
        with CaptureQueriesContext(connection) as one:
            self.assertEqual(200, client.get(PLANS).status_code)
        for i in range(12):
            self.make(self.editor if i % 2 else self.admin, [], name=f"more{i}")
        ChangePlan.objects.filter(created_by=self.admin).update(applied_by=self.editor)
        with CaptureQueriesContext(connection) as many:
            self.assertEqual(13, client.get(PLANS).json()["count"])
        self.assertEqual(len(one.captured_queries), len(many.captured_queries))
        # A superuser's list shows the stored summaries and never reads a diff (everyone else's are counted from it).
        with CaptureQueriesContext(connection) as admin:
            self.assertEqual(200, self.api(self.admin).get(PLANS).status_code)
        self.assertFalse(any("pro_hierarchy_changeplan" in q["sql"] and '"diff"' in q["sql"]
                             for q in admin.captured_queries))

    def test_reads_write_nothing(self):
        plan = self.make(self.editor, [{"op": "set_parent", "asset": self.spare.id, "parent": self.root.id}])
        client = self.api(self.editor)
        for url in (PLANS, f"{PLANS}{plan.id}/", f"{PLANS}{plan.id}/export.csv/", "/api/v2/hierarchy/assets.csv/"):
            with CaptureQueriesContext(connection) as ctx:
                response = client.get(url)
                self.assertEqual(200, response.status_code, url)
                text_of(response)  # a streamed body reads as it is sent
            self.assertEqual([], [q["sql"] for q in ctx.captured_queries if WRITES.search(q["sql"])], url)

    def test_reads_run_under_the_statement_timeout(self):
        plan = self.make(self.editor, [])

        def slow_plan_read(execute, sql, params, many, context):
            if sql.startswith("SELECT") and "pro_hierarchy_changeplan" in sql:
                context["cursor"].execute("SELECT pg_sleep(1)")
            return execute(sql, params, many, context)

        for url in (PLANS, f"{PLANS}{plan.id}/", f"{PLANS}{plan.id}/export.csv/"):
            with self.subTest(url=url), self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), \
                    self.assertNoLogs("django.request", level="WARNING"), connection.execute_wrapper(slow_plan_read):
                response = self.api(self.editor).get(url)
            self.assertEqual((503, "timeout"), (response.status_code, response.json().get("code")))
            self.assertEqual(200, self.api(self.editor).get(url).status_code)

    def test_schema_includes_the_routes(self):
        GENERATOR_STATS.reset()
        schema = spectacular_settings.DEFAULT_GENERATOR_CLASS().get_schema(request=None, public=True)
        self.assertEqual([], list(GENERATOR_STATS._error_cache))
        self.assertEqual([], [str(w) for w in GENERATOR_STATS._warn_cache])
        operations = {path: {method: op["operationId"] for method, op in item.items()}
                      for path, item in schema["paths"].items() if path.startswith("/api/v2/hierarchy/")
                      and not path.startswith(("/api/v2/hierarchy/suggestions/", "/api/v2/hierarchy/health/"))}
        self.assertEqual({
            "/api/v2/hierarchy/plans/": {"get": "hierarchy_plans_list", "post": "hierarchy_plans_create"},
            "/api/v2/hierarchy/plans/{id}/": {"get": "hierarchy_plans_retrieve"},
            "/api/v2/hierarchy/plans/{id}/apply/": {"post": "hierarchy_plans_apply_create"},
            "/api/v2/hierarchy/plans/{id}/discard/": {"post": "hierarchy_plans_discard_create"},
            "/api/v2/hierarchy/plans/{id}/rebuild/": {"post": "hierarchy_plans_rebuild_create"},
            "/api/v2/hierarchy/plans/{id}/undo/": {"post": "hierarchy_plans_undo_create"},
            "/api/v2/hierarchy/plans/{id}/export.csv/": {"get": "hierarchy_plans_export.csv_retrieve"},
            "/api/v2/hierarchy/assets.csv/": {"get": "hierarchy_assets.csv_retrieve"},
        }, operations)
        components = schema["components"]["schemas"]
        self.assertEqual(LIST_KEYS, set(components["PlanList"]["properties"]))
        self.assertEqual(LIST_KEYS | {"ops", "diff", "result"}, set(components["PlanDetail"]["properties"]))
        self.assertEqual(["draft", "applying", "applied", "failed", "stale", "discarded"],
                         components["PlanList"]["properties"]["status"]["enum"])
        self.assertEqual({"count", "next", "previous", "results"},
                         set(components["PaginatedPlanListList"]["properties"]))
        self.assertEqual({"name", "ops"}, set(components["PlanCreateRequest"]["required"]))
        self.assertEqual({"name", "file"}, set(components["PlanUploadRequest"]["required"]))
        self.assertEqual({"acknowledge_merge", "acknowledge_access"}, set(components["PlanApplyRequest"]["properties"]))
        self.assertEqual({"exclude_ops"}, set(components["PlanRebuildRequest"]["properties"]))
        for name in ("PlanRefused", "PlanStale", "PlanLocked", "ChangePlanApplyConflict", "BulkDryRun",
                     "BulkUpdateResponse"):
            self.assertIn(name, components)
        self.assertEqual(["detail", "drift"], components["PlanStale"]["required"])


class PlanCsvAndBulkTest(PlanMixin, DojoTestCase):

    def test_csv_roundtrip_escapes_formulas(self):
        Product.objects.filter(id=self.spare.id).update(name="=HYPERLINK(1)")
        client = self.api(self.editor)
        exported = text_of(client.get("/api/v2/hierarchy/assets.csv/"))
        rows = {row["asset_id"]: row for row in csv.DictReader(io.StringIO(exported))}
        self.assertEqual("'=HYPERLINK(1)", rows[str(self.spare.id)]["asset_name"])
        self.assertEqual((str(self.root.id), "AH Root"), (rows[str(self.branch.id)]["parent_id"],
                                                         rows[str(self.branch.id)]["parent_name"]))
        upload = io.BytesIO(exported.encode())
        upload.name = "assets.csv"
        response = client.post(PLANS, {"name": "unchanged", "file": upload}, format="multipart")
        self.assertEqual(201, response.status_code, response.content)
        self.assertEqual(("csv", [], []), (response.json()["source"], response.json()["ops"],
                                           response.json()["diff"]["errors"]))
        # One edited cell: only that change is kept.
        edited = exported.replace(f"{self.spare.id},'=HYPERLINK(1),AH Org One,,", f"{self.spare.id},'=HYPERLINK(1),AH Org One,{self.root.id},")
        upload = io.BytesIO(edited.encode())
        upload.name = "assets.csv"
        body = client.post(PLANS, {"name": "edited", "file": upload}, format="multipart").json()
        self.assertEqual([{"op": "set_parent", "asset": {"id": self.spare.id}, "parent": {"id": self.root.id}}],
                         body["ops"])

    def test_bulk_update_dry_run_returns_the_plan_diff_and_writes_nothing(self):
        before = self.state()
        response = self.bulk(self.editor, products=[self.branch.id, self.spare.id], prod_type=self.org2.id,
                             dry_run=True)
        self.assertEqual(200, response.status_code, response.content)
        body = response.json()
        self.assertEqual(set(plans.BULK_DRY_RUN_KEYS), set(body))
        self.assertEqual({("AH Branch", None), ("AH Leaf", "AH Branch"), ("AH Spare", None)},
                         {(c["asset_name"], c.get("via_asset_name")) for c in body["changes"]})
        self.assertEqual(before, self.state())
        self.assertEqual(0, ChangePlan.objects.count())
        # A refused asset is listed, not raised.
        body = self.bulk(self.partial, products=[self.branch.id], parent=self.spare.id, dry_run=True).json()
        self.assertEqual([("forbidden", "parent", FORBIDDEN)], [(e["code"], e["field"], e["message"])
                                                               for e in body["errors"]])

    def test_pages(self):
        plan = self.make(self.partial, [{"op": "set_parent", "asset": self.branch.id, "parent": 999999}])
        self.client.force_login(self.partial)
        response = self.client.get(reverse("pro_hierarchy_plans"))
        self.assertEqual(200, response.status_code)
        self.assertEqual([plan.id], [row["plan"].id for row in response.context["rows"]])
        self.assertEqual(200, self.client.get(reverse("pro_hierarchy_plan", args=[plan.id])).status_code)
        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.get(reverse("pro_hierarchy_plan", args=[plan.id])).status_code)
        self.assertEqual([], list(self.client.get(reverse("pro_hierarchy_plans")).context["rows"]))
        self.assertEqual(405, self.client.post(reverse("pro_hierarchy_plans")).status_code)


WALK = "WITH RECURSIVE e(parent, child)"  # queries.parent_edges, the dry run's hierarchy reads


def slow(marker, *, after=0):
    """An execute_wrapper that sleeps past a 100 ms statement timeout on the statements containing ``marker``."""
    seen = []

    def wrapper(execute, sql, params, many, context):
        if marker in sql:
            seen.append(sql)
            if len(seen) > after:
                context["cursor"].execute("SELECT pg_sleep(1)")
        return execute(sql, params, many, context)
    return wrapper


class PlanBoundsTest(PinnedRulesListenerMixin, PlanMixin, DojoTestCase):

    def test_detail_redacts_stored_ops(self):
        plan = self.make(self.editor, [
            {"op": "set_parent", "asset": self.leaf.id, "parent": {"match": {"name": "AH Root"}}},
            {"op": "set_organization", "asset": self.branch.id, "organization": self.org1.id},
            {"op": "set_fields", "asset": {"match": {"name": "AH Missing"}}, "fields": {"user_records": 1}}])
        self.assertEqual({"id": self.root.id}, plan.ops[0]["parent"])  # stored resolved
        # The editor loses Org One and keeps Branch: Leaf, Root and Org One leave the operations too.
        self.org1.authorized_users.remove(self.editor)
        self.branch.authorized_users.add(self.editor)
        ops = self.api(self.editor).get(f"{PLANS}{plan.id}/").json()["ops"]
        # The first two resolved to Leaf/Root and to Org One, now hidden: left out. The third never resolved
        # ("AH Missing"): shown blank, as a hidden name would be.
        self.assertEqual([{"op": "set_fields", "asset": {"match": {"name": ""}}, "fields": {"user_records": 1}}], ops)
        self.assertEqual(plan.ops, self.api(self.admin).get(f"{PLANS}{plan.id}/").json()["ops"])
        # The CSV upload response too: a hidden id typed in the file is not echoed.
        response = self.api(self.partial).post(PLANS, {"name": "csv", "file": upload(
            f"asset_id,parent_id\n{self.other.id},{self.spare.id}\n")}, format="multipart")
        self.assertEqual(201, response.status_code, response.content)
        self.assertEqual([{"op": "set_parent", "asset": {"id": None}, "parent": self.spare.id}],
                         response.json()["ops"])

    def test_dry_run_reads_are_capped(self):
        with patch("dojo.pro.hierarchy.plans.MAX_PLAN_ROWS", 2):
            body = self.create(self.editor, [{"op": "set_organization", "asset": self.root.id,
                                              "organization": self.org2.id},
                                             {"op": "set_parent", "asset": self.spare.id, "parent": self.root.id}]).json()
        message = ("This plan reads more than 2 rows (what it names, the parent chains it checks, the subtrees its moves "
                   "take along and their links). Split it into smaller plans.")
        self.assertEqual([(0, "too_large", "asset", message), (1, "too_large", "asset", message)], self.errors(body))
        # The background check under the locks has the same cap: a plan that fits at its dry run but not any more fails.
        plan = self.make(self.editor, [{"op": "set_parent", "asset": self.spare.id, "parent": self.branch.id}])
        response, dispatched = self.apply(self.editor, plan)
        self.assertEqual(202, response.status_code)
        before = self.state()
        with patch("dojo.pro.hierarchy.plans.MAX_PLAN_ROWS", 0):
            self.run_dispatched(dispatched)
        plan.refresh_from_db()
        self.assertEqual(("failed", ["too_large"]), (plan.status, [e["code"] for e in plan.result["errors"]]))
        self.assertEqual(before, self.state())

    def test_every_read_is_charged_to_the_budget(self):
        many = [Product.objects.create(name=f"AH Many {i:02d}", prod_type=self.org1, description="m") for i in range(20)]
        ops = [{"op": "set_fields", "asset": p.id, "fields": {"user_records": 1, "tags_add": ["x"]}} for p in many]
        ops += [{"op": "set_organization", "asset": self.branch.id, "organization": self.org2.id},
                {"op": "set_parent", "asset": self.spare.id, "parent": self.root.id},
                {"op": "set_fields", "asset": self.leaf.id, "fields": {
                    "technical_contact": {"match": {"username": "ah-owner"}}, "sla_configuration": {"id": 1}}}]
        full = plans.DryRun(self.editor)
        self.assertEqual([], full.run(ops)["errors"])
        needed = full.rows_read
        walked = set()
        for budget in range(needed + 2):
            run = plans.DryRun(self.editor)
            reads = []

            def record(execute, sql, params, many, context, run=run, reads=reads, budget=budget):
                left = budget - run.rows_read + 1
                result = execute(sql, params, many, context)
                if sql.lstrip().upper().startswith(("SELECT", "WITH")):
                    reads.append((max(context["cursor"].rowcount, 0), left, sql))
                return result

            with patch("dojo.pro.hierarchy.plans.MAX_PLAN_ROWS", budget), connection.execute_wrapper(record):
                diff = run.run(ops)
            with self.subTest(budget=budget):
                # No read returns more than what is left of the budget plus one, and the whole run stays within it.
                self.assertEqual([], [(n, left, sql[:120]) for n, left, sql in reads if n > max(left, 0)])
                self.assertLessEqual(sum(n for n, _left, _sql in reads), budget + 1)
                codes = {e["code"] for e in diff["errors"]}
                self.assertEqual({"too_large"} if budget < needed else set(), codes)
                walked |= {budget for _n, _left, sql in reads if WALK in sql}
        self.assertTrue(walked)  # some budgets reach the hierarchy walks, which are capped the same way
        # A plan whose references alone pass the budget: every operation is too_large, and nothing is written.
        before = self.state()
        with patch("dojo.pro.hierarchy.plans.MAX_PLAN_ROWS", 10):
            body = self.create(self.editor, ops).json()
        self.assertEqual(["too_large"] * len(ops), [e["code"] for e in body["diff"]["errors"]])
        self.assertEqual(before, self.state())

    def test_set_fields_accepts_exactly_pros_set_fields_without_asset_type(self):
        # Pro's PlanCreateRequest.ops: "set_fields {asset, fields} where fields holds any of business_criticality,
        # user_records, revenue, external_audience, internet_accessible, prioritization_engine, sla_configuration,
        # asset_type (code), lifecycle (...), technical_contact, team_manager, product_manager, tags_add, tags_remove."
        pro = {"business_criticality", "user_records", "revenue", "external_audience", "internet_accessible",
               "prioritization_engine", "sla_configuration", "asset_type", "lifecycle", "technical_contact",
               "team_manager", "product_manager", "tags_add", "tags_remove"}
        self.assertEqual(pro - {"asset_type"}, set(plans.FIELDS))
        body = self.create(self.admin, [{"op": "set_fields", "asset": self.spare.id, "fields": {name: None}}
                                        for name in ("asset_type", "name", "description", "prod_type")]).json()
        self.assertEqual([(0, "unsupported"), (1, "invalid"), (2, "invalid"), (3, "invalid")],
                         [(e["op_index"], e["code"]) for e in body["diff"]["errors"]])

    def test_dry_runs_run_under_the_statement_timeout(self):
        timeout = {"detail": ("The hierarchy read took too long and was stopped. Ask for fewer levels or nodes, or "
                              "narrow it to fewer assets."), "code": "timeout"}
        ops = [{"op": "set_parent", "asset": self.spare.id, "parent": self.branch.id}]
        draft = self.make(self.editor, ops)
        with self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), connection.execute_wrapper(slow(WALK)), \
                self.assertNoLogs("django.request", level="WARNING"):
            for name, response in (
                    ("create", self.create(self.editor, ops)),
                    ("bulk dry run", self.bulk(self.editor, products=[self.spare.id], parent=self.branch.id,
                                               dry_run=True)),
                    ("apply", self.apply(self.editor, draft)[0]),
                    ("rebuild", self.post(self.editor, draft, "rebuild"))):
                with self.subTest(name):
                    self.assertEqual((503, timeout), (response.status_code, response.json()))
        draft.refresh_from_db()
        self.assertEqual(("draft", 1), (draft.status, ChangePlan.objects.count()))
        # Under the locks, the background check runs out of time: the plan fails and nothing is written.
        response, dispatched = self.apply(self.editor, draft)
        self.assertEqual(202, response.status_code)
        before = self.state()
        with self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), connection.execute_wrapper(slow(WALK)):
            self.run_dispatched(dispatched)
        draft.refresh_from_db()
        stopped = ("Checking or writing the plan took too long and was stopped, so nothing was changed. Split it into "
                   "smaller plans.")
        self.assertEqual(("failed", stopped), (draft.status, draft.result.get("error")))
        self.assertEqual(before, self.state())

    def test_csv_upload_bounds(self):
        with patch("dojo.pro.hierarchy.plans.MAX_CSV_BYTES", 40):
            response = self.api(self.editor).post(PLANS, {"name": "big", "file": upload(
                "asset_id,business_criticality\n" + f"{self.spare.id},high\n" * 3)}, format="multipart")
        self.assertEqual(400, response.status_code)
        self.assertEqual({"file": ["The file is larger than 40 bytes. Split it into several files."]},
                         {k: v for k, v in response.json().items() if k != "message"})
        self.assertIn("message", response.json())

        class Unread:
            size = plans.MAX_CSV_BYTES + 1

            def read(self, *args):
                msg = "the upload was read"
                raise AssertionError(msg)

        class Understated:
            size = 1

            def read(self, n=-1):
                return b"x" * n

        for fake in (Unread(), Understated()):
            with self.subTest(type(fake).__name__), self.assertRaises(plans.CsvRejectedError):
                plans.read_upload(fake)
        with patch("dojo.pro.hierarchy.plans.MAX_CSV_CELL", 10):
            response = self.api(self.editor).post(PLANS, {"name": "long", "file": upload(
                f"asset_id,asset_name\n{self.spare.id},abcdefghijk\n")}, format="multipart")
        self.assertEqual((400, ["Row 2: asset_name: longer than 10 characters."]),
                         (response.status_code, response.json().get("file")))
        self.assertEqual(0, ChangePlan.objects.count())

    def test_unexpected_error_fails_the_plan_without_leaking(self):
        plan = self.make(self.editor, [{"op": "set_parent", "asset": self.spare.id, "parent": self.root.id}])
        response, dispatched = self.apply(self.editor, plan)
        self.assertEqual(202, response.status_code)
        before = self.state()

        def explode(sender, instance, **kwargs):
            msg = "internal detail 42"
            raise RuntimeError(msg)

        post_save.connect(explode, sender=AssetLink, dispatch_uid="ah3-explode")
        self.addCleanup(post_save.disconnect, sender=AssetLink, dispatch_uid="ah3-explode")
        # contextlib.suppress: the fix never lets the error out; without it the outcome is still asserted below.
        with patch.object(plans.logger, "exception") as logged, contextlib.suppress(RuntimeError):
            self.run_dispatched(dispatched)
        plan.refresh_from_db()
        self.assertEqual(("failed", plans.unexpected_message()), (plan.status, plan.result.get("error")))
        self.assertNotIn("internal detail 42", json.dumps(plan.result))
        logged.assert_called_once_with("Change plan %s: the apply failed", plan.id)  # the detail goes to the log
        self.assertEqual(before, self.state())

    def test_dispatch_failure_fails_the_plan(self):
        plan = self.make(self.editor, [{"op": "set_parent", "asset": self.spare.id, "parent": self.root.id}])
        with patch("dojo.pro.hierarchy.plans.dojo_dispatch_task", side_effect=RuntimeError("broker down")), \
                patch.object(plans.logger, "exception") as logged, self.captureOnCommitCallbacks(execute=True):
            response = self.post(self.editor, plan, "apply")
        self.assertEqual(202, response.status_code)
        plan.refresh_from_db()
        self.assertEqual("failed", plan.status)
        logged.assert_called_once_with("Change plan %s: the apply could not be queued", plan.id)
        self.assertEqual("The plan could not be queued for applying, so nothing was changed. Rebuild it to try again.",
                         plan.result["error"])
        self.assertNotIn("broker", json.dumps(plan.result))

    def test_a_retried_task_never_applies_twice(self):
        plan = self.make(self.editor, [{"op": "set_parent", "asset": self.spare.id, "parent": self.root.id}])
        _response, dispatched = self.apply(self.editor, plan)
        self.run_dispatched(dispatched)
        plan.refresh_from_db()
        applied = (plan.status, plan.result, plan.applied_at)
        events = AssetLink.pgh_event_model.objects.count()
        self.run_dispatched(dispatched)  # the broker delivers the task again
        plan.refresh_from_db()
        self.assertEqual(("applied", events), (applied[0], AssetLink.pgh_event_model.objects.count()))
        self.assertEqual(applied, (plan.status, plan.result, plan.applied_at))

    def test_stalled_applying_plans_are_failed_by_the_sweep(self):
        self.assertIn("dojo.pro.hierarchy.tasks.fail_stalled_change_plans",
                      {entry["task"] for entry in settings.CELERY_BEAT_SCHEDULE.values()})
        old = self.make(self.editor, [{"op": "set_parent", "asset": self.spare.id, "parent": self.root.id}])
        new = self.make(self.editor, [{"op": "set_parent", "asset": self.contained.id, "parent": self.root.id}])
        now = timezone.now()
        ChangePlan.objects.filter(id=old.id).update(status="applying", apply_started_at=now - timedelta(minutes=31))
        ChangePlan.objects.filter(id=new.id).update(status="applying", apply_started_at=now - timedelta(minutes=5))
        self.assertEqual(1, tasks.fail_stalled_change_plans())
        old.refresh_from_db()
        new.refresh_from_db()
        self.assertEqual(("failed", "applying"), (old.status, new.status))
        self.assertEqual("The plan stopped applying (its background write did not finish), so nothing was changed. "
                         "Rebuild it to try again.", old.result["error"])
        # The queued task that starts after the sweep leaves the failed plan as it is.
        plans.execute(old.id, self.editor.id)
        old.refresh_from_db()
        self.assertEqual(("failed", None), (old.status, self.parent_of(self.spare)))

    def test_assets_csv_streams_in_keyset_chunks(self):
        visible = Product.objects.filter(prod_type__in=[self.org1, self.org2]).count()
        with patch("dojo.pro.hierarchy.plans.CSV_CHUNK", 2), CaptureQueriesContext(connection) as ctx:
            response = self.api(self.editor).get("/api/v2/hierarchy/assets.csv/")
            self.assertTrue(response.streaming)
            text = text_of(response)
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(visible, len(rows))
        chunks = [q["sql"] for q in ctx.captured_queries
                  if 'FROM "dojo_product"' in q["sql"] and '"dojo_product"."id" >' in q["sql"]]
        self.assertEqual(-(-visible // 2) + 1, len(chunks))
        self.assertTrue(all(sql.endswith("LIMIT 2") for sql in chunks), chunks)
        with patch("dojo.pro.hierarchy.plans.CSV_CHUNK", 2):
            as_json = json.loads(text_of(self.api(self.editor).get("/api/v2/hierarchy/assets.csv/?format=json")))
        self.assertEqual([int(r["asset_id"]) for r in rows], [r["asset_id"] for r in as_json])

    def test_assets_csv_truncates_when_a_chunk_runs_out_of_time(self):
        with patch("dojo.pro.hierarchy.plans.CSV_CHUNK", 2), self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), \
                connection.execute_wrapper(slow('"dojo_product"."id" >', after=1)):
            response = self.api(self.editor).get("/api/v2/hierarchy/assets.csv/")
            text = text_of(response)
        self.assertEqual(200, response.status_code)
        lines = text.strip().splitlines()
        self.assertEqual(4, len(lines), lines)  # header, the first chunk's two assets, then the marker
        self.assertTrue(lines[-1].startswith('"# The read took too long and was stopped'), lines[-1])


class PlanDryRunBoundsTest(PinnedRulesListenerMixin, PlanMixin, DojoTestCase):

    """The dry run's statement count and wall time: set-based permission reads, a query cap and a deadline."""

    def view_only(self, user):
        """``user`` keeps every view result and gets an edit / add query that runs and returns nothing."""
        for key in ("product.get_authorized_products", "product_type.get_authorized_product_types"):
            original = query_filters.get_auth_filter(key)

            def restricted(permission, user=None, _original=original, _key=key, _pk=user.pk):
                acting = user if user is not None else get_current_user()
                model = Product if _key.startswith("product.") else Product_Type
                if acting is not None and acting.pk == _pk and permission_to_action(permission) != Action.View:
                    return model.objects.filter(pk__lt=0)  # a real statement that finds nothing
                return _original(permission, user=user) if _key.startswith("product.") else _original(permission)

            query_filters.register_auth_filter(key, restricted, override=True)
            self.addCleanup(query_filters.register_auth_filter, key, original, override=True)

    def plan_ops(self, assets):
        ops = []
        for i, asset in enumerate(assets):
            kind = i % 3
            if kind == 0:
                ops.append({"op": "set_fields", "asset": asset.id, "fields": {"user_records": i}})
            elif kind == 1:
                ops.append({"op": "set_parent", "asset": asset.id, "parent": self.root.id})
            else:
                ops.append({"op": "set_organization", "asset": asset.id, "organization": self.org2.id})
        return ops

    def statements(self, user, ops):
        with CaptureQueriesContext(connection) as ctx:
            diff = plans.DryRun(user).run(ops)
        return len(ctx.captured_queries), diff

    def test_permission_reads_are_set_based(self):
        self.view_only(self.reader)
        assets = [Product.objects.create(name=f"AH Bulk {i:03d}", prod_type=self.org1, description="b")
                  for i in range(90)]
        counts = {}
        for n in (15, 90):
            for user in (self.reader, self.editor):
                count, diff = self.statements(user, self.plan_ops(assets[:n]))
                counts[n, user.username] = count
                codes = {e["code"] for e in diff["errors"]}
                # The reader may not edit the assets (forbidden) and cannot see Organization Two (not_found).
                self.assertEqual({"forbidden", "not_found"} if user == self.reader else set(), codes,
                                 (n, user.username))
        # The statements do not grow with the operations (all within one LOAD_CHUNK).
        self.assertEqual(counts[15, "ah-reader"], counts[90, "ah-reader"], counts)
        self.assertEqual(counts[15, "ah-editor"], counts[90, "ah-editor"], counts)
        # Past LOAD_CHUNK they grow with the chunks only: 90 assets in chunks of 30 against chunks of 90.
        with patch("dojo.pro.hierarchy.plans.LOAD_CHUNK", 30):
            chunked, _diff = self.statements(self.editor, self.plan_ops(assets))
        self.assertLess(chunked, counts[90, "ah-editor"] + 3 * 8, counts)

    def test_query_cap(self):
        before = self.state()
        with patch("dojo.pro.hierarchy.plans.MAX_DRY_RUN_QUERIES", 3):
            body = self.create(self.editor, [{"op": "set_parent", "asset": self.spare.id, "parent": self.root.id},
                                             {"op": "set_fields", "asset": self.leaf.id,
                                              "fields": {"user_records": 2}}]).json()
        message = "This plan needs more than 3 database queries to check. Split it into smaller plans."
        self.assertEqual([(0, "too_large", "asset", message), (1, "too_large", "asset", message)], self.errors(body))
        self.assertEqual(before, self.state())

    def test_deadline_stops_the_dry_run_and_writes_nothing(self):
        def slow(execute, sql, params, many, context):
            if "dojo_product" in sql:
                time.sleep(0.2)
            return execute(sql, params, many, context)

        ops = [{"op": "set_parent", "asset": self.spare.id, "parent": self.branch.id}]
        draft = self.make(self.editor, ops)
        timeout = {"detail": ("The hierarchy read took too long and was stopped. Ask for fewer levels or nodes, or "
                              "narrow it to fewer assets."), "code": "timeout"}
        with self.settings(PRO_HIERARCHY_DRY_RUN_DEADLINE_S=0.5), connection.execute_wrapper(slow), \
                self.assertNoLogs("django.request", level="WARNING"):
            response = self.create(self.editor, ops)
        self.assertEqual((503, timeout), (response.status_code, response.json()))
        self.assertEqual(1, ChangePlan.objects.count())
        # The background check under the locks has the same deadline: the plan fails and nothing is written.
        response, dispatched = self.apply(self.editor, draft)
        self.assertEqual(202, response.status_code)
        before = self.state()
        with self.settings(PRO_HIERARCHY_DRY_RUN_DEADLINE_S=0.5), connection.execute_wrapper(slow):
            self.run_dispatched(dispatched)
        draft.refresh_from_db()
        self.assertEqual("failed", draft.status)
        self.assertEqual("Checking or writing the plan took too long and was stopped, so nothing was changed. Split it "
                         "into smaller plans.", draft.result.get("error"))
        self.assertEqual(before, self.state())

    def test_no_statement_outlives_the_deadline(self):
        assets = [Product.objects.create(name=f"AH Clock {i}", prod_type=self.org1, description="c") for i in range(3)]
        run = plans.DryRun(self.editor)
        seen = []

        def probe(execute, sql, params, many, context):
            if sql.startswith("SET LOCAL statement_timeout"):  # the run hands the hierarchy timeout back at its end
                return execute(sql, params, many, context)
            time.sleep(0.05)  # the clock runs down while the dry run works
            started = time.monotonic()
            result = execute(sql, params, many, context)
            raw = context["cursor"].cursor
            raw.execute("SELECT setting::int FROM pg_settings WHERE name = 'statement_timeout'")
            seen.append((raw.fetchone()[0], int((run.deadline - started) * 1000)))
            return result

        with self.settings(PRO_HIERARCHY_DRY_RUN_DEADLINE_S=0.6), contextlib.suppress(queries.ReadTimeoutError), \
                queries.statement_timeout(), connection.execute_wrapper(probe):
            run.run(self.plan_ops(assets) * 4)
        self.assertGreater(len(seen), 3, seen)
        self.assertEqual([], [(timeout, left) for timeout, left in seen if timeout > left], seen)
        # Never below one step: a timeout of a few milliseconds would also cancel Django's savepoint rollback.
        self.assertEqual([], [timeout for timeout, _left in seen if timeout < plans.DEADLINE_STEP_MS], seen)
        self.assertGreater(len({timeout for timeout, _left in seen}), 1, seen)  # lowered as the time ran out

    def test_the_last_step_stops_instead_of_a_tiny_timeout(self):
        # A clock that moves 200 ms per reading: the dry run runs out of time after a few statements.
        ticks = iter(range(0, 10**6, 200))
        timeouts = []

        def probe(execute, sql, params, many, context):
            result = execute(sql, params, many, context)
            if not sql.startswith("SET LOCAL statement_timeout"):
                raw = context["cursor"].cursor
                raw.execute("SELECT setting::int FROM pg_settings WHERE name = 'statement_timeout'")
                timeouts.append(raw.fetchone()[0])
            return result

        with patch("dojo.pro.hierarchy.plans._now", side_effect=lambda: next(ticks) / 1000), \
                self.settings(PRO_HIERARCHY_DRY_RUN_DEADLINE_S=1.0), self.assertRaises(queries.ReadTimeoutError), \
                queries.statement_timeout(), connection.execute_wrapper(probe):
            plans.DryRun(self.editor).run([{"op": "set_parent", "asset": self.spare.id, "parent": self.branch.id},
                                           {"op": "set_organization", "asset": self.leaf.id,
                                            "organization": self.org2.id}])
        # 800, 600 and 400 ms left: each statement ran with a timeout of whole steps under it; at 200 ms it stopped.
        self.assertEqual([750, 500, 250], timeouts)
        self.assertEqual(0, ChangePlan.objects.count())  # the transaction is still usable


class PlanPreloadTest(PinnedRulesListenerMixin, PlanMixin, DojoTestCase):

    """The dry run preloads what its operations read, and nothing else."""

    def big_tree(self):
        big = Product.objects.create(name="AH Big", prod_type=self.org1, description="b")
        kids = []
        for i in range(3):
            kid = Product.objects.create(name=f"AH Big Kid {i}", prod_type=self.org1, description="k")
            services.set_parent(kid, big, user=None)
            kids.append(kid)
            for j in range(15):
                grand = Product.objects.create(name=f"AH Big Grand {i}-{j:02d}", prod_type=self.org1, description="g")
                services.set_parent(grand, kid, user=None)
        return big, kids

    def test_a_move_without_children_reads_only_its_own_links(self):
        big, kids = self.big_tree()
        alone = [{"op": "set_organization", "asset": big.id, "organization": self.org2.id, "move_children": False}]
        along = [{"op": "set_organization", "asset": big.id, "organization": self.org2.id, "move_children": True}]
        budget = 40  # fewer rows than the subtree has assets (3 children, 45 grandchildren)
        with patch("dojo.pro.hierarchy.plans.MAX_PLAN_ROWS", budget):
            body = self.create(self.editor, alone).json()
            self.assertEqual([], body["diff"]["errors"])
            self.assertEqual(["too_large"], [e["code"] for e in self.create(self.editor, along).json()["diff"]["errors"]])
            plan = self.apply_now(self.editor, ChangePlan.objects.get(id=body["id"]))
        self.assertEqual("applied", plan.status, plan.result)
        self.assertEqual(self.org2.id, Product.objects.get(id=big.id).prod_type_id)
        for kid in kids:  # left behind as top-level assets, their own children still under them
            self.assertEqual((self.org1.id, None), (Product.objects.get(id=kid.id).prod_type_id, self.parent_of(kid)))
            self.assertEqual(15, AssetLink.objects.filter(relationship="parent", source=kid).count())

    def test_set_fields_reads_no_parent_chain(self):
        with CaptureQueriesContext(connection) as ctx:
            diff = plans.DryRun(self.editor).run([{"op": "set_fields", "asset": a.id, "fields": {"user_records": 1}}
                                                  for a in (self.leaf, self.branch, self.spare)])
        self.assertEqual([], diff["errors"])
        self.assertEqual([], [q["sql"][:80] for q in ctx.captured_queries if WALK in q["sql"]])

    def test_a_move_clears_the_parent_link_it_removes_for_later_operations(self):
        # Moving Branch to Org Two removes Root -> Branch; nesting Branch under Other then starts from no parent.
        body = self.create(self.editor, [{"op": "set_parent", "asset": self.branch.id, "parent": self.other.id},
                                         {"op": "set_organization", "asset": self.branch.id,
                                          "organization": self.org2.id}]).json()
        self.assertEqual([], body["diff"]["errors"])
        self.assertEqual([("parent", None, self.other.id, "", "AH Other")],
                         [(c["field"], c["from"], c["to"], c["from_label"], c["to_label"])
                          for c in body["diff"]["changes"] if c["field"] == "parent"])

    def test_a_move_to_the_current_organization_reads_nothing_of_the_subtree(self):
        big, _kids = self.big_tree()
        with patch("dojo.pro.hierarchy.plans.MAX_PLAN_ROWS", 40):  # fewer rows than the subtree has assets
            for move_children in (True, False):
                body = self.create(self.editor, [{"op": "set_organization", "asset": big.id,
                                                  "organization": {"match": {"name": "AH Org One"}},
                                                  "move_children": move_children}]).json()
                with self.subTest(move_children=move_children):
                    self.assertEqual([], body["diff"]["errors"])
                    self.assertEqual([("set_organization", "unchanged", True)],
                                     [(o["op"], o["status"], o["allowed"]) for o in body["diff"]["ops"]])

    def test_no_statement_runs_after_the_preload(self):
        engine = PrioritizationEngine.objects.create(name="AH Engine", description="e", low_risk_threshold=10.0,
                                                     medium_risk_threshold=20.0, needs_action_risk_threshold=30.0,
                                                     urgent_risk_threshold=40.0)
        ops = [{"op": "set_fields", "asset": self.spare.id, "fields": {
                   "prioritization_engine": {"match": {"name": "AH Engine"}}, "business_criticality": "high",
                   "technical_contact": {"match": {"username": "ah-owner"}}}},
               {"op": "set_parent", "asset": self.spare.id, "parent": self.branch.id},
               {"op": "set_organization", "asset": self.leaf.id, "organization": self.org2.id},
               {"op": "set_organization", "asset": self.contained.id, "organization": self.org2.id,
                "move_children": False}]
        with CaptureQueriesContext(connection) as ctx:

            class Marked(plans.DryRun):
                def resolve(self, ops):
                    super().resolve(ops)
                    self.preloaded = len(ctx.captured_queries)

            run = Marked(self.editor)
            diff = run.run(ops)
        self.assertEqual([], diff["errors"])
        self.assertEqual(("Default", "AH Engine"), next((c["from_label"], c["to_label"]) for c in diff["changes"]
                                                       if c["field"] == "prioritization_engine"))
        self.assertEqual(engine.id, next(c["to"] for c in diff["changes"] if c["field"] == "prioritization_engine"))
        self.assertEqual([], [q["sql"][:100] for q in ctx.captured_queries[run.preloaded:]])

    def preloaded_run(self, ops):
        """A dry run of ``ops`` as the editor, with the statements it runs after the preload."""
        with CaptureQueriesContext(connection) as ctx:

            class Marked(plans.DryRun):
                def resolve(self, ops):
                    super().resolve(ops)
                    self.preloaded = len(ctx.captured_queries)

            run = Marked(self.editor)
            diff = run.run(ops)
        return run, diff, [q["sql"] for q in ctx.captured_queries[run.preloaded:]]

    def test_a_move_the_preload_skips_follows_an_earlier_move_of_the_asset(self):
        # Big is in Org One, so the second move "stays" for the preload (no subtree read); the first move takes Big
        # alone to Org Two (its children stay, their links are removed), so the second one moves it back, reading its
        # subtree lazily, within the row budget.
        big, kids = self.big_tree()
        ops = [{"op": "set_organization", "asset": big.id, "organization": self.org2.id, "move_children": False},
               {"op": "set_organization", "asset": big.id, "organization": self.org1.id}]
        run, diff, after_preload = self.preloaded_run(ops)
        self.assertTrue(run._stays(run.ops[1]))
        self.assertEqual([], diff["errors"])
        self.assertEqual([("set_organization", "change"), ("set_organization", "change")],
                         [(o["op"], o["status"]) for o in diff["ops"]])
        self.assertEqual([(0, big.id, self.org1.id, self.org2.id, None), (1, big.id, self.org2.id, self.org1.id, None)],
                         [(c["op_index"], c["asset_id"], c["from"], c["to"], c.get("via_asset_id"))
                          for c in diff["changes"]])
        self.assertEqual(sorted((0, big.id, kid.id) for kid in kids),
                         sorted((link["op_index"], link["source_id"], link["target_id"])
                                for link in diff["parent_links_removed"]))
        # The lazy read is the subtree's one walk (and the rows it names), charged like the preload.
        self.assertEqual(1, sum(1 for sql in after_preload if WALK in sql))
        self.assertLessEqual(run.rows_read, plans.MAX_PLAN_ROWS)
        self.assertLessEqual(run.queries, plans.MAX_DRY_RUN_QUERIES)
        # Past the budget the lazy read stops the move with too_large: it never reads more than the budget plus one.
        with patch("dojo.pro.hierarchy.plans.MAX_PLAN_ROWS", 40):  # fewer rows than Big's subtree has assets
            run, diff, _after = self.preloaded_run(ops)
        self.assertEqual([(1, "too_large")], [(e["op_index"], e["code"]) for e in diff["errors"]])
        self.assertLessEqual(run.rows_read, 41)

    def test_a_move_the_preload_skips_follows_an_ancestor_that_carried_the_asset(self):
        # Branch is in Org One, so moving it there "stays" for the preload; moving Root to Org Two first carries
        # Branch and Leaf along, so the second move brings Branch (and Leaf) back and cuts Root -> Branch. Root's
        # subtree preload covers it: no statement runs after the preload.
        ops = [{"op": "set_organization", "asset": self.root.id, "organization": self.org2.id},
               {"op": "set_organization", "asset": self.branch.id, "organization": self.org1.id}]
        run, diff, after_preload = self.preloaded_run(ops)
        self.assertTrue(run._stays(run.ops[1]))
        self.assertEqual([], diff["errors"])
        self.assertEqual([(0, self.root.id, self.org1.id, self.org2.id, None),
                          (0, self.branch.id, self.org1.id, self.org2.id, self.root.id),
                          (0, self.leaf.id, self.org1.id, self.org2.id, self.root.id),
                          (1, self.branch.id, self.org2.id, self.org1.id, None),
                          (1, self.leaf.id, self.org2.id, self.org1.id, self.branch.id)],
                         sorted((c["op_index"], c["asset_id"], c["from"], c["to"], c.get("via_asset_id"))
                                for c in diff["changes"]))
        self.assertEqual(sorted([(0, self.root.id, self.base.id, "derived_from"),
                                 (0, self.root.id, self.contained.id, "contains"),
                                 (1, self.root.id, self.branch.id, "parent")]),
                         sorted((link["op_index"], link["source_id"], link["target_id"], link["relationship"])
                                for link in diff["parent_links_removed"]))
        self.assertEqual([], [sql[:100] for sql in after_preload])
        self.assertLessEqual(run.rows_read, plans.MAX_PLAN_ROWS)
        # Applied, the plan leaves exactly that: Root in Org Two alone, Branch and Leaf back in Org One.
        plan = self.apply_now(self.editor, self.make(self.editor, ops))
        self.assertEqual("applied", plan.status, plan.result)
        self.assertEqual((self.org2.id, self.org1.id, self.org1.id),
                         tuple(Product.objects.get(id=p.id).prod_type_id for p in (self.root, self.branch, self.leaf)))
        self.assertEqual((None, self.branch.id), (self.parent_of(self.branch), self.parent_of(self.leaf)))
