"""Asset Hierarchy (phase 2): Pro's v2 hierarchy API (tree reads, remove_parent, bulk_update) and its schema."""
import json
import re
from collections import Counter
from unittest.mock import patch

from crum import get_current_user
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from drf_spectacular.drainage import GENERATOR_STATS
from drf_spectacular.settings import spectacular_settings
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.authorization import query_filters
from dojo.authorization.roles_permissions import Permissions
from dojo.models import Finding, Product, Product_Type
from dojo.pro.hierarchy import services
from dojo.pro.hierarchy.models import AssetLink
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_hierarchy import WRITES, HierarchyWorld

API = "/api/v2/asset_hierarchy/"
# pghistory sends its context in the same execute as the statement that follows it.
PGHISTORY_CONTEXT = re.compile(r"^SELECT set_config\('pghistory\.context_id'.*?, true\); ", re.DOTALL)
# Pro's Node, Edge and Relationship keys (the v2 schema and the demo's own load_tree response).
NODE_KEYS = {"id", "name", "url", "parent_id", "relationship", "level", "has_more_children", "total_children",
             "findings_count", "direct_findings_count", "indirect_findings_count", "asset_type", "asset_type_label",
             "asset_type_icon", "permissions"}
EDGE_KEYS = {"source_id", "target_id", "relationship_code", "relationship_label"}
PERMISSION_KEYS = {"organization", "organization_label", "has_view_permission", "has_edit_permission"}
SEVERITIES = {"Critical", "High", "Medium", "Low", "Info"}
CROSS_ORGANIZATION = ("Relationship 'parent' cannot cross organizations: both assets must belong to the same "
                      "organization")


class HierarchyApiMixin(PinnedMfaClockMixin, HierarchyWorld):
    def api(self, user=None):
        client = APIClient()
        if user is not None:
            client.force_authenticate(user)
        return client

    def read(self, user, endpoint, **body):
        return self.api(user).post(f"{API}{endpoint}/", body, format="json")

    def remove_parent(self, user, product, alias="assets", **body):
        return self.api(user).post(f"/api/v2/{alias}/{product.id}/remove_parent/", body, format="json")

    def bulk(self, user, alias="assets", **body):
        return self.api(user).post(f"/api/v2/{alias}/bulk_update/", body, format="json")

    def all_links(self):
        return set(AssetLink.objects.values_list("source_id", "relationship", "target_id"))

    def organizations(self):
        return dict(Product.objects.values_list("id", "prod_type_id"))

    def assert_node_shape(self, node):
        self.assertEqual(NODE_KEYS, set(node))
        self.assertEqual(PERMISSION_KEYS, set(node["permissions"]))

    def kid(self, name, parent, organization=None):
        product = Product.objects.create(name=name, prod_type=organization or parent.prod_type, description="k")
        services.set_parent(product, parent, user=None)
        return product


class HierarchyApiReadTest(PinnedRulesListenerMixin, HierarchyApiMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        # Partial sees Root and Leaf only (asset-level membership); Branch, between them, is hidden.
        cls.root.authorized_users.add(cls.partial)
        cls.leaf.authorized_users.add(cls.partial)

    def test_load_tree_shape_and_relationship_filter(self):
        response = self.read(self.editor, "load_tree", root_node_ids=[self.root.id], initial_depth=3,
                             nodes_per_level=10)
        self.assertEqual(200, response.status_code, response.content)
        data = response.json()
        self.assertEqual({"trees", "relationships"}, set(data))
        self.assertEqual(["parent", "contains", "derived_from", "deploys_to"], [r["code"] for r in data["relationships"]])
        tree = data["trees"][0]
        self.assertEqual({"root", "nodes", "edges"}, set(tree))
        for node in [tree["root"], *tree["nodes"]]:
            self.assert_node_shape(node)
        for edge in tree["edges"]:
            self.assertEqual(EDGE_KEYS, set(edge))
        root = tree["root"]
        # The demo's root: level null, findings_count = direct; indirect over parent + contains (Q4).
        self.assertEqual((self.root.id, None, None, 3, False), (root["id"], root["level"], root["parent_id"],
                                                                root["total_children"], root["has_more_children"]))
        self.assertEqual((1, 1, 9), (root["findings_count"], root["direct_findings_count"],
                                     root["indirect_findings_count"]))
        self.assertEqual({"organization": self.org1.id, "organization_label": "AH Org One",
                          "has_view_permission": True, "has_edit_permission": True}, root["permissions"])
        # Every link type when relationship_types is empty.
        self.assertEqual({(self.root.id, self.branch.id, "parent"), (self.branch.id, self.leaf.id, "parent"),
                          (self.root.id, self.contained.id, "contains"),
                          (self.root.id, self.base.id, "derived_from")},
                         {(e["source_id"], e["target_id"], e["relationship_code"]) for e in tree["edges"]})
        leaf = next(n for n in tree["nodes"] if n["id"] == self.leaf.id)
        self.assertEqual((2, self.branch.id, "parent"), (leaf["level"], leaf["parent_id"], leaf["relationship"]))
        # Only parent links when asked; total_children counts the same types.
        tree = self.read(self.editor, "load_tree", root_node_ids=[self.root.id],
                         relationship_types=["parent"]).json()["trees"][0]
        self.assertEqual({"parent"}, {e["relationship_code"] for e in tree["edges"]})
        self.assertEqual(1, tree["root"]["total_children"])
        self.assertEqual(9, tree["root"]["indirect_findings_count"])

    def test_load_forest_roots_parent_only_and_ordered(self):
        other_kid = self.kid("AH Other Kid", self.other)
        response = self.read(self.editor, "load_forest")
        self.assertEqual(200, response.status_code, response.content)
        data = response.json()
        self.assertEqual({"trees", "relationships", "total_roots", "has_more_roots", "unconnected_count"}, set(data))
        # Organization name, then name: AH Org One's Root, then AH Org Two's Other.
        self.assertEqual([self.root.id, self.other.id], [t["root"]["id"] for t in data["trees"]])
        self.assertEqual((2, False), (data["total_roots"], data["has_more_roots"]))
        # Parent links only by default: Contained (contains) and Base (derived_from) are not drawn.
        self.assertEqual({(self.root.id, self.branch.id), (self.branch.id, self.leaf.id),
                          (self.other.id, other_kid.id)},
                         {(e["source_id"], e["target_id"]) for t in data["trees"] for e in t["edges"]})
        self.assertEqual(1, data["trees"][0]["root"]["total_children"])
        # Not in any parent tree: Contained, Base, Spare.
        self.assertEqual(3, data["unconnected_count"])
        capped = self.read(self.editor, "load_forest", max_roots=1).json()
        self.assertEqual(([self.root.id], 2, True), ([t["root"]["id"] for t in capped["trees"]],
                                                     capped["total_roots"], capped["has_more_roots"]))
        empty = self.read(self.outsider, "load_forest")
        self.assertEqual(200, empty.status_code)
        self.assertEqual(([], 0, False, 0), (empty.json()["trees"], empty.json()["total_roots"],
                                             empty.json()["has_more_roots"], empty.json()["unconnected_count"]))

    def test_expand_tree_down_pages_children(self):
        response = self.read(self.editor, "expand_tree_down", node_id=self.root.id, limit=2, offset=2)
        self.assertEqual(200, response.status_code, response.content)
        data = response.json()
        self.assertEqual({"nodes", "edges", "has_more", "total"}, set(data))
        # Root's children by name: Base, Branch, Contained; the second page holds Contained.
        self.assertEqual([self.contained.id], [n["id"] for n in data["nodes"]])
        self.assert_node_shape(data["nodes"][0])
        self.assertEqual((False, 3), (data["has_more"], data["total"]))
        data = self.read(self.editor, "expand_tree_down", node_id=self.root.id, depth=2, limit=10,
                         relationship_types=["parent"]).json()
        self.assertEqual([self.branch.id, self.leaf.id], [n["id"] for n in data["nodes"]])
        self.assertEqual(1, data["total"])

    def test_expand_tree_up_ancestors_and_depth_down(self):
        grandkid = self.kid("AH Leaf Kid", self.leaf)
        response = self.read(self.editor, "expand_tree_up", target_node_id=self.leaf.id, depth_up=2, depth_down=1)
        self.assertEqual(200, response.status_code, response.content)
        data = response.json()
        self.assertEqual({"tree", "highlight_node_id", "target_level"}, set(data))
        self.assertEqual((self.root.id, self.leaf.id, 2), (data["tree"]["root"]["id"], data["highlight_node_id"],
                                                           data["target_level"]))
        levels = {n["id"]: n["level"] for n in data["tree"]["nodes"]}
        self.assertEqual(2, levels[self.leaf.id])
        self.assertEqual(3, levels[grandkid.id])  # depth_down loads the target's children
        self.assertEqual(None, data["tree"]["root"]["level"])
        # relationship_types applies upward too: Contained has no parent, but Root contains it.
        alone = self.read(self.editor, "expand_tree_up", target_node_id=self.contained.id).json()
        self.assertEqual((self.contained.id, 0), (alone["tree"]["root"]["id"], alone["target_level"]))
        up = self.read(self.editor, "expand_tree_up", target_node_id=self.contained.id,
                       relationship_types=["contains"]).json()
        self.assertEqual((self.root.id, 1), (up["tree"]["root"]["id"], up["target_level"]))
        self.assertIn({"source_id": self.root.id, "target_id": self.contained.id, "relationship_code": "contains",
                       "relationship_label": "contains"}, up["tree"]["edges"])
        top = self.read(self.editor, "expand_tree_up", target_node_id=self.leaf.id, depth_up=0, depth_down=1).json()
        self.assertEqual((self.leaf.id, 0), (top["tree"]["root"]["id"], top["target_level"]))
        self.assertEqual([grandkid.id], [n["id"] for n in top["tree"]["nodes"]])

    def test_node_stats_counts(self):
        critical = self.make_finding(self.make_test(self.branch), "AH Branch critical")
        Finding.objects.filter(id=critical.id).update(severity="Critical")
        response = self.read(self.editor, "node_stats", node_id=self.root.id)
        self.assertEqual(200, response.status_code, response.content)
        data = response.json()
        self.assertEqual({"node_id": self.root.id, "direct_findings": 1, "indirect_findings": 10,
                          # Parent relationship only (the schema): Branch and Leaf, not Contained.
                          "descendant_count": 2,
                          "direct_by_severity": {"Critical": 0, "High": 1, "Medium": 0, "Low": 0, "Info": 0},
                          # Parent + contains (Q4): Branch 2 + 1 critical, Leaf 3, Contained 4.
                          "indirect_by_severity": {"Critical": 1, "High": 9, "Medium": 0, "Low": 0, "Info": 0}},
                         data)

    def test_structure_summary(self):
        duplicate = Product.objects.create(name="ah root", prod_type=self.org1, description="d")
        empty = Product_Type.objects.create(name="AH Org Empty")
        empty.authorized_users.add(self.editor)
        response = self.read(self.editor, "structure_summary", limit=2)
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual({
            "totals": {"organizations": 3, "assets": 8, "roots": 1, "max_depth": 2},
            # Outside any parent tree: Base, Contained, Other, Spare and the duplicate (two examples by name).
            "orphans": {"count": 5, "examples": [
                {"id": self.base.id, "name": "AH Base", "url": reverse("view_product", args=[self.base.id])},
                {"id": self.contained.id, "name": "AH Contained",
                 "url": reverse("view_product", args=[self.contained.id])}]},
            "duplicate_names": {"count": 1, "examples": [{"name": "AH Root",
                                                          "asset_ids": [self.root.id, duplicate.id]}]},
            "organizations_without_assets": {"count": 1, "examples": [
                {"id": empty.id, "name": "AH Org Empty", "url": reverse("view_product_type", args=[empty.id])}]},
        }, response.json())

    def test_hidden_assets_left_out_of_every_read(self):
        """Partial cannot see Branch: it, and Leaf's place below it, add nothing to any tree, count or name."""
        tree = self.read(self.partial, "load_tree", root_node_ids=[self.root.id, self.branch.id]).json()["trees"]
        self.assertEqual([self.root.id], [t["root"]["id"] for t in tree])
        self.assertEqual(([], 0, 0), (tree[0]["nodes"], tree[0]["root"]["total_children"],
                                      tree[0]["root"]["indirect_findings_count"]))
        stats = self.read(self.partial, "node_stats", node_id=self.root.id).json()
        self.assertEqual((1, 0, 0), (stats["direct_findings"], stats["indirect_findings"], stats["descendant_count"]))
        up = self.read(self.partial, "expand_tree_up", target_node_id=self.leaf.id).json()
        self.assertEqual((self.leaf.id, [], 0), (up["tree"]["root"]["id"], up["tree"]["nodes"], up["target_level"]))
        self.assertIsNone(up["tree"]["root"]["parent_id"])
        forest = self.read(self.partial, "load_forest").json()
        self.assertEqual(([], 0, 2), (forest["trees"], forest["total_roots"], forest["unconnected_count"]))
        summary = self.read(self.partial, "structure_summary").json()
        # Partial is a member of two assets, not of their Organization, so sees no Organization.
        self.assertEqual({"organizations": 0, "assets": 2, "roots": 0, "max_depth": 0}, summary["totals"])
        # A hidden id is a 404 exactly like an id that does not exist (IDOR), on every read that takes one.
        missing = Product.objects.order_by("-id").first().id + 1000
        for endpoint, key in (("node_stats", "node_id"), ("expand_tree_down", "node_id"),
                              ("expand_tree_up", "target_node_id")):
            hidden = self.read(self.partial, endpoint, **{key: self.branch.id})
            absent = self.read(self.partial, endpoint, **{key: missing})
            self.assertEqual((404, absent.json()), (hidden.status_code, hidden.json()), endpoint)
        for response in (tree, stats, up, forest, summary):
            self.assertNotIn("AH Branch", json.dumps(response))

    def test_bad_input_is_a_400_with_the_field_named(self):
        cases = [
            ("load_tree", {"root_node_ids": []}, "root_node_ids"),
            ("load_tree", {"root_node_ids": [self.root.id], "initial_depth": 11}, "initial_depth"),
            ("load_tree", {"root_node_ids": [self.root.id], "initial_depth": 0}, "initial_depth"),
            ("load_tree", {"root_node_ids": [self.root.id], "nodes_per_level": 101}, "nodes_per_level"),
            ("load_tree", {"root_node_ids": ["x"]}, "root_node_ids"),
            ("load_tree", {"root_node_ids": [self.root.id], "relationship_types": [""]}, "relationship_types"),
            ("load_forest", {"max_roots": 101}, "max_roots"),
            ("load_forest", {"initial_depth": 11}, "initial_depth"),
            ("expand_tree_down", {}, "node_id"),
            ("expand_tree_down", {"node_id": self.root.id, "depth": 6}, "depth"),
            ("expand_tree_down", {"node_id": self.root.id, "limit": 0}, "limit"),
            ("expand_tree_down", {"node_id": self.root.id, "offset": -1}, "offset"),
            ("expand_tree_up", {"target_node_id": self.leaf.id, "depth_up": 11}, "depth_up"),
            ("expand_tree_up", {"target_node_id": self.leaf.id, "depth_down": 21}, "depth_down"),
            ("expand_tree_up", {"target_node_id": self.leaf.id, "depth_down": 0}, "depth_down"),
            ("node_stats", {"node_id": "x"}, "node_id"),
            ("structure_summary", {"limit": 101}, "limit"),
        ]
        for endpoint, body, field in cases:
            with self.subTest(endpoint=endpoint, body=body):
                response = self.read(self.editor, endpoint, **body)
                self.assertEqual(400, response.status_code, response.content)
                self.assertEqual({field, "message"}, set(response.json()))
                self.assertTrue(response.json()["message"].startswith(field), response.json()["message"])
        # Pro's documented v2 validation body (custom_fields' 400 example): the field map plus a "message" sentence.
        response = self.read(self.editor, "load_tree", root_node_ids=[self.root.id], initial_depth=11)
        self.assertEqual({"initial_depth": ["Ensure this value is less than or equal to 10."],
                          "message": "initial_depth: Ensure this value is less than or equal to 10."}, response.json())
        # The upper limits themselves are accepted.
        for endpoint, body in (("load_tree", {"root_node_ids": [self.root.id], "initial_depth": 10,
                                              "nodes_per_level": 100}),
                               ("expand_tree_up", {"target_node_id": self.leaf.id, "depth_up": 10, "depth_down": 20}),
                               ("expand_tree_down", {"node_id": self.root.id, "depth": 5, "limit": 100})):
            self.assertEqual(200, self.read(self.editor, endpoint, **body).status_code, endpoint)

    def test_read_only_posts_write_nothing(self):
        bodies = {"load_tree": {"root_node_ids": [self.root.id]}, "load_forest": {},
                  "expand_tree_down": {"node_id": self.root.id}, "expand_tree_up": {"target_node_id": self.leaf.id},
                  "node_stats": {"node_id": self.root.id}, "structure_summary": {}}
        for endpoint, body in bodies.items():
            with CaptureQueriesContext(connection) as ctx:
                response = self.read(self.editor, endpoint, **body)
            self.assertEqual(200, response.status_code, endpoint)
            self.assertEqual([], [q["sql"] for q in ctx.captured_queries if WRITES.search(q["sql"])], endpoint)

    def test_read_query_counts_do_not_grow_with_the_tree(self):
        bodies = {"load_tree": {"root_node_ids": [self.root.id], "initial_depth": 5, "nodes_per_level": 100},
                  "load_forest": {"initial_depth": 5, "nodes_per_level": 100},
                  "expand_tree_down": {"node_id": self.branch.id, "depth": 3, "limit": 100},
                  "expand_tree_up": {"target_node_id": self.branch.id, "depth_down": 3, "nodes_per_level": 100},
                  "node_stats": {"node_id": self.root.id}, "structure_summary": {}}

        def counts():
            result = {}
            for endpoint, body in bodies.items():
                with CaptureQueriesContext(connection) as ctx:
                    self.assertEqual(200, self.read(self.editor, endpoint, **body).status_code)
                result[endpoint] = len(ctx.captured_queries)
            return result

        self.kid("AH Grandkid", self.leaf)  # the small tree is as deep as the large one: queries follow levels
        small = counts()
        for i in range(15):
            self.kid(f"AH Grandkid {i}", self.kid(f"AH Kid {i}", self.branch))
            self.kid(f"AH Other Kid {i}", self.other)
        tree = self.read(self.editor, "load_tree", root_node_ids=[self.root.id], initial_depth=5,
                         nodes_per_level=100).json()["trees"][0]
        self.assertEqual(35, len(tree["nodes"]))
        self.assertEqual(small, counts())

    def big_tree(self):
        """Under Spare: 6 children, 36 grandchildren, 216 great-grandchildren (258 assets, parent links only)."""
        levels, created = [[self.spare]], 0
        for depth in range(3):
            products = Product.objects.bulk_create([
                Product(name=f"AH Cap {depth} {i} {j}", prod_type=self.org1, description="c")
                for i, _parent in enumerate(levels[-1]) for j in range(6)])
            AssetLink.objects.bulk_create([
                AssetLink(source=levels[-1][k // 6], target=product, relationship="parent")
                for k, product in enumerate(products)])
            levels.append(products)
            created += len(products)
        return created

    def rows_read(self, endpoint, *, with_sql=False, **body):
        """The response, and the rows each database query returned while serving it (and the queries)."""
        rows, statements = [], []

        def record(execute, sql, params, many, context):
            result = execute(sql, params, many, context)
            rows.append(context["cursor"].rowcount)
            statements.append(sql)
            return result

        with connection.execute_wrapper(record):
            response = self.read(self.editor, endpoint, **body)
        self.assertEqual(200, response.status_code, response.content)
        return (response.json(), rows, statements) if with_sql else (response.json(), rows)

    # Generous timeout: this checks the caps, not the timeout, and the wide tree once ran past 10 s under load.
    @override_settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=60000)
    def test_tree_size_is_capped_and_reads_are_bounded(self):
        self.assertEqual(258, self.big_tree())
        wide = {"initial_depth": 3, "nodes_per_level": 100}
        # Under the cap the tree comes back whole, with nothing left to expand.
        data, rows = self.rows_read("load_tree", root_node_ids=[self.spare.id], **wide)
        tree = data["trees"][0]
        self.assertEqual(258, len(tree["nodes"]))
        self.assertFalse(any(n["has_more_children"] for n in [tree["root"], *tree["nodes"]]))
        with patch("dojo.pro.hierarchy.queries.MAX_NODES", 100), patch("dojo.pro.hierarchy.queries.MAX_EDGES", 100):
            # Over the cap: exactly 100 nodes, breadth-first, the cut-off ones flagged; no query returns more rows
            # (link rows are bounded by the edge budget, node rows by the node budget: both 100 here).
            data, rows = self.rows_read("load_tree", root_node_ids=[self.spare.id], **wide)
            tree = data["trees"][0]
            self.assertEqual(99, len(tree["nodes"]))
            self.assertEqual(99, len(tree["edges"]))
            self.assertEqual({1: 6, 2: 36, 3: 57}, Counter(n["level"] for n in tree["nodes"]))
            # 57 great-grandchildren fit: nine grandchildren keep all six, the tenth three, the other 26 none.
            cut = [n for n in tree["nodes"] if n["has_more_children"]]
            self.assertEqual((27, {2}, {6}), (len(cut), {n["level"] for n in cut},
                                              {n["total_children"] for n in cut}))
            self.assertLessEqual(max(rows), 100)
            forest, rows = self.rows_read("load_forest", **wide)
            self.assertEqual(100, sum(1 + len(t["nodes"]) for t in forest["trees"]))
            self.assertLessEqual(max(rows), 100)
            down, rows = self.rows_read("expand_tree_down", node_id=self.spare.id, depth=3, limit=100)
            # The node expanded is read too, so it counts: 99 below it.
            self.assertEqual((99, 6, False), (len(down["nodes"]), down["total"], down["has_more"]))
            self.assertLessEqual(max(rows), 100)
        with patch("dojo.pro.hierarchy.queries.MAX_NODES", 20), patch("dojo.pro.hierarchy.queries.MAX_EDGES", 20):
            # The path (Spare, the child) first, then Spare's other 5 children, then 13 of the child's 42 below it.
            kid = tree["nodes"][0]["id"]
            up, rows = self.rows_read("expand_tree_up", target_node_id=kid, depth_up=1, depth_down=2,
                                      nodes_per_level=100)
            self.assertEqual((self.spare.id, 20), (up["tree"]["root"]["id"], 1 + len(up["tree"]["nodes"])))
            self.assertTrue(next(n for n in up["tree"]["nodes"] if n["id"] == kid)["total_children"] == 6)
            self.assertLessEqual(max(rows), 20)
        # Counts over the whole subtree are aggregated in the database: one row per asset asked about, at most.
        stats, rows = self.rows_read("node_stats", node_id=self.spare.id)
        self.assertEqual((258, 0), (stats["descendant_count"], stats["indirect_findings"]))
        self.assertLessEqual(max(rows), 5)
        summary, rows = self.rows_read("structure_summary", limit=5)
        self.assertEqual({"organizations": 2, "assets": 265, "roots": 2, "max_depth": 3}, summary["totals"])
        self.assertLessEqual(max(rows), 5)

    def test_converging_links_spend_the_edge_budget(self):
        """Under Spare: 30 children, each containing the same 30 assets (930 edges, 60 nodes)."""
        children = Product.objects.bulk_create([Product(name=f"AH Conv C {i:02d}", prod_type=self.org1, description="c")
                                                for i in range(30)])
        targets = Product.objects.bulk_create([Product(name=f"AH Conv T {j:02d}", prod_type=self.org1, description="t")
                                               for j in range(30)])
        AssetLink.objects.bulk_create([AssetLink(source=self.spare, target=c, relationship="parent") for c in children]
                                      + [AssetLink(source=c, target=t, relationship="contains")
                                         for c in children for t in targets])
        body = {"root_node_ids": [self.spare.id], "initial_depth": 2, "nodes_per_level": 100}
        tree = self.rows_read("load_tree", **body)[0]["trees"][0]
        self.assertEqual((60, 930), (len(tree["nodes"]), len(tree["edges"])))
        self.assertFalse(any(n["has_more_children"] for n in tree["nodes"]))
        with patch("dojo.pro.hierarchy.queries.MAX_EDGES", 200):
            data, rows, statements = self.rows_read("load_tree", with_sql=True, **body)
            tree = data["trees"][0]
            # 30 edges to the children, then 170 of the 900 converging ones: five children drawn whole, the sixth
            # 20 of 30, the other 24 none; those 25 say so.
            self.assertEqual((60, 200), (len(tree["nodes"]), len(tree["edges"])))
            short = [n for n in tree["nodes"] if n["has_more_children"]]
            self.assertEqual((25, {1}, {30}), (len(short), {n["level"] for n in short},
                                               {n["total_children"] for n in short}))
            # The link rows returned, all levels together, stay within the edge budget; ranking runs on the frontier
            # only (the source filter is inside the ranked subquery).
            ranked = [(sql, n) for sql, n in zip(statements, rows, strict=True) if "ROW_NUMBER()" in sql]
            self.assertEqual(2, len(ranked))
            self.assertLessEqual(sum(n for _sql, n in ranked), 200)
            for sql, _n in ranked:
                self.assertRegex(sql, r'ROW_NUMBER\(\) OVER .* WHERE \("pro_hierarchy_assetlink"\."source_id" IN \(')
            # Two roots sharing those 30 children: one row of the next level is an edge in both trees, and still
            # costs one edge each. Level 1: 60 edges; level 2: 140 rows (C 00-03 whole, C 04 20 of 30) make 140
            # edges in the first tree and none in the second, so every child in the second tree says it has more.
            hub = Product.objects.create(name="AH Conv Hub", prod_type=self.org1, description="h")
            AssetLink.objects.bulk_create([AssetLink(source=hub, target=c, relationship="contains") for c in children])
            data, rows, statements = self.rows_read("load_tree", with_sql=True, **{**body, "root_node_ids": [
                self.spare.id, hub.id]})
            first, second = data["trees"]
            self.assertEqual(200, len(first["edges"]) + len(second["edges"]))
            self.assertEqual((140 + 30, 30), (len(first["edges"]), len(second["edges"])))
            self.assertEqual(26, sum(1 for n in first["nodes"] if n["has_more_children"]))
            self.assertEqual([True] * 30, [n["has_more_children"] for n in second["nodes"]])
            self.assertLessEqual(sum(n for sql, n in zip(statements, rows, strict=True) if "ROW_NUMBER()" in sql), 200)

    def test_duplicate_name_groups_list_a_capped_number_of_ids(self):
        variants = [("".join(c.upper() if (k >> b) & 1 else c for b, c in enumerate("ahdupxy"))) for k in range(25)]
        products = Product.objects.bulk_create([Product(name=name, prod_type=self.org1, description="d")
                                                for name in variants])
        summary, rows = self.rows_read("structure_summary", limit=5)
        groups = summary["duplicate_names"]
        self.assertEqual(1, groups["count"])
        self.assertEqual(sorted(p.id for p in products)[:20], groups["examples"][0]["asset_ids"])
        self.assertLessEqual(max(rows), 20)

    def test_reads_run_under_a_statement_timeout(self):
        bodies = {"load_tree": {"root_node_ids": [self.root.id]}, "load_forest": {},
                  "expand_tree_down": {"node_id": self.root.id}, "expand_tree_up": {"target_node_id": self.leaf.id},
                  "node_stats": {"node_id": self.root.id}, "structure_summary": {}}
        for timeout, settings in ((10000, {}), (1234, {"PRO_HIERARCHY_STATEMENT_TIMEOUT_MS": 1234})):
            for endpoint, body in bodies.items():
                with self.subTest(endpoint=endpoint, timeout=timeout), self.settings(**settings):
                    before = self.current_timeout()
                    with CaptureQueriesContext(connection) as ctx:
                        self.assertEqual(200, self.read(self.editor, endpoint, **body).status_code)
                    sql = [PGHISTORY_CONTEXT.sub("", q["sql"]) for q in ctx.captured_queries]
                    self.assertIn(f"SET LOCAL statement_timeout = {timeout}", sql)
                    set_local = sql.index(f"SET LOCAL statement_timeout = {timeout}")
                    # Inside the read's own transaction (a savepoint here, under the test's transaction), before
                    # any query of the read, and the setting is put back before that transaction ends.
                    savepoint = max(i for i, q in enumerate(sql[:set_local]) if q.startswith("SAVEPOINT"))
                    release = next(i for i, q in enumerate(sql) if i > set_local and q.startswith("RELEASE SAVEPOINT"))
                    reads = [i for i, q in enumerate(sql) if "dojo_product" in q or "pro_hierarchy_assetlink" in q]
                    self.assertLess(savepoint, set_local)
                    self.assertLess(set_local, min(i for i in reads if i > savepoint))
                    self.assertIn("set_config('statement_timeout'", sql[release - 1])
                    self.assertEqual(before, self.current_timeout())

    def current_timeout(self):
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_setting('statement_timeout')")
            return cursor.fetchone()[0]

    def test_a_read_that_runs_too_long_is_a_503(self):
        def slow_walk(execute, sql, params, many, context):
            if "walk(" in sql:  # the recursive walk behind indirect counts, node_stats and max_depth
                context["cursor"].execute("SELECT pg_sleep(1)")
            return execute(sql, params, many, context)

        before = self.current_timeout()
        cases = {"node_stats": {"node_id": self.root.id}, "structure_summary": {},
                 "load_tree": {"root_node_ids": [self.root.id]}}
        for endpoint, body in cases.items():
            with self.subTest(endpoint=endpoint), self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), \
                    self.assertNoLogs("django.request", level="WARNING"), connection.execute_wrapper(slow_walk):
                response = self.read(self.editor, endpoint, **body)
            self.assertEqual(503, response.status_code, response.content)
            self.assertEqual({"detail": "The hierarchy read took too long and was stopped. Ask for fewer levels or "
                                        "nodes, or narrow it to fewer assets.", "code": "timeout"}, response.json())
            # Rolled back cleanly: the connection still works and the timeout is the one from before.
            self.assertEqual(before, self.current_timeout())
            self.assertEqual(200, self.read(self.editor, endpoint, **body).status_code)

    def test_authentication_token_and_pro_error_bodies(self):
        url = f"{API}load_tree/"
        body = {"root_node_ids": [self.root.id]}
        response = APIClient().post(url, body, format="json")
        self.assertEqual(401, response.status_code)
        self.assertEqual({"detail": "Authentication credentials were not provided.", "code": "not_authenticated"},
                         response.json())
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Token not-a-token")
        response = client.post(url, body, format="json")
        self.assertEqual((401, "authentication_failed"), (response.status_code, response.json()["code"]))
        client.credentials(HTTP_AUTHORIZATION=f"Token {Token.objects.create(user=self.reader).key}")
        response = client.post(url, body, format="json")
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual(self.root.id, response.json()["trees"][0]["root"]["id"])
        # Reads are POST only.
        self.assertEqual(405, client.get(url).status_code)

    def test_schema_includes_the_routes_with_pro_shapes(self):
        GENERATOR_STATS.reset()
        schema = spectacular_settings.DEFAULT_GENERATOR_CLASS().get_schema(request=None, public=True)
        self.assertEqual([], list(GENERATOR_STATS._error_cache))
        self.assertEqual([], [str(w) for w in GENERATOR_STATS._warn_cache])
        operations = {path: {method: op["operationId"] for method, op in item.items()}
                      for path, item in schema["paths"].items()
                      if "asset_hierarchy" in path or "remove_parent" in path or "bulk_update" in path}
        expected = {f"/api/v2/asset_hierarchy/{name}/": {"post": f"asset_hierarchy_{name}_create"}
                    for name in ("load_tree", "load_forest", "expand_tree_down", "expand_tree_up", "node_stats",
                                 "structure_summary")}
        for alias in ("assets", "products"):
            expected[f"/api/v2/{alias}/{{id}}/remove_parent/"] = {"post": f"{alias}_remove_parent_create"}
            expected[f"/api/v2/{alias}/bulk_update/"] = {"post": f"{alias}_bulk_update_create"}
        self.assertEqual(expected, operations)
        components = schema["components"]["schemas"]
        self.assertEqual(NODE_KEYS, set(components["Node"]["properties"]))
        self.assertEqual(["root_node_ids"], components["LoadTreeRequestRequest"]["required"])
        self.assertEqual({"type": "integer", "maximum": 20, "minimum": 1, "default": 8},
                         components["LoadTreeFromNodeRequestRequest"]["properties"]["depth_down"])
        self.assertEqual(["orphan_child_children"], components["RemoveParentRequest"]["required"])
        self.assertEqual({"detail", "errors"}, set(components["BulkUpdateRejected"]["properties"]))
        self.assertEqual(["code", "detail"], components["ProErrorResponse"]["required"])


class HierarchyApiWriteTest(PinnedRulesListenerMixin, HierarchyApiMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        # Partial: an asset-level member of Branch and Spare only (not of Root, Branch's parent).
        cls.branch.authorized_users.add(cls.partial)
        cls.spare.authorized_users.add(cls.partial)

    def test_remove_parent_closes_the_gap_or_scatters(self):
        response = self.remove_parent(self.admin, self.branch, orphan_child_children=False)
        self.assertEqual((204, b""), (response.status_code, response.content))
        self.assertIsNone(self.parent_of(self.branch))
        self.assertEqual(self.root.id, self.parent_of(self.leaf))  # moved up under the former parent
        services.set_parent(self.branch, self.root, user=None)
        services.set_parent(self.leaf, self.branch, user=None)
        response = self.remove_parent(self.admin, self.branch, alias="products", orphan_child_children=True)
        self.assertEqual(204, response.status_code, response.content)
        self.assertEqual((None, None), (self.parent_of(self.branch), self.parent_of(self.leaf)))
        response = self.remove_parent(self.admin, self.root, orphan_child_children=True)
        self.assertEqual(400, response.status_code)
        self.assertEqual({"detail": "This asset has no parent to detach from.", "code": "no_parent"}, response.json())
        response = self.remove_parent(self.admin, self.leaf)
        self.assertEqual(400, response.status_code)
        self.assertEqual({"orphan_child_children": ["This field is required."],
                          "message": "orphan_child_children: This field is required."}, response.json())

    def test_remove_parent_permission_matrix(self):
        before = self.all_links()
        missing = Product.objects.order_by("-id").first().id + 1000
        # Outsider: Branch does not exist for them, exactly like an id that does not exist.
        hidden = self.remove_parent(self.outsider, self.branch, orphan_child_children=False)
        absent = self.api(self.outsider).post(f"/api/v2/assets/{missing}/remove_parent/",
                                              {"orphan_child_children": False}, format="json")
        self.assertEqual((404, absent.json()), (hidden.status_code, hidden.json()))
        # Reader (view only): Pro's 403 body.
        self.read_only(self.reader)
        response = self.remove_parent(self.reader, self.branch, orphan_child_children=False)
        self.assertEqual(403, response.status_code)
        self.assertEqual({"detail": "No permission to edit this asset.", "code": "permission_denied"},
                         response.json())
        # Partial may edit Branch but cannot see Root, its parent: for them Branch has no parent (D3).
        response = self.remove_parent(self.partial, self.branch, orphan_child_children=False)
        self.assertEqual(400, response.status_code)
        self.assertEqual("no_parent", response.json()["code"])
        self.assertNotIn("AH Root", response.content.decode())
        self.assertEqual(before, self.all_links())
        # Editor of every asset involved, by token.
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Token {Token.objects.create(user=self.editor).key}")
        response = client.post(f"/api/v2/assets/{self.branch.id}/remove_parent/", {"orphan_child_children": True},
                               format="json")
        self.assertEqual(204, response.status_code, response.content)
        self.assertEqual((None, None), (self.parent_of(self.branch), self.parent_of(self.leaf)))

    def test_remove_parent_locks_the_organization_before_reading_links(self):
        with CaptureQueriesContext(connection) as ctx:
            self.assertEqual(204, self.remove_parent(self.editor, self.leaf,
                                                     orphan_child_children=True).status_code)
        statements = [q["sql"] for q in ctx.captured_queries]
        lock = next((i for i, sql in enumerate(statements) if "FOR UPDATE" in sql and "dojo_product_type" in sql),
                    None)
        self.assertIsNotNone(lock, "the Organization row is not locked")
        self.assertLess(lock, next(i for i, sql in enumerate(statements) if "pro_hierarchy_assetlink" in sql))

    def test_bulk_update_sets_and_detaches_parents(self):
        response = self.bulk(self.editor, products=[self.spare.id, self.contained.id], parent=self.branch.id)
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual({"updated": 2, "unchanged": 0, "descendants_moved": 0, "parent_links_removed": 0},
                         response.json())
        self.assertEqual((self.branch.id, self.branch.id), (self.parent_of(self.spare), self.parent_of(self.contained)))
        response = self.bulk(self.editor, alias="products", products=[self.spare.id, self.contained.id],
                             parent=self.branch.id)
        self.assertEqual({"updated": 0, "unchanged": 2, "descendants_moved": 0, "parent_links_removed": 0},
                         response.json())
        # null detaches and keeps the subtree.
        response = self.bulk(self.editor, products=[self.branch.id], parent=None)
        self.assertEqual(1, response.json()["updated"])
        self.assertEqual((None, self.branch.id), (self.parent_of(self.branch), self.parent_of(self.leaf)))

    def test_bulk_update_is_all_or_nothing(self):
        before = self.all_links()
        # Spare could be nested under Root; Other (another Organization) cannot, so neither is.
        response = self.bulk(self.editor, products=[self.spare.id, self.other.id], parent=self.root.id)
        self.assertEqual(400, response.status_code, response.content)
        self.assertEqual({"detail": "The bulk update was refused, so nothing was changed.", "errors": [
            {"product": self.other.id, "name": "AH Other", "field": "parent", "message": CROSS_ORGANIZATION}]},
            response.json())
        self.assertEqual(before, self.all_links())
        # A loop is refused the same way, after Spare's own change went through.
        response = self.bulk(self.editor, products=[self.spare.id, self.root.id], parent=self.leaf.id)
        self.assertEqual(400, response.status_code)
        self.assertEqual([(self.root.id, "parent")], [(e["product"], e["field"]) for e in response.json()["errors"]])
        self.assertIn("would create a cycle", response.json()["errors"][0]["message"])
        self.assertEqual(before, self.all_links())
        # An Organization move that one asset refuses moves none: Partial may add to Organization Two and edit Spare
        # and Branch, but not Leaf (which would move along with Branch) or Root (whose link to Branch would go).
        organizations = self.organizations()
        self.org2.authorized_users.add(self.partial)
        response = self.bulk(self.partial, products=[self.spare.id, self.branch.id], prod_type=self.org2.id)
        self.assertEqual(400, response.status_code, response.content)
        self.assertEqual([{"product": self.branch.id, "name": "AH Branch", "field": "prod_type",
                           "message": "No permission to edit this asset."}], response.json()["errors"])
        self.assertEqual((before, organizations), (self.all_links(), self.organizations()))

    def test_bulk_update_permissions_and_hidden_ids(self):
        before, organizations = self.all_links(), self.organizations()
        missing = Product.objects.order_by("-id").first().id + 1000

        def not_found(value, product, field):
            return {"product": product, "field": field, "message": f"'{value}' was not found, or you cannot see it."}

        # Outsider: a hidden asset reads exactly like one that does not exist.
        hidden = self.bulk(self.outsider, products=[self.spare.id], parent=None)
        absent = self.bulk(self.outsider, products=[missing], parent=None)
        self.assertEqual((400, 400), (hidden.status_code, absent.status_code))
        self.assertEqual([not_found(self.spare.id, self.spare.id, "products")], hidden.json()["errors"])
        self.assertEqual([not_found(missing, missing, "products")], absent.json()["errors"])
        # Partial may edit Spare but cannot see Root: a hidden parent is "not found" too, and its name never shows.
        response = self.bulk(self.partial, products=[self.spare.id], parent=self.root.id)
        self.assertEqual([not_found(self.root.id, None, "parent")], response.json()["errors"])
        self.assertNotIn("AH Root", response.content.decode())
        # Partial may see and edit Branch, not Root (its current parent): refused per asset.
        response = self.bulk(self.partial, products=[self.branch.id, self.spare.id], parent=self.spare.id)
        self.assertEqual(400, response.status_code)
        self.assertEqual([{"product": self.branch.id, "name": "AH Branch", "field": "parent",
                           "message": "No permission to edit this asset."},
                          {"product": self.spare.id, "name": "AH Spare", "field": "parent",
                           "message": "Relationship 'parent' would create a cycle: an asset cannot be linked below "
                                      "one of its own descendants"}], response.json()["errors"])
        # Reader (view only).
        self.read_only(self.reader)
        response = self.bulk(self.reader, products=[self.spare.id], parent=self.root.id)
        self.assertEqual([{"product": self.spare.id, "name": "AH Spare", "field": "parent",
                           "message": "No permission to edit this asset."}], response.json()["errors"])
        # A destination the user may not add assets to: Pro's 403, before any asset is looked at.
        response = self.bulk(self.partial, products=[self.spare.id], prod_type=self.org2.id)
        self.assertEqual(403, response.status_code)
        self.assertEqual({"detail": "No permission to add assets to this organization.", "code": "permission_denied"},
                         response.json())
        self.assertEqual((before, organizations), (self.all_links(), self.organizations()))
        # Editor of everything, by token.
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Token {Token.objects.create(user=self.editor).key}")
        response = client.post("/api/v2/assets/bulk_update/", {"products": [self.spare.id], "parent": self.root.id},
                               format="json")
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual(self.root.id, self.parent_of(self.spare))

    def test_bulk_update_moves_organization_with_or_without_children(self):
        response = self.bulk(self.editor, products=[self.branch.id], prod_type=self.org2.id)
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual({"updated": 1, "unchanged": 0, "descendants_moved": 1, "parent_links_removed": 1},
                         response.json())
        self.assertEqual((self.org2.id, self.org2.id), (self.organizations()[self.branch.id],
                                                        self.organizations()[self.leaf.id]))
        self.assertEqual((None, self.branch.id), (self.parent_of(self.branch), self.parent_of(self.leaf)))
        # Back to Organization One under Root, then move without the children: Leaf stays behind as a root.
        response = self.bulk(self.editor, products=[self.branch.id], prod_type=self.org1.id)
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual(200, self.bulk(self.editor, products=[self.branch.id], parent=self.root.id).status_code)
        response = self.bulk(self.editor, products=[self.branch.id, self.spare.id], prod_type=self.org2.id,
                             move_children=False)
        self.assertEqual({"updated": 2, "unchanged": 0, "descendants_moved": 0, "parent_links_removed": 2},
                         response.json())
        self.assertEqual(self.org1.id, self.organizations()[self.leaf.id])
        self.assertEqual((None, None), (self.parent_of(self.branch), self.parent_of(self.leaf)))

    def test_bulk_update_refuses_unsupported_fields_and_empty_requests(self):
        before = self.all_links()
        for body in ({"business_criticality": "high"}, {"tags": ["a"]}, {"technical_contact": None},
                     {"sla_configuration": 1}, {"asset_type": "repository"}):
            with self.subTest(body=body):
                response = self.bulk(self.editor, products=[self.spare.id], parent=self.root.id, **body)
                self.assertEqual(400, response.status_code)
                field = next(iter(body))
                self.assertEqual({"detail": "The bulk update was refused, so nothing was changed.", "errors": [
                    {"product": None, "field": field, "message": "This field is not supported by this bulk update."}]},
                    response.json())
        self.assertEqual(before, self.all_links())
        response = self.bulk(self.editor, products=[self.spare.id])
        self.assertEqual(400, response.status_code)
        self.assertEqual({"non_field_errors": ["Set at least one field to update."],
                          "message": "Set at least one field to update."}, response.json())
        response = self.bulk(self.editor, products=list(range(1, 502)), parent=None)
        self.assertEqual((400, {"products", "message"}), (response.status_code, set(response.json())))
        # Values that apply nothing in Pro are accepted.
        response = self.bulk(self.editor, products=[self.spare.id], parent=self.root.id, dry_run=False, tags=[],
                             sla_configuration=None, prioritization_engine=None)
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual(self.root.id, self.parent_of(self.spare))

    def test_bulk_update_locks_organizations_before_reading_links(self):
        with CaptureQueriesContext(connection) as ctx:
            self.assertEqual(200, self.bulk(self.editor, products=[self.spare.id], parent=self.root.id).status_code)
        statements = [q["sql"] for q in ctx.captured_queries]
        lock = next((i for i, sql in enumerate(statements) if "FOR UPDATE" in sql and "dojo_product_type" in sql),
                    None)
        self.assertIsNotNone(lock, "the Organization rows are not locked")
        self.assertLess(lock, next(i for i, sql in enumerate(statements) if "pro_hierarchy_assetlink" in sql))


class HierarchyPageReadsTest(PinnedRulesListenerMixin, HierarchyApiMixin, DojoTestCase):

    """The phase-1 page reads (session JSON, the page itself, the asset detail roll-up): timeout and bounds."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def get(self, name, **params):
        self.client.force_login(self.editor)
        return self.client.get(reverse(name), params)

    def json_reads(self):
        return {"pro_asset_hierarchy_tree": {"roots": self.root.id},
                "pro_asset_hierarchy_children": {"node": self.root.id},
                "pro_asset_hierarchy_parents": {"node": self.leaf.id},
                "pro_asset_hierarchy_options": {"node": self.branch.id, "mode": "parent"},
                "pro_asset_hierarchy": {"assets": self.root.id}}

    def current_timeout(self):
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_setting('statement_timeout')")
            return cursor.fetchone()[0]

    def test_page_reads_run_under_the_statement_timeout(self):
        for name, params in self.json_reads().items():
            with self.subTest(name=name):
                before = self.current_timeout()
                self.get(name, **params)  # sign-in bookkeeping out of the way
                with CaptureQueriesContext(connection) as ctx:
                    self.assertEqual(200, self.get(name, **params).status_code)
                sql = [PGHISTORY_CONTEXT.sub("", q["sql"]) for q in ctx.captured_queries]
                self.assertIn("SET LOCAL statement_timeout = 10000", sql)
                set_local = sql.index("SET LOCAL statement_timeout = 10000")
                savepoint = max(i for i, q in enumerate(sql[:set_local]) if q.startswith("SAVEPOINT"))
                release = next(i for i, q in enumerate(sql) if i > set_local and q.startswith("RELEASE SAVEPOINT"))
                hierarchy = [i for i, q in enumerate(sql) if "pro_hierarchy_assetlink" in q]
                self.assertTrue(hierarchy)
                self.assertLess(savepoint, set_local)
                self.assertTrue(all(set_local < i < release for i in hierarchy), name)
                self.assertIn("set_config('statement_timeout'", sql[release - 1])
                self.assertEqual(before, self.current_timeout())

    def slow(self, marker):
        def wrapper(execute, sql, params, many, context):
            if marker in sql:
                context["cursor"].execute("SELECT pg_sleep(1)")
            return execute(sql, params, many, context)
        return wrapper

    def test_a_page_read_that_runs_too_long_is_a_503(self):
        detail = ("The hierarchy read took too long and was stopped. Ask for fewer levels or nodes, or narrow it to "
                  "fewer assets.")
        before = self.current_timeout()
        cases = {"pro_asset_hierarchy_tree": {"roots": self.root.id},
                 "pro_asset_hierarchy_options": {"node": self.branch.id, "mode": "parent"}}
        for name, params in cases.items():
            self.get(name, **params)
            with self.subTest(name=name), self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), \
                    self.assertNoLogs("django.request", level="WARNING"), connection.execute_wrapper(self.slow("walk(")):
                response = self.get(name, **params)
            self.assertEqual(503, response.status_code, response.content)
            self.assertEqual({"detail": detail, "code": "timeout"}, response.json())
            self.assertEqual(before, self.current_timeout())
            self.assertEqual(200, self.get(name, **params).status_code)
        # The page: a 503 page with the message, not a server error.
        self.get("pro_asset_hierarchy")
        with self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), \
                self.assertNoLogs("django.request", level="WARNING"), \
                connection.execute_wrapper(self.slow("pro_hierarchy_assetlink")):
            response = self.get("pro_asset_hierarchy")
        self.assertEqual(503, response.status_code)
        self.assertContains(response, detail, status_code=503)
        # The asset detail page still renders; its counts say they are unavailable.
        self.client.force_login(self.editor)
        url = reverse("view_product", args=[self.root.id])
        self.client.get(url)
        with self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), connection.execute_wrapper(self.slow("walk(")):
            response = self.client.get(url)
        self.assertContains(response, "Counts unavailable")
        self.assertNotContains(response, "indirect findings")
        self.assertContains(self.client.get(url), 'aria-label="9 indirect findings"')

    def test_link_options_exclude_loops_and_read_a_page(self):
        def options(user, node, mode, **params):
            self.client.force_login(user)
            rows = []

            def record(execute, sql, params_, many, context):
                result = execute(sql, params_, many, context)
                rows.append(context["cursor"].rowcount)
                return result

            with connection.execute_wrapper(record):
                response = self.client.get(reverse("pro_asset_hierarchy_options"),
                                           {"node": node.id, "mode": mode, **params})
            self.assertEqual(200, response.status_code, response.content)
            return response.json(), rows

        # 258 assets below Spare (parent links); as Spare's parent, none of them, Spare itself or Other (another
        # Organization) is offered: Root, Branch, Leaf, Contained, Base remain, read in at most 6 rows per query.
        levels = [[self.spare]]
        for depth in range(3):
            products = Product.objects.bulk_create([Product(name=f"AH Opt {depth} {i} {j}", prod_type=self.org1,
                                                            description="o")
                                                    for i, _p in enumerate(levels[-1]) for j in range(6)])
            AssetLink.objects.bulk_create([AssetLink(source=levels[-1][k // 6], target=product, relationship="parent")
                                           for k, product in enumerate(products)])
            levels.append(products)
        data, rows = options(self.editor, self.spare, "parent")
        self.assertEqual(({"AH Base", "AH Branch", "AH Contained", "AH Leaf", "AH Root"}, False),
                         ({r["name"] for r in data["results"]}, data["has_more"]))
        self.assertLessEqual(max(rows), 6)
        # As a child of a deep node: not its ancestors (Spare, its level-0 parent) or its children; a page of 50 of
        # the rest, has_more, and ?q= narrows on the server.
        deep = levels[2][0]
        data, rows = options(self.editor, deep, "child")
        names = [r["name"] for r in data["results"]]
        self.assertEqual((50, True), (len(names), data["has_more"]))
        self.assertNotIn("AH Spare", names)
        self.assertNotIn(levels[1][0].name, names)
        self.assertFalse({p.name for p in levels[3][:6]} & set(names))
        self.assertEqual(names, sorted(names))
        self.assertLessEqual(max(rows), 51)
        data, _rows = options(self.editor, deep, "child", q="AH Opt 2 35")
        self.assertEqual([f"AH Opt 2 35 {j}" for j in range(6)], [r["name"] for r in data["results"]])
        # Not editable: a view-only role gets nothing; an outsider gets a 404.
        self.read_only(self.reader)
        self.assertEqual([], options(self.reader, self.spare, "parent")[0]["results"])
        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.get(reverse("pro_asset_hierarchy_options"),
                                              {"node": self.spare.id, "mode": "parent"}).status_code)


class HierarchyEntryPointsTest(PinnedRulesListenerMixin, HierarchyApiMixin, DojoTestCase):

    """The hierarchy reads outside the hierarchy page: Insights, the asset form, the asset lists; and the services."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        # The OSS asset form's Organization choices hold duplicates with two members of one Organization (a
        # pre-existing OSS defect, see HierarchyFormTest).
        cls.org1.authorized_users.remove(cls.reader)

    def slow(self, marker):
        def wrapper(execute, sql, params, many, context):
            if marker in sql:
                context["cursor"].execute("SELECT pg_sleep(1)")
            return execute(sql, params, many, context)
        return wrapper

    def big_tree(self):
        """258 assets in three levels below Spare (parent links)."""
        levels = [[self.spare]]
        for depth in range(3):
            products = Product.objects.bulk_create([Product(name=f"AH Big {depth} {i} {j}", prod_type=self.org1,
                                                            description="b")
                                                    for i, _p in enumerate(levels[-1]) for j in range(6)])
            AssetLink.objects.bulk_create([AssetLink(source=levels[-1][k // 6], target=product, relationship="parent")
                                           for k, product in enumerate(products)])
            levels.append(products)
        return levels

    def rows(self, call):
        """The result of ``call`` and the most rows any one hierarchy query (one reading the link table) returned."""
        counts = []

        def record(execute, sql, params, many, context):
            result = execute(sql, params, many, context)
            if "pro_hierarchy_assetlink" in sql:
                counts.append(context["cursor"].rowcount)
            return result

        with connection.execute_wrapper(record):
            result = call()
        return result, max(counts or [0])

    def insights(self, **params):
        self.client.force_login(self.editor)
        return self.client.get(reverse("pro_insights_executive"), {"products": self.root.id, **params})

    def test_insights_child_assets_unavailable_never_direct_only(self):
        data_url = reverse("pro_insights_data", args=["executive", "summary"])
        query = {"products": self.root.id, "include_child_assets": "true"}
        # Normally the switch adds Root's child assets (Branch, Leaf, Contained).
        self.client.force_login(self.editor)
        summary = self.client.get(data_url, query).json()["data"]["summary"]["overall_summary"]
        self.assertEqual(200, self.insights(include_child_assets="true").status_code)
        # Past the statement timeout: the page says the numbers are unavailable and shows none; the data is a 503.
        with self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), \
                self.assertNoLogs("django.request", level="WARNING"), connection.execute_wrapper(self.slow("walk(")):
            page = self.insights(include_child_assets="true")
            data = self.client.get(data_url, query)
        self.assertEqual(503, page.status_code)
        self.assertContains(page, "These numbers are unavailable.", status_code=503)
        self.assertContains(page, "The child assets took too long to read", status_code=503)
        self.assertNotContains(page, 'data-ins-page="executive"', status_code=503)
        self.assertEqual((503, "timeout"), (data.status_code, data.json().get("code")))
        self.assertNotIn("data", data.json())
        # More child assets than the cap: unavailable too (400), never computed on part of the hierarchy.
        with patch("dojo.pro.hierarchy.queries.MAX_CHILD_ASSETS", 2):
            page = self.insights(include_child_assets="true")
            data = self.client.get(data_url, query)
        self.assertContains(page, "more than 2 child assets", status_code=400)
        self.assertEqual((400, "too_many_child_assets"), (data.status_code, data.json().get("code")))
        # And afterwards the same numbers as before.
        self.assertEqual(summary, self.client.get(data_url, query).json()["data"]["summary"]["overall_summary"])

    def test_insights_child_assets_are_read_once_per_request(self):
        """The page and the chart data each run the child-asset walk once, also when it times out."""
        def walks(call):
            statements = []

            def record(execute, sql, params, many, context):
                if "WITH RECURSIVE" in sql:
                    statements.append(sql)
                return execute(sql, params, many, context)

            with connection.execute_wrapper(record):
                response = call()
            return response, sum(1 for sql in statements if "SELECT DISTINCT node FROM walk" in sql)

        self.client.force_login(self.editor)
        query = {"products": self.root.id, "include_child_assets": "true"}
        page = lambda: self.client.get(reverse("pro_insights_executive"), query)  # noqa: E731
        data = lambda: self.client.get(reverse("pro_insights_data", args=["executive", "summary"]), query)  # noqa: E731
        page()
        for name, call in (("page", page), ("data", data)):
            with self.subTest(name=name):
                response, count = walks(call)
                self.assertEqual((200, 1), (response.status_code, count))
                attempts = []

                def slow_walk(execute, sql, params, many, context, attempts=attempts):
                    if "SELECT DISTINCT node FROM walk" in sql:  # counted here: the sleep cancels it
                        attempts.append(sql)
                        context["cursor"].execute("SELECT pg_sleep(1)")
                    return execute(sql, params, many, context)

                with self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), \
                        self.assertNoLogs("django.request", level="WARNING"), connection.execute_wrapper(slow_walk):
                    response = call()
                self.assertEqual((503, 1), (response.status_code, len(attempts)))

    def not_editable(self, user, product):
        """``user`` keeps every right except Product_Edit on ``product`` (an RBAC-plugin style override)."""
        key = "product.get_authorized_products"
        original = query_filters.get_auth_filter(key)

        def restricted(permission, user=None, _original=original):
            result = _original(permission, user=user)
            acting = user if user is not None else get_current_user()
            if acting is not None and acting.pk == self.restricted_pk and permission == Permissions.Product_Edit:
                return result.exclude(id=self.restricted_product)
            return result

        query_filters.register_auth_filter(key, restricted, override=True)
        self.addCleanup(query_filters.register_auth_filter, key, original, override=True)
        self.restricted_pk, self.restricted_product = user.pk, product.id

    def edit(self, product, **overrides):
        data = {"name": product.name, "description": product.description, "prod_type": product.prod_type_id,
                "sla_configuration": product.sla_configuration_id, "business_criticality": "", "platform": "",
                "lifecycle": "", "origin": "", "user_records": "", "revenue": "",
                "enable_product_tag_inheritance": "", "enable_simple_risk_acceptance": "",
                "enable_full_risk_acceptance": "on", "pro_parent": self.parent_of(product) or "",
                "product_manager": product.product_manager_id or ""}
        data.update(overrides)
        self.client.force_login(self.editor)
        return self.client.post(reverse("edit_product", args=[product.id]),
                                {k: v for k, v in data.items() if v is not None})

    def test_asset_form_parent_picker_is_remote_and_checked_on_the_server(self):
        self.client.force_login(self.editor)
        # The form holds only the current parent (Root for Branch), never the list of assets.
        page = self.client.get(reverse("edit_product", args=[self.branch.id])).content.decode()
        select = re.search(r'<select name="pro_parent".*?</select>', page, re.DOTALL).group(0)
        self.assertEqual([("", "Select Asset"), (str(self.root.id), "AH Root")],
                         re.findall(r'<option value="([^"]*)"[^>]*>([^<]*)</option>', select))
        self.assertIn(f'data-node="{self.branch.id}"', select)
        # The picker's options: Organization-aware, without the asset and its descendants, one page.
        self.big_tree()
        options = reverse("pro_asset_hierarchy_options")
        (data, most) = self.rows(lambda: self.client.get(options, {"mode": "parent", "node": self.spare.id,
                                                                   "organization": self.org1.id}).json())
        self.assertEqual(({"AH Base", "AH Branch", "AH Contained", "AH Leaf", "AH Root"}, False),
                         ({r["name"] for r in data["results"]}, data["has_more"]))
        self.assertLessEqual(most, 6)
        data = self.client.get(options, {"mode": "parent", "node": self.branch.id,
                                         "organization": self.org2.id}).json()
        self.assertEqual(["AH Other"], [r["name"] for r in data["results"]])
        (data, most) = self.rows(lambda: self.client.get(options, {"mode": "parent",
                                                                   "organization": self.org1.id}).json())
        self.assertEqual((50, True), (len(data["results"]), data["has_more"]))  # a new asset: any editable one
        self.assertLessEqual(most, 51)
        self.assertEqual(404, self.client.get(options, {"mode": "child", "organization": self.org1.id}).status_code)
        # Posted by hand, the server refuses a loop, another Organization, a hidden id and one the user may not edit.
        before = self.all_links()
        hidden = Product.objects.create(name="AH Hidden", prod_type=Product_Type.objects.create(name="AH Org H"),
                                        description="h")
        self.not_editable(self.editor, self.spare)
        cases = {self.leaf.id: "would create a cycle", self.other.id: "cannot cross organizations",
                 hidden.id: "Select a valid choice", self.spare.id: "No permission to edit this asset."}
        for parent, message in cases.items():
            with self.subTest(parent=parent):
                response = self.edit(self.branch, pro_parent=parent)
                self.assertEqual(200, response.status_code)  # the form again, with the error
                self.assertContains(response, message)
        self.assertEqual(before, self.all_links())
        # A valid choice is saved through the services.
        self.assertEqual(302, self.edit(self.branch, pro_parent=self.contained.id).status_code)
        self.assertEqual(self.contained.id, self.parent_of(self.branch))

    def test_asset_lists_columns_run_under_the_timeout(self):
        self.client.force_login(self.editor)
        for url in (reverse("product"), reverse("view_product_type", args=[self.org1.id])):
            with self.subTest(url=url):
                self.client.get(url)
                with CaptureQueriesContext(connection) as ctx:
                    response = self.client.get(url)
                sql = [PGHISTORY_CONTEXT.sub("", q["sql"]) for q in ctx.captured_queries]
                self.assertIn("SET LOCAL statement_timeout = 10000", sql)
                set_local = sql.index("SET LOCAL statement_timeout = 10000")
                release = next(i for i, q in enumerate(sql) if i > set_local and q.startswith("RELEASE SAVEPOINT"))
                columns = [i for i, q in enumerate(sql) if "pro_hierarchy_assetlink" in q
                           and ('"target_id" IN (' in q or '"source_id" IN (' in q) and "COUNT" in q]
                self.assertTrue(columns and all(set_local < i < release for i in columns), url)
                self.assertContains(response, "AH Root")
                with self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), \
                        self.assertNoLogs("django.request", level="WARNING"), \
                        connection.execute_wrapper(self.slow("pro_hierarchy_assetlink")):
                    response = self.client.get(url)
                self.assertEqual(200, response.status_code)
                self.assertContains(response, "The hierarchy columns took too long and were not loaded.")
                self.assertContains(response, "AH Root")

    def test_no_entry_point_reads_every_link(self):
        """With 258 links under Spare, no read about Root (or a write next to it) returns more than a few rows."""
        self.big_tree()
        self.client.force_login(self.editor)
        get = self.client.get
        reads = {
            "tree": lambda: get(reverse("pro_asset_hierarchy_tree"), {"roots": self.root.id}),
            "children": lambda: get(reverse("pro_asset_hierarchy_children"), {"node": self.root.id}),
            "parents": lambda: get(reverse("pro_asset_hierarchy_parents"), {"node": self.leaf.id}),
            "options": lambda: get(reverse("pro_asset_hierarchy_options"), {"node": self.branch.id, "mode": "parent"}),
            "asset detail": lambda: get(reverse("view_product", args=[self.root.id])),
            "all assets": lambda: get(reverse("product")),
            "organization": lambda: get(reverse("view_product_type", args=[self.org1.id])),
            "hierarchy page": lambda: get(reverse("pro_asset_hierarchy"), {"assets": self.root.id}),
            "edit form": lambda: get(reverse("edit_product", args=[self.branch.id])),
            "insights": lambda: get(reverse("pro_insights_executive"), {"products": self.root.id,
                                                                        "include_child_assets": "true"}),
            "api node_stats": lambda: self.read(self.editor, "node_stats", node_id=self.root.id),
        }
        for name, call in reads.items():
            with self.subTest(name=name):
                call()
                response, most = self.rows(call)
                self.assertEqual(200, response.status_code)
                self.assertLess(most, 60, name)
        # Writes: the loop check and the subtree walk are in the database too.
        _link, most = self.rows(lambda: services.set_parent(self.contained, self.branch, user=self.editor))
        self.assertLess(most, 60)
        self.assertEqual(258, len(services.parent_descendants(self.spare.id)))
        with self.assertRaisesMessage(services.HierarchyError, "would create a cycle"):
            services.set_parent(self.spare, Product.objects.get(name="AH Big 2 35 5"), user=self.editor)
