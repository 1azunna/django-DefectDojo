"""Asset Hierarchy (phase 1): links, rules, permissions, roll-ups, pages and the OSS touch points."""
import json
import re
import uuid
from unittest.mock import patch

from crum import get_current_user, impersonate
from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, connection, transaction
from django.db.models import Q
from django.db.models.signals import pre_save
from django.http import QueryDict
from django.template.loader import render_to_string
from django.test import SimpleTestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from dojo.authorization import query_filters
from dojo.authorization.roles_permissions import Action, permission_to_action
from dojo.models import (
    Dojo_User,
    Engagement,
    Finding,
    Notifications,
    Product,
    Product_Type,
    System_Settings,
    Test,
    Test_Import,
    Test_Type,
)
from dojo.pro.hierarchy import queries, services
from dojo.pro.hierarchy.models import AssetLink, Relationship
from dojo.pro.insights.queries import InsightScope
from dojo.pro.insights.ui.forms import InsightsFilterForm
from dojo.pro.shell.navigation import registry
from dojo.product.ui.forms import ProductForm
from unittests.dojo_test_case import DojoTestCase, refresh_system_settings_cache
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin

WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)", re.IGNORECASE)


class HierarchyWorld:

    """
    Organization One: Root -> Branch -> Leaf (parent links), Root contains Contained, Root derived_from Base, plus
    Spare (no links). Organization Two: Other. Active findings: Root 1, Branch 2, Leaf 3, Contained 4, Base 5
    (and one inactive finding on Root).
    """

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="ah-admin", is_superuser=True, is_staff=True)
        cls.editor = Dojo_User.objects.create(username="ah-editor")
        cls.partial = Dojo_User.objects.create(username="ah-partial")
        cls.reader = Dojo_User.objects.create(username="ah-reader")
        cls.outsider = Dojo_User.objects.create(username="ah-outsider")
        cls.owner = Dojo_User.objects.create(username="ah-owner")
        cls.test_type, _ = Test_Type.objects.get_or_create(name="AH Unit Scan")
        cls.org1 = Product_Type.objects.create(name="AH Org One")
        cls.org2 = Product_Type.objects.create(name="AH Org Two")
        cls.org1.authorized_users.add(cls.editor, cls.reader)
        cls.org2.authorized_users.add(cls.editor)

        def asset(name, org, **fields):
            return Product.objects.create(name=name, prod_type=org, description=name, **fields)

        cls.root = asset("AH Root", cls.org1)
        cls.branch = asset("AH Branch", cls.org1, product_manager=cls.owner)
        cls.leaf = asset("AH Leaf", cls.org1)
        cls.contained = asset("AH Contained", cls.org1)
        cls.base = asset("AH Base", cls.org1)
        cls.spare = asset("AH Spare", cls.org1)
        cls.other = asset("AH Other", cls.org2)
        services.set_parent(cls.branch, cls.root, user=None)
        services.set_parent(cls.leaf, cls.branch, user=None)
        services.add_link(cls.root, cls.contained, Relationship.CONTAINS)
        services.add_link(cls.root, cls.base, Relationship.DERIVED_FROM)
        for product, count in ((cls.root, 1), (cls.branch, 2), (cls.leaf, 3), (cls.contained, 4), (cls.base, 5)):
            test = cls.make_test(product)
            for i in range(count):
                cls.make_finding(test, f"{product.name} finding {i}")
        cls.make_finding(cls.make_test(cls.root), "AH Root closed", active=False)

    @classmethod
    def make_test(cls, product):
        engagement = Engagement.objects.create(name=f"Eng {product.name}", product=product,
                                               target_start=timezone.now(), target_end=timezone.now())
        return Test.objects.create(engagement=engagement, test_type=cls.test_type, scan_type=cls.test_type.name,
                                   target_start=timezone.now(), target_end=timezone.now())

    @classmethod
    def make_finding(cls, test, title, *, active=True):
        finding = Finding(test=test, title=title, severity="High", reporter=cls.admin, active=active, verified=True,
                          description="d", mitigation="m", impact="i")
        finding.save_no_options()
        return finding

    def links(self):
        return set(AssetLink.objects.values_list("source_id", "relationship", "target_id"))

    def parent_of(self, product):
        return AssetLink.objects.filter(relationship="parent", target=product).values_list("source_id", flat=True).first()

    def read_only(self, user):
        """
        A view-only role for ``user``. The fork's legacy authorization has none (membership grants view and edit), so
        this registers an override the way an RBAC plugin does (``register_auth_filter(..., override=True)``): the
        user keeps every View result and gets nothing for Edit / Add.
        """
        for key in ("product.get_authorized_products", "product_type.get_authorized_product_types"):
            original = query_filters.get_auth_filter(key)

            def restricted(permission, user=None, _original=original, _key=key):
                acting = user if user is not None else get_current_user()
                if (acting is not None and acting.pk == self.reader_pk
                        and permission_to_action(permission) != Action.View):
                    model = Product if _key.startswith("product.") else Product_Type
                    return model.objects.none()
                return _original(permission, user=user) if _key.startswith("product.") else _original(permission)

            query_filters.register_auth_filter(key, restricted, override=True)
            self.addCleanup(query_filters.register_auth_filter, key, original, override=True)
        self.reader_pk = user.pk


class HierarchyRulesTest(PinnedRulesListenerMixin, HierarchyWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_single_parent(self):
        services.set_parent(self.leaf, self.root, user=self.admin)
        self.assertEqual([self.root.id], list(AssetLink.objects.filter(relationship="parent", target=self.leaf)
                                              .values_list("source_id", flat=True)))
        # The database refuses a second parent link even past the services.
        with self.assertRaises(IntegrityError), transaction.atomic():
            AssetLink.objects.create(source=self.branch, target=self.leaf, relationship="parent")

    def test_set_parent_rejects_cycle(self):
        before = self.links()
        with self.assertRaisesMessage(services.HierarchyError, "would create a cycle"):
            services.set_parent(self.root, self.leaf, user=self.admin)  # Leaf sits two levels below Root
        with self.assertRaisesMessage(services.HierarchyError, "would create a cycle"):
            services.set_parent(self.root, self.root, user=self.admin)
        # A deep chain: Root -> Branch -> Leaf -> s1 -> ... -> s6; Root under s6 is still a loop.
        previous = self.leaf
        for i in range(6):
            step = Product.objects.create(name=f"AH Step {i}", prod_type=self.org1, description="s")
            services.set_parent(step, previous, user=self.admin)
            previous = step
        chain = self.links()
        with self.assertRaises(services.HierarchyError) as caught:
            services.set_parent(self.root, previous, user=self.admin)
        self.assertEqual("cycle", caught.exception.code)
        self.assertEqual(chain, self.links())
        self.assertTrue(before <= chain)
        # The other types are checked per type: Base derived_from Root would close a derived_from loop.
        with self.assertRaisesMessage(services.HierarchyError, "Relationship 'derived_from' would create a cycle"):
            services.add_link(self.base, self.root, Relationship.DERIVED_FROM)

    def test_set_parent_rejects_cross_organization(self):
        before = self.links()
        with self.assertRaisesMessage(services.HierarchyError,
                                      "Relationship 'parent' cannot cross organizations: both assets must belong to "
                                      "the same organization"):
            services.set_parent(self.other, self.root, user=self.admin)
        with self.assertRaisesMessage(services.HierarchyError, "Relationship 'contains' cannot cross organizations"):
            services.add_link(self.root, self.other, Relationship.CONTAINS)
        self.assertEqual(before, self.links())

    def test_remove_move_up_and_orphan(self):
        with self.assertRaisesMessage(services.HierarchyError, "This asset has no parent to detach from."):
            services.remove_parent(self.root, orphan_children=False, user=self.admin)
        services.remove_parent(self.branch, orphan_children=False, user=self.admin)
        self.assertIsNone(self.parent_of(self.branch))
        self.assertEqual(self.root.id, self.parent_of(self.leaf))  # moved up under the former parent
        services.set_parent(self.branch, self.root, user=self.admin)
        services.set_parent(self.leaf, self.branch, user=self.admin)
        services.remove_parent(self.branch, orphan_children=True, user=self.admin)
        self.assertIsNone(self.parent_of(self.branch))
        self.assertIsNone(self.parent_of(self.leaf))  # orphaned: a top-level asset

    def test_set_parent_none_keeps_the_subtree(self):
        services.set_parent(self.branch, None, user=self.admin)
        self.assertIsNone(self.parent_of(self.branch))
        self.assertEqual(self.branch.id, self.parent_of(self.leaf))

    def test_parent_delete_leaves_child_root(self):
        self.root.delete()
        self.assertTrue(Product.objects.filter(id=self.branch.id).exists())
        self.assertIsNone(self.parent_of(self.branch))
        self.assertEqual(self.branch.id, self.parent_of(self.leaf))
        self.assertFalse(AssetLink.objects.filter(source_id=self.root.id).exists())

    def test_changes_lock_organizations_in_id_order_before_reading_links(self):
        """
        Two concurrent changes in one Organization serialise on its row: each locks it (FOR UPDATE) before it reads
        the links it checks. (Two live transactions would need a TransactionTestCase, whose flush would empty the
        shared --keepdb test database; this asserts the lock order instead.)
        """
        with CaptureQueriesContext(connection) as ctx:
            services.set_parent(self.spare, self.root, user=self.admin)
        statements = [q["sql"] for q in ctx.captured_queries]
        lock = next((i for i, sql in enumerate(statements)
                     if "FOR UPDATE" in sql and "dojo_product_type" in sql), None)
        self.assertIsNotNone(lock, "the Organization row is not locked")
        first_link_read = next(i for i, sql in enumerate(statements) if "pro_hierarchy_assetlink" in sql)
        self.assertLess(lock, first_link_read)
        # A move between Organizations locks both rows in one statement, in ascending id order.
        with CaptureQueriesContext(connection) as ctx:
            services.on_organization_changed(self.spare, self.org2.id, self.org1.id, move_children=True)
        locks = [q["sql"] for q in ctx.captured_queries if "FOR UPDATE" in q["sql"] and "dojo_product_type" in q["sql"]]
        self.assertEqual(1, len(locks))
        self.assertRegex(locks[0], r'ORDER BY (1|"dojo_product_type"\."id") ASC FOR UPDATE')


class HierarchyPermissionTest(PinnedMfaClockMixin, HierarchyWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        # Partial: an asset-level member of Branch and Spare only (not of Root, Branch's current parent).
        cls.branch.authorized_users.add(cls.partial)
        cls.spare.authorized_users.add(cls.partial)

    def post(self, user, **body):
        self.client.force_login(user)
        return self.client.post(reverse("pro_asset_hierarchy_change"), json.dumps(body),
                                content_type="application/json")

    def test_change_requires_edit_on_both_assets(self):
        move = {"op": "set_parent", "asset": self.branch.id, "parent": self.spare.id}
        before = self.links()
        # Outsider: the assets do not exist for them.
        self.assertEqual(404, self.post(self.outsider, **move).status_code)
        # Reader (view only): 403 with Pro's reason, nothing changed.
        self.read_only(self.reader)
        response = self.post(self.reader, **move)
        self.assertEqual(403, response.status_code)
        self.assertEqual("No permission to edit this asset.", response.json()["detail"])
        # Editor missing one side: may edit Branch and Spare, not Root (Branch's current parent).
        self.assertEqual(403, self.post(self.partial, **move).status_code)
        # ... and a new parent they cannot even see is a 404.
        self.assertEqual(404, self.post(self.partial, op="set_parent", asset=self.spare.id,
                                        parent=self.leaf.id).status_code)
        self.assertEqual(before, self.links())
        # Editor of every asset involved, and a superuser.
        self.assertEqual(200, self.post(self.editor, **move).status_code)
        self.assertEqual(self.spare.id, self.parent_of(self.branch))
        self.assertEqual(200, self.post(self.admin, op="set_parent", asset=self.branch.id,
                                        parent=self.root.id).status_code)
        self.assertEqual(self.root.id, self.parent_of(self.branch))

    def test_change_reports_rule_errors(self):
        response = self.post(self.admin, op="set_parent", asset=self.root.id, parent=self.leaf.id)
        self.assertEqual(400, response.status_code)
        self.assertEqual("cycle", response.json()["code"])
        response = self.post(self.admin, op="set_parent", asset=self.other.id, parent=self.root.id)
        self.assertEqual(400, response.status_code)
        self.assertEqual("cross_organization", response.json()["code"])
        response = self.post(self.admin, op="remove", asset=self.root.id, orphan_children=True)
        self.assertEqual(400, response.status_code)
        self.assertEqual("This asset has no parent to detach from.", response.json()["detail"])
        self.client.force_login(self.admin)
        self.assertEqual(405, self.client.get(reverse("pro_asset_hierarchy_change")).status_code)

    def test_tree_marks_what_the_user_may_edit(self):
        self.read_only(self.reader)
        self.client.force_login(self.reader)
        tree = self.client.get(reverse("pro_asset_hierarchy_tree"), {"roots": self.root.id}).json()["trees"][0]
        self.assertFalse(tree["root"]["permissions"]["has_edit_permission"])
        self.client.force_login(self.editor)
        tree = self.client.get(reverse("pro_asset_hierarchy_tree"), {"roots": self.root.id}).json()["trees"][0]
        self.assertTrue(tree["root"]["permissions"]["has_edit_permission"])


class HierarchyReadTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, HierarchyWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        # Partial sees Root and Leaf only (asset-level membership); Branch, between them, is hidden.
        cls.root.authorized_users.add(cls.partial)
        cls.leaf.authorized_users.add(cls.partial)

    def test_rollup_counts_direct_and_indirect(self):
        counts = queries.rollup(self.admin, [self.root.id, self.branch.id, self.leaf.id, self.base.id])
        # Root: 1 own active finding; below it over parent + contains: Branch 2 + Leaf 3 + Contained 4.
        # Base (derived_from) does not roll up; the inactive finding is not counted.
        self.assertEqual((1, 9), counts[self.root.id])
        self.assertEqual((2, 3), counts[self.branch.id])
        self.assertEqual((3, 0), counts[self.leaf.id])
        self.assertEqual((5, 0), counts[self.base.id])
        # A finding reachable over two paths counts once: Branch also contains Leaf.
        services.add_link(self.branch, self.leaf, Relationship.CONTAINS)
        self.assertEqual((1, 9), queries.rollup(self.admin, [self.root.id])[self.root.id])

    def test_graph_hides_unauthorized_ancestors(self):
        self.client.force_login(self.partial)
        body = self.client.get(reverse("pro_asset_hierarchy_tree"), {"roots": f"{self.leaf.id},{self.branch.id}"})
        data = body.json()
        self.assertEqual([self.leaf.id], [tree["root"]["id"] for tree in data["trees"]])
        root = data["trees"][0]["root"]
        self.assertIsNone(root["parent_id"])
        self.assertFalse(root["has_parent"])
        self.assertNotIn("AH Branch", body.content.decode())
        up = self.client.get(reverse("pro_asset_hierarchy_parents"), {"node": self.leaf.id}).json()
        self.assertEqual(self.leaf.id, up["tree"]["root"]["id"])
        self.assertEqual([], up["tree"]["nodes"])
        self.assertEqual(404, self.client.get(reverse("pro_asset_hierarchy_children"),
                                              {"node": self.branch.id}).status_code)

    def test_hidden_assets_omitted_from_counts(self):
        # Branch is hidden, so neither its findings nor Leaf's (reached only through it) count for Root.
        tree = queries.load_tree(self.partial, [self.root.id])["trees"][0]
        self.assertEqual(1, tree["root"]["direct_findings_count"])
        self.assertEqual(0, tree["root"]["indirect_findings_count"])
        self.assertEqual(0, tree["root"]["total_children"])
        self.assertEqual([], tree["nodes"])
        self.assertEqual({self.root.id: {"parent": None, "children": 0},
                          self.leaf.id: {"parent": None, "children": 0}},
                         queries.list_columns(self.partial, [self.root.id, self.leaf.id]))
        # The superuser sees all of it.
        self.assertEqual(9, queries.load_tree(self.admin, [self.root.id])["trees"][0]["root"]["indirect_findings_count"])

    def test_tree_follows_every_link_type_and_pages_children(self):
        tree = queries.load_tree(self.admin, [self.root.id], depth=3, per_level=2)["trees"][0]
        codes = {(e["source_id"], e["target_id"]): e["relationship_code"] for e in tree["edges"]}
        # Root's children sorted by name: Base (derived_from), Branch (parent); Contained is on the next page.
        self.assertEqual("derived_from", codes[self.root.id, self.base.id])
        self.assertEqual("parent", codes[self.root.id, self.branch.id])
        self.assertTrue(tree["root"]["has_more_children"])
        self.assertEqual(3, tree["root"]["total_children"])
        more = queries.expand_down(self.admin, self.root.id, limit=2, offset=2)
        self.assertEqual([self.contained.id], [n["id"] for n in more["nodes"]])
        self.assertFalse(more["has_more"])
        self.assertEqual(["parent", "contains", "derived_from", "deploys_to"],
                         [r["code"] for r in queries.relationships()])

    def test_graph_query_count_is_bounded(self):
        """Three levels below Branch cost the same queries for one child and grandchild as for sixteen of each."""
        def count(user, roots):
            with CaptureQueriesContext(connection) as ctx:
                queries.load_tree(user, roots, depth=3, per_level=100)
            return len(ctx.captured_queries)

        def kid(name, parent):
            product = Product.objects.create(name=name, prod_type=self.org1, description="k")
            services.set_parent(product, parent, user=None)
            return product

        kid("AH Grandkid", self.leaf)
        small = count(self.admin, [self.branch.id])
        for i in range(15):
            kid(f"AH Grandkid {i}", kid(f"AH Kid {i}", self.branch))
        tree = queries.load_tree(self.admin, [self.branch.id], depth=3, per_level=100)["trees"][0]
        self.assertEqual(32, len(tree["nodes"]))
        self.assertEqual(small, count(self.admin, [self.branch.id]))

    def test_get_does_not_write(self):
        self.client.force_login(self.editor)
        urls = [
            reverse("pro_asset_hierarchy") + f"?assets={self.root.id}",
            reverse("pro_asset_hierarchy_tree") + f"?roots={self.root.id}",
            reverse("pro_asset_hierarchy_children") + f"?node={self.root.id}",
            reverse("pro_asset_hierarchy_parents") + f"?node={self.leaf.id}",
            reverse("pro_asset_hierarchy_options") + f"?node={self.branch.id}&mode=parent",
            reverse("product") + "?o=parent&has_children=true",
            reverse("view_product_type", args=[self.org1.id]) + "?o=-children",
            reverse("view_product", args=[self.root.id]),
            reverse("edit_product", args=[self.branch.id]),
        ]
        self.client.get(urls[0])  # first request: session and login bookkeeping
        for url in urls:
            with CaptureQueriesContext(connection) as ctx:
                response = self.client.get(url)
            self.assertEqual(200, response.status_code, url)
            writes = [q["sql"] for q in ctx.captured_queries
                      if WRITES.search(q["sql"]) and "django_session" not in q["sql"]]
            self.assertEqual([], writes, url)

    def test_options_exclude_loops_and_other_organizations(self):
        parents = {r["id"] for r in queries.link_options(self.admin, self.branch.id, "parent")["results"]}
        self.assertNotIn(self.branch.id, parents)
        self.assertNotIn(self.leaf.id, parents)  # a descendant: would be a loop
        self.assertNotIn(self.other.id, parents)  # another Organization
        self.assertIn(self.spare.id, parents)
        children = {r["id"] for r in queries.link_options(self.admin, self.branch.id, "child")["results"]}
        self.assertNotIn(self.root.id, children)  # an ancestor
        self.assertNotIn(self.leaf.id, children)  # already a child
        self.assertIn(self.spare.id, children)


class HierarchyPagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, HierarchyWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_hierarchy_page_and_deep_link(self):
        self.client.force_login(self.editor)
        response = self.client.get(reverse("pro_asset_hierarchy"), {"assets": f"{self.root.id},{self.other.id},999999"})
        self.assertEqual(200, response.status_code)
        config = json.loads(re.search(r'<script id="ah-config" type="application/json">(.*?)</script>',
                                      response.content.decode(), re.DOTALL).group(1))
        self.assertEqual(sorted([self.root.id, self.other.id]), config["selected"])
        self.assertEqual(reverse("pro_asset_hierarchy_tree"), config["urls"]["tree"])
        rows = {row["product"].id: row["hierarchy"] for row in response.context["rows"]}
        self.assertEqual((self.root.id, "AH Root"), rows[self.branch.id]["parent"])
        self.assertEqual(1, rows[self.root.id]["children"])
        self.client.force_login(self.outsider)
        response = self.client.get(reverse("pro_asset_hierarchy"), {"assets": self.root.id})
        self.assertEqual([], json.loads(re.search(r'<script id="ah-config" type="application/json">(.*?)</script>',
                                                  response.content.decode(), re.DOTALL).group(1))["selected"])
        self.assertEqual(0, response.context["total"])

    def restrict(self, user, *, hidden_finding_suffix, hidden_import_product):
        """
        Finding_View and Test_View narrower than Product_View for ``user``. The fork's legacy authorization cannot do
        that (both follow product membership), so this registers overrides the way an RBAC plugin does
        (``register_auth_filter(..., override=True)``): ``user`` loses the findings whose title ends with
        ``hidden_finding_suffix`` and the test imports of ``hidden_import_product``.
        """
        findings = query_filters.get_auth_filter("finding.get_authorized_findings")
        imports = query_filters.get_auth_filter("test.get_authorized_test_imports")

        def restricted_findings(permission, queryset=None, user=None):
            qs = findings(permission, queryset=queryset, user=user)
            acting = user if user is not None else get_current_user()
            return qs.exclude(title__iendswith=hidden_finding_suffix) if acting and acting.pk == restricted.pk else qs

        def restricted_imports(permission):
            qs = imports(permission)
            acting = get_current_user()
            return (qs.exclude(test__engagement__product=hidden_import_product)
                    if acting and acting.pk == restricted.pk else qs)

        restricted = user
        query_filters.register_auth_filter("finding.get_authorized_findings", restricted_findings, override=True)
        self.addCleanup(query_filters.register_auth_filter, "finding.get_authorized_findings", findings, override=True)
        query_filters.register_auth_filter("test.get_authorized_test_imports", restricted_imports, override=True)
        self.addCleanup(query_filters.register_auth_filter, "test.get_authorized_test_imports", imports, override=True)

    def test_table_counts_only_authorized_findings_and_tests(self):
        for product in (self.root, self.branch):
            Test_Import.objects.create(test=Test.objects.filter(engagement__product=product).first(),
                                       type=Test_Import.IMPORT_TYPE)
        # The editor may view every asset, but not the first finding of each one, nor Root's imports.
        self.restrict(self.editor, hidden_finding_suffix=" finding 0", hidden_import_product=self.root)
        self.client.force_login(self.editor)
        url = reverse("pro_asset_hierarchy")

        def table(**params):
            response = self.client.get(url, {"search": "AH ", "page_size": 25, **params})
            self.assertEqual(200, response.status_code)
            return [(row["product"].name, row["product"].active_findings, row["product"].last_scanned)
                    for row in response.context["rows"]]

        counts = {name: count for name, count, _scanned in table()}
        # Root 1 - 1, Branch 2 - 1, Leaf 3 - 1, Contained 4 - 1, Base 5 - 1 (the total would be 1, 2, 3, 4, 5).
        self.assertEqual({"AH Root": 0, "AH Branch": 1, "AH Leaf": 2, "AH Contained": 3, "AH Base": 4, "AH Spare": 0,
                          "AH Other": 0}, counts)
        scanned = {name: when is not None for name, _count, when in table()}
        self.assertEqual((False, True), (scanned["AH Root"], scanned["AH Branch"]))
        # The filter and the sort use the same authorized number.
        self.assertEqual(["AH Branch"], [name for name, _c, _s in table(active_findings=1, active_findings_op="eq")])
        self.assertEqual(["AH Base", "AH Contained", "AH Leaf", "AH Branch"],
                         [name for name, _c, _s in table(o="-active_findings")][:4])
        self.assertEqual(["AH Branch"], [name for name, _c, _s in table(last_scanned=timezone.localdate().isoformat(),
                                                                         last_scanned_op="on")])
        # The canvas counts agree: Root shows 0 direct and Branch + Leaf + Contained = 1 + 2 + 3 indirect.
        root = self.client.get(reverse("pro_asset_hierarchy_tree"), {"roots": self.root.id}).json()["trees"][0]["root"]
        self.assertEqual((0, 6), (root["direct_findings_count"], root["indirect_findings_count"]))
        # Still a fixed number of queries: one matching asset or all seven.
        with CaptureQueriesContext(connection) as one:
            table(search="AH Spare")
        with CaptureQueriesContext(connection) as many:
            table()
        self.assertEqual(len(one.captured_queries), len(many.captured_queries))

    def test_list_columns_query_count_is_constant(self):
        def count(ids):
            with CaptureQueriesContext(connection) as ctx:
                queries.list_columns(self.admin, ids)
            return len(ctx.captured_queries)

        self.assertEqual(count([self.root.id]), count(list(Product.objects.values_list("id", flat=True))))

    def test_asset_list_and_organization_page_query_counts(self):
        """
        The two columns read the link table the same number of times for one asset as for a page of linked assets.
        (The statements are counted, not the page total: the OSS Organization page already runs one findings count
        per row of its own.)
        """
        self.client.force_login(self.admin)

        def link_reads(url, params):
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(url, params).status_code)
            return len([q for q in ctx.captured_queries if "pro_hierarchy_assetlink" in q["sql"]])

        self.client.get(reverse("product"))
        for url in (reverse("product"), reverse("view_product_type", args=[self.org1.id])):
            one = link_reads(url, {"name": "AH Leaf"})
            many = link_reads(url, {"name": "AH ", "page_size": 25})
            self.assertEqual(one, many, url)
            self.assertLessEqual(many, 2, url)

    def test_asset_list_shows_and_filters_the_hierarchy(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("product"), {"name": "AH ", "page_size": 25})
        html = response.content.decode()
        self.assertIn("Parent Asset", html)
        self.assertIn("Child Assets", html)
        self.assertIn(f'<a href="{reverse("view_product", args=[self.root.id])}">AH Root</a>', html)
        names = lambda r: [p.name for p in r.context["prod_list"]]  # noqa: E731
        response = self.client.get(reverse("product"), {"name": "AH ", "has_parent": "true"})
        self.assertEqual(["AH Branch", "AH Leaf"], sorted(names(response)))
        response = self.client.get(reverse("product"), {"name": "AH ", "has_children": "true"})
        self.assertEqual(["AH Branch", "AH Root"], sorted(names(response)))
        response = self.client.get(reverse("product"), {"name": "AH ", "has_parent": "true", "o": "parent"})
        self.assertEqual(["AH Leaf", "AH Branch"], names(response))  # by parent name: "AH Branch" < "AH Root"
        response = self.client.get(reverse("view_product_type", args=[self.org1.id]),
                                   {"has_children": "true", "o": "children"})
        # One visible child each: the tie is broken by name.
        self.assertEqual(["AH Branch", "AH Root"], [p.name for p in response.context["products"]])

    def test_hierarchy_sorts_break_ties_by_name_then_id(self):
        # Six children of Root, created in reverse name order: their parent name and child count (0) all tie.
        for letter in "FEDCBA":
            kid = Product.objects.create(name=f"AH Tie {letter}", prod_type=self.org1, description="t")
            services.set_parent(kid, self.root, user=None)
        self.client.force_login(self.admin)
        expected = [f"AH Tie {letter}" for letter in "ABCDEF"]
        for order in ("parent", "-parent", "children", "-children"):
            for url in (reverse("product"), reverse("view_product_type", args=[self.org1.id])):
                response = self.client.get(url, {"name": "AH Tie", "o": order, "page_size": 25})
                key = "prod_list" if url == reverse("product") else "products"
                self.assertEqual(expected, [p.name for p in response.context[key]], (order, url))

    def test_asset_list_datatable_has_an_entry_per_column(self):
        # DataTables needs one "columns" entry per table column, in order, or the page warns "Incorrect column
        # count" (https://datatables.net/tn/18); the Jira and GitHub columns come and go with their settings.
        names = ("enable_ui_table_based_searching", "enable_jira", "enable_github")
        saved = System_Settings.objects.values(*names).get()

        def restore():
            System_Settings.objects.update(**saved)
            refresh_system_settings_cache()

        self.addCleanup(restore)
        self.client.force_login(self.admin)
        for jira, github in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(jira=jira, github=github):
                System_Settings.objects.update(enable_ui_table_based_searching=True, enable_jira=jira,
                                               enable_github=github)
                refresh_system_settings_cache()
                html = self.client.get(reverse("product"), {"name": "AH ", "page_size": 25}).content.decode()
                head = re.search(r'<table id="products".*?<thead>(.*?)</thead>', html, re.DOTALL).group(1)
                headers = [" ".join(re.sub(r"<[^>]+>", " ", th).split())
                           for th in re.findall(r"<th[^>]*>(.*?)</th>", head, re.DOTALL)]
                config = re.search(r'"columns": \[(.*?)\],\s*order:', html, re.DOTALL).group(1)
                entries = dict(re.findall(r'\{ "data": "(\w+)"([^}]*)', config))
                self.assertEqual(len(headers), len(entries), (headers, list(entries)))
                self.assertEqual(jira, "Jira" in headers)
                self.assertEqual(github, "GitHub" in headers)
                for key, header in (("parent_asset", "Parent Asset"), ("child_assets", "Child Assets")):
                    self.assertIn(header, headers[list(entries).index(key)])
                    self.assertIn('"orderable": false', entries[key])  # sorted by the server (dojo_sort)

    def test_asset_detail_shows_parent_children_and_counts(self):
        self.client.force_login(self.admin)
        html = self.client.get(reverse("view_product", args=[self.branch.id])).content.decode()
        self.assertIn(f'<a href="{reverse("view_product", args=[self.root.id])}">AH Root</a>', html)
        self.assertIn(f'{reverse("pro_asset_hierarchy")}?assets={self.branch.id}', html)
        self.assertIn('aria-label="2 direct findings"', html)
        self.assertIn('aria-label="3 indirect findings"', html)
        html = self.client.get(reverse("view_product", args=[self.root.id])).content.decode()
        self.assertIn('aria-label="9 indirect findings"', html)

    def test_nav_has_hierarchy_under_assets(self):
        assets = next(item for section in registry() for item in section.items if item.key == "assets")
        self.assertEqual(["assets.hierarchy", "assets.change_plans", "assets.all", "assets.needs_attention"],
                         [child.key for child in assets.children])
        self.assertEqual(("pro_asset_hierarchy",), assets.children[0].url_names)
        self.assertEqual((("pro_hierarchy_plans",), "fa-list-check"), (assets.children[1].url_names,
                                                                       assets.children[1].icon))


class HierarchyFormTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, HierarchyWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        # One member per Organization: with two, the OSS form's Organization choices (an authorized queryset OR'd
        # with the current Organization) hold duplicates and the form fails with MultipleObjectsReturned, a
        # pre-existing OSS defect that has nothing to do with the hierarchy.
        cls.org1.authorized_users.remove(cls.reader)

    def form_data(self, product, **overrides):
        data = {"name": product.name, "description": product.description, "prod_type": product.prod_type_id,
                "sla_configuration": product.sla_configuration_id, "business_criticality": "",
                "platform": "", "lifecycle": "", "origin": "", "user_records": "", "revenue": "",
                "enable_product_tag_inheritance": "", "enable_simple_risk_acceptance": "",
                "enable_full_risk_acceptance": "on", "pro_parent": self.parent_of(product) or "",
                "product_manager": product.product_manager_id or ""}
        data.update(overrides)
        return {k: v for k, v in data.items() if v is not None}

    def edit(self, user, product, **overrides):
        self.client.force_login(user)
        return self.client.post(reverse("edit_product", args=[product.id]), self.form_data(product, **overrides))

    def test_parent_field_saves_through_services(self):
        self.client.force_login(self.editor)
        response = self.client.post(reverse("new_product"), {
            "name": "AH New", "description": "n", "prod_type": self.org1.id,
            "sla_configuration": self.root.sla_configuration_id, "pro_parent": self.leaf.id,
            "enable_full_risk_acceptance": "on"})
        self.assertEqual(302, response.status_code)
        new = Product.objects.get(name="AH New")
        self.assertEqual(self.leaf.id, self.parent_of(new))
        # Clearing the field detaches Branch and keeps Leaf under it.
        self.assertEqual(302, self.edit(self.editor, self.branch, pro_parent="").status_code)
        self.assertIsNone(self.parent_of(self.branch))
        self.assertEqual(self.branch.id, self.parent_of(self.leaf))
        # A parent in another Organization, or below the asset, is refused and nothing changes.
        response = self.edit(self.editor, self.spare, pro_parent=self.other.id)
        self.assertEqual(200, response.status_code)
        self.assertIn("cannot cross organizations", str(response.context["form"].errors["pro_parent"]))
        response = self.edit(self.editor, self.branch, pro_parent=self.leaf.id)  # Leaf is Branch's child
        self.assertEqual(200, response.status_code)
        self.assertIn("pro_parent", response.context["form"].errors)
        self.assertIsNone(self.parent_of(self.branch))
        self.assertIsNone(self.parent_of(self.spare))

    def test_org_change_moves_children_along(self):
        response = self.edit(self.editor, self.branch, prod_type=self.org2.id, pro_move_children="on")
        self.assertEqual(302, response.status_code)
        self.assertEqual(self.org2.id, Product.objects.get(id=self.branch.id).prod_type_id)
        self.assertEqual(self.org2.id, Product.objects.get(id=self.leaf.id).prod_type_id)
        self.assertEqual(self.branch.id, self.parent_of(self.leaf))  # links inside the subtree are kept
        self.assertIsNone(self.parent_of(self.branch))  # the crossing link to Root is removed

    def test_org_change_drops_crossing_links_and_notifies(self):
        with patch("dojo.pro.hierarchy.services.create_notification") as notify, \
                self.captureOnCommitCallbacks(execute=True):
            response = self.edit(self.editor, self.branch, prod_type=self.org2.id)  # Move Children Along unticked
        self.assertEqual(302, response.status_code)
        self.assertEqual(self.org2.id, Product.objects.get(id=self.branch.id).prod_type_id)
        self.assertEqual(self.org1.id, Product.objects.get(id=self.leaf.id).prod_type_id)  # stays behind
        self.assertIsNone(self.parent_of(self.branch))
        self.assertIsNone(self.parent_of(self.leaf))  # a top-level asset in Organization One
        notify.assert_called_once()
        self.assertEqual(["ah-owner"], notify.call_args.kwargs["recipients"])
        # Any other save path (here a plain ORM save) also drops the crossing link.
        self.leaf.refresh_from_db()
        services.set_parent(self.spare, self.leaf, user=None)
        self.spare.prod_type = self.org2
        self.spare.save()
        self.assertIsNone(self.parent_of(self.spare))

    def test_parent_the_user_cannot_edit_is_kept(self):
        # Partial may edit Branch only: its parent Root is hidden from them. The field is locked, Root is not named,
        # and saving the asset keeps the link.
        self.branch.authorized_users.add(self.partial)
        self.client.force_login(self.partial)
        page = self.client.get(reverse("edit_product", args=[self.branch.id]))
        self.assertTrue(page.context["form"].fields["pro_parent"].disabled)
        self.assertNotIn("AH Root", page.content.decode())
        response = self.edit(self.partial, self.branch, name="AH Branch renamed", pro_parent="")
        self.assertEqual(302, response.status_code)
        self.assertEqual("AH Branch renamed", Product.objects.get(id=self.branch.id).name)
        self.assertEqual(self.root.id, self.parent_of(self.branch))

    def test_org_move_requires_edit_on_every_descendant(self):
        # Partial may edit Branch, its parent Root and the destination, but not Leaf (Branch's child): taking the
        # subtree along needs edit on every asset in it.
        self.branch.authorized_users.add(self.partial)
        self.root.authorized_users.add(self.partial)
        self.org2.authorized_users.add(self.partial)
        response = self.edit(self.partial, self.branch, prod_type=self.org2.id, pro_move_children="on")
        self.assertEqual(200, response.status_code)
        self.assertIn("No permission to edit this asset.", str(response.context["form"].errors))
        self.assertEqual(self.org1.id, Product.objects.get(id=self.branch.id).prod_type_id)
        self.assertEqual(self.root.id, self.parent_of(self.branch))

    def all_links(self):
        return {(s, r, t) for s, r, t in AssetLink.objects.values_list("source__name", "relationship", "target__name")}

    def test_unchecked_move_refused_when_a_child_is_not_editable(self):
        # Partial may edit Branch, its parent Root and the destination, but not Leaf (Branch's child, hidden to them).
        for product in (self.branch, self.root):
            product.authorized_users.add(self.partial)
        self.org2.authorized_users.add(self.partial)
        before = self.all_links()
        response = self.edit(self.partial, self.branch, prod_type=self.org2.id, pro_parent="")
        self.assertEqual(200, response.status_code)
        self.assertIn("No permission to edit this asset.", str(response.context["form"].errors["prod_type"]))
        # The service refuses too, and so does any other save of the asset by that user (a 403 for a request).
        with self.assertRaisesMessage(services.HierarchyPermissionError, "No permission to edit this asset."):
            services.move_to_organization(self.branch, self.org2, move_children=False, user=self.partial)
        branch = Product.objects.get(id=self.branch.id)
        branch.prod_type = self.org2
        with impersonate(self.partial), self.assertRaises(PermissionDenied):
            branch.save()
        self.assertEqual(self.org1.id, Product.objects.get(id=self.branch.id).prod_type_id)
        self.assertEqual(before, self.all_links())

    def test_move_refused_when_a_linked_asset_is_not_editable(self):
        # A link of another type counts as well: Branch contains Spare, which Partial may not edit.
        services.add_link(self.branch, self.spare, Relationship.CONTAINS)
        for product in (self.branch, self.root, self.leaf):
            product.authorized_users.add(self.partial)
        self.org2.authorized_users.add(self.partial)
        before = self.all_links()
        response = self.edit(self.partial, self.branch, prod_type=self.org2.id, pro_move_children="on")
        self.assertEqual(200, response.status_code)
        self.assertIn("No permission to edit this asset.", str(response.context["form"].errors))
        self.assertEqual(self.org1.id, Product.objects.get(id=self.branch.id).prod_type_id)
        self.assertEqual(self.org1.id, Product.objects.get(id=self.leaf.id).prod_type_id)
        self.assertEqual(before, self.all_links())

    def test_unchecked_move_removes_crossing_links_of_every_type(self):
        for product in (self.root, self.branch, self.leaf, self.spare, self.base):
            product.authorized_users.add(self.owner)  # the owner may view every asset named below
        services.add_link(self.branch, self.spare, Relationship.CONTAINS)
        services.add_link(self.branch, self.base, Relationship.DERIVED_FROM)
        services.add_link(self.spare, self.branch, Relationship.DEPLOYS_TO)
        with patch("dojo.pro.hierarchy.services.create_notification") as notify, \
                self.captureOnCommitCallbacks(execute=True):
            response = self.edit(self.editor, self.branch, prod_type=self.org2.id)  # Move Children Along unticked
        self.assertEqual(302, response.status_code)
        # Every link between Branch and an asset left in Organization One is gone; the others are untouched.
        self.assertEqual({("AH Root", "contains", "AH Contained"), ("AH Root", "derived_from", "AH Base")},
                         self.all_links())
        description = notify.call_args.kwargs["description"]
        for text in ("AH Root parent AH Branch", "AH Branch parent AH Leaf", "AH Branch contains AH Spare",
                     "AH Branch derived from AH Base", "AH Spare deploys to AH Branch"):
            self.assertIn(text, description)

    def test_move_notification_names_only_what_each_owner_can_see(self):
        # The owner (Branch's asset manager) may view Branch only: Root and Leaf are not named to them.
        self.branch.authorized_users.add(self.owner)
        with patch("dojo.pro.hierarchy.services.create_notification") as notify, \
                self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(302, self.edit(self.editor, self.branch, prod_type=self.org2.id).status_code)
        notify.assert_called_once()
        description = notify.call_args.kwargs["description"]
        self.assertEqual(["ah-owner"], notify.call_args.kwargs["recipients"])
        self.assertIn("AH Branch moved", description)
        self.assertNotIn("AH Root", description)
        self.assertNotIn("AH Leaf", description)
        self.assertIn("2 other links, to assets you cannot see, were removed as well.", description)

    def test_move_notification_links_only_to_assets_the_owner_can_see(self):
        # Leaf's owner may view Leaf only, so not the moved Branch; Branch's owner may view Branch only.
        leaf_owner = Dojo_User.objects.create(username="ah-leaf-owner")
        Product.objects.filter(id=self.leaf.id).update(product_manager=leaf_owner)
        self.leaf.authorized_users.add(leaf_owner)
        self.branch.authorized_users.add(self.owner)
        with patch("dojo.pro.hierarchy.services.create_notification") as notify, \
                self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(302, self.edit(self.editor, self.branch, prod_type=self.org2.id).status_code)
        sent = {call.kwargs["recipients"][0]: call.kwargs for call in notify.call_args_list}
        self.assertEqual({"ah-leaf-owner", "ah-owner"}, set(sent))
        self.assertEqual(reverse("view_product", args=[self.branch.id]), sent["ah-owner"]["url"])
        hidden = sent["ah-leaf-owner"]
        self.assertEqual(reverse("view_product", args=[self.leaf.id]), hidden["url"])
        # Every field, and every channel's rendering of them, is free of the moved asset's name, id and link.
        system_settings = System_Settings.objects.get()
        rendered = [str(value) for value in hidden.values()]
        rendered += [render_to_string(f"notifications/{channel}/other.tpl",
                                      {**hidden, "user": leaf_owner, "system_settings": system_settings})
                     for channel in ("alert", "mail", "slack", "msteams", "webhooks")]
        branch_url = reverse("view_product", args=[self.branch.id])
        for text in rendered:
            self.assertNotIn("AH Branch", text)
            self.assertNotIn(branch_url, text)
            # The id as a number of its own, outside the count of hidden links (which may be the same digits).
            without_count = re.sub(r"\b\d+ other links, to assets you cannot see\b", "", text)
            self.assertIsNone(re.search(rf"(?<!\d){self.branch.id}(?!\d)", without_count), text)

    def test_move_with_children_keeps_inner_links_and_removes_outer_ones(self):
        services.add_link(self.branch, self.leaf, Relationship.CONTAINS)       # inside the moving subtree: kept
        services.add_link(self.leaf, self.spare, Relationship.DERIVED_FROM)    # to an asset left behind: removed
        services.add_link(self.spare, self.leaf, Relationship.DEPLOYS_TO)      # from an asset left behind: removed
        response = self.edit(self.editor, self.root, prod_type=self.org2.id, pro_move_children="on")
        self.assertEqual(302, response.status_code)
        for product in (self.root, self.branch, self.leaf):
            self.assertEqual(self.org2.id, Product.objects.get(id=product.id).prod_type_id)
        # Root's contains / derived_from links to Contained and Base (left in Organization One) are removed too.
        self.assertEqual({("AH Root", "parent", "AH Branch"), ("AH Branch", "parent", "AH Leaf"),
                          ("AH Branch", "contains", "AH Leaf")}, self.all_links())

    def statements_of(self, call):
        """Run ``call``; return [(sql, savepoint stack when it ran)] (the pattern of test_sensei_agent)."""
        statements = []

        def record(execute, sql, params, many, context):
            statements.append((sql, tuple(connection.savepoint_ids)))
            return execute(sql, params, many, context)

        with connection.execute_wrapper(record):
            call()
        return statements

    def test_organization_move_locks_before_the_check_and_holds_through_cleanup(self):
        def move():
            self.assertEqual(302, self.edit(self.editor, self.branch, prod_type=self.org2.id).status_code)

        statements = self.statements_of(move)
        sqls = [sql for sql, _stack in statements]
        update = next(i for i, sql in enumerate(sqls) if sql.startswith('UPDATE "dojo_product" SET'))
        lock = next((i for i, sql in enumerate(sqls[:update])
                     if "FOR UPDATE" in sql and "dojo_product_type" in sql), None)
        self.assertIsNotNone(lock, "the Organization rows are not locked before the asset is saved")
        # Under the lock and before the save: the permission check reads the links the move would remove.
        self.assertTrue(any("pro_hierarchy_assetlink" in sql for sql in sqls[lock:update]))
        delete = next(i for i, sql in enumerate(sqls) if sql.startswith('DELETE FROM "pro_hierarchy_assetlink"'))
        self.assertLess(update, delete)
        # One transaction from the lock to the cleanup: every statement in between runs inside the lock's savepoint.
        base = statements[lock][1]
        self.assertTrue(base, "the lock is not taken inside a transaction")
        for sql, stack in statements[lock:delete + 1]:
            self.assertEqual(base, stack[:len(base)], sql)
        self.assertIsNone(self.parent_of(self.branch))

    def test_link_added_after_validation_refuses_the_move(self):
        # Partial may edit Branch, Root, Leaf and the destination: the form validates an unticked move.
        for product in (self.branch, self.root, self.leaf):
            product.authorized_users.add(self.partial)
        self.org2.authorized_users.add(self.partial)
        with impersonate(self.partial):
            form = ProductForm(self.form_data(self.branch, prod_type=self.org2.id, pro_parent=""),
                               instance=Product.objects.get(id=self.branch.id))
            self.assertTrue(form.is_valid(), form.errors)
            # Before the save, another caller links Branch to Spare, which Partial may not edit.
            services.add_link(self.branch, self.spare, Relationship.CONTAINS)
            before = self.all_links()
            with CaptureQueriesContext(connection) as ctx, self.assertRaises(PermissionDenied):
                form.save()
        self.assertEqual([], [q["sql"] for q in ctx.captured_queries if q["sql"].startswith('UPDATE "dojo_product" ')])
        self.assertEqual(self.org1.id, Product.objects.get(id=self.branch.id).prod_type_id)
        self.assertEqual(before, self.all_links())

    def test_link_added_after_the_pre_save_check_is_caught_under_the_lock(self):
        """The post-save cleanup re-checks under the lock; a refusal rolls back the transaction the save runs in."""
        for product in (self.branch, self.root, self.leaf):
            product.authorized_users.add(self.partial)
        self.org2.authorized_users.add(self.partial)

        def link_after_the_check(sender, instance, **kwargs):  # runs after the hierarchy pre_save receiver
            if instance.pk == self.branch.id:
                services.add_link(self.branch, self.spare, Relationship.CONTAINS)

        pre_save.connect(link_after_the_check, sender=Product, dispatch_uid="ah_test_link_after_the_check")
        self.addCleanup(pre_save.disconnect, sender=Product, dispatch_uid="ah_test_link_after_the_check")
        branch = Product.objects.get(id=self.branch.id)
        branch.prod_type = self.org2
        with impersonate(self.partial), self.assertRaises(PermissionDenied), transaction.atomic():
            branch.save()  # every known caller saves a move in a transaction (form, API v2 / v3, admin)
        pre_save.disconnect(sender=Product, dispatch_uid="ah_test_link_after_the_check")
        self.assertEqual(self.org1.id, Product.objects.get(id=self.branch.id).prod_type_id)  # rolled back
        # Nothing was removed: the rollback also takes back the link the receiver added in the same transaction.
        self.assertEqual({("AH Root", "parent", "AH Branch"), ("AH Branch", "parent", "AH Leaf"),
                          ("AH Root", "contains", "AH Contained"), ("AH Root", "derived_from", "AH Base")},
                         self.all_links())

    def update_stack(self, call):
        """Savepoint depth of the test before ``call``, and of the asset UPDATE ``call`` runs."""
        base = len(connection.savepoint_ids)
        statements = self.statements_of(call)
        return base, next(len(stack) for sql, stack in statements if sql.startswith('UPDATE "dojo_product" SET'))

    def test_api_v2_moves_a_linked_asset_in_one_transaction(self):
        api = APIClient()
        api.force_authenticate(self.editor)
        url = reverse("product-detail", args=[self.branch.id])
        base, update = self.update_stack(lambda: self.assertEqual(
            200, api.patch(url, {"prod_type": self.org2.id}, format="json").status_code))
        self.assertGreater(update, base, "the API v2 update does not run in its own transaction")
        self.assertEqual(self.org2.id, Product.objects.get(id=self.branch.id).prod_type_id)
        self.assertIsNone(self.parent_of(self.branch))
        self.assertIsNone(self.parent_of(self.leaf))

    def test_api_v2_move_refused_without_edit_on_a_linked_asset(self):
        # Partial may edit Branch, Root and the destination, not Leaf (Branch's child): 403 and nothing changes.
        for product in (self.branch, self.root):
            product.authorized_users.add(self.partial)
        self.org2.authorized_users.remove(self.editor)  # one member per Organization (the OSS duplicate-choices bug)
        self.org2.authorized_users.add(self.partial)
        before = self.all_links()
        api = APIClient()
        api.force_authenticate(self.partial)
        response = api.patch(reverse("product-detail", args=[self.branch.id]), {"prod_type": self.org2.id},
                             format="json")
        self.assertEqual(403, response.status_code, response.content)
        self.assertEqual(self.org1.id, Product.objects.get(id=self.branch.id).prod_type_id)
        self.assertEqual(before, self.all_links())

    def test_api_v3_moves_a_linked_asset_in_one_transaction_or_refuses(self):
        for product in (self.branch, self.root):
            product.authorized_users.add(self.partial)
        self.org2.authorized_users.add(self.partial)
        before = self.all_links()
        url = f"/api/v3/assets/{self.branch.id}"
        self.client.force_login(self.partial)
        response = self.client.patch(url, {"organization": self.org2.id}, content_type="application/json")
        self.assertEqual(403, response.status_code, response.content)
        self.assertEqual(self.org1.id, Product.objects.get(id=self.branch.id).prod_type_id)
        self.assertEqual(before, self.all_links())
        self.client.force_login(self.editor)
        base, update = self.update_stack(lambda: self.assertEqual(200, self.client.patch(
            url, {"organization": self.org2.id}, content_type="application/json").status_code))
        self.assertGreater(update, base, "the API v3 update does not run in its own transaction")
        self.assertEqual(self.org2.id, Product.objects.get(id=self.branch.id).prod_type_id)
        self.assertIsNone(self.parent_of(self.branch))
        self.assertIsNone(self.parent_of(self.leaf))

    def admin_move(self, user):
        """Django admin change form for Branch, Organization set to Organization Two (admin mounted for the test)."""
        url = f"/admin/dojo/product/{self.branch.id}/change/"
        self.client.force_login(self.admin)  # the form's current values, read as the superuser
        form = self.client.get(url).context["adminform"].form
        data = {}
        for name in form.fields:
            value = form[name].value()
            if value is None or value is False:
                continue
            data[name] = [str(v) for v in value] if isinstance(value, list | tuple) else value
        data["prod_type"] = self.org2.id
        self.client.force_login(user)
        return self.client.post(url, data)

    @override_settings(ROOT_URLCONF="unittests.pro.admin_login_urls")
    def test_admin_moves_a_linked_asset_in_one_transaction(self):
        base, update = self.update_stack(lambda: self.assertEqual(302, self.admin_move(self.admin).status_code))
        self.assertGreater(update, base, "the admin change does not run in its own transaction")
        self.assertEqual(self.org2.id, Product.objects.get(id=self.branch.id).prod_type_id)
        self.assertIsNone(self.parent_of(self.branch))
        self.assertIsNone(self.parent_of(self.leaf))


class HierarchyAutocommitTest(SimpleTestCase):

    """
    Saves outside any transaction (autocommit), as an unknown caller would make them. A TestCase cannot do this (it
    wraps every test in a transaction) and a TransactionTestCase's flush would empty the shared --keepdb test database,
    so these tests commit their own rows and remove them afterwards (the pattern of test_dedupe_delete_commit_race).
    """

    databases = {"default"}

    def setUp(self):
        super().setUp()
        suffix = uuid.uuid4().hex[:10]
        self.notifications_before = set(Notifications.objects.values_list("id", flat=True))
        self.org1 = Product_Type.objects.create(name=f"AH Auto One {suffix}")
        self.org2 = Product_Type.objects.create(name=f"AH Auto Two {suffix}")
        self.parent = Product.objects.create(name=f"AH Auto Parent {suffix}", prod_type=self.org1, description="p")
        self.child = Product.objects.create(name=f"AH Auto Child {suffix}", prod_type=self.org1, description="c")
        self.loner = Product.objects.create(name=f"AH Auto Loner {suffix}", prod_type=self.org1, description="l")
        services.set_parent(self.child, self.parent, user=None)
        self.addCleanup(self.remove_rows)

    def remove_rows(self):
        ids = [self.parent.id, self.child.id, self.loner.id]
        AssetLink.objects.filter(Q(source_id__in=ids) | Q(target_id__in=ids)).delete()
        AssetLink.pgh_event_models["delete"].objects.filter(
            Q(source_id__in=ids) | Q(target_id__in=ids)).delete()
        Product.objects.filter(id__in=ids).delete()
        Product_Type.objects.filter(id__in=[self.org1.id, self.org2.id]).delete()
        Notifications.objects.exclude(id__in=self.notifications_before).delete()

    def test_autocommit_move_of_a_linked_asset_is_refused_before_the_update(self):
        self.assertFalse(connection.in_atomic_block)
        child = Product.objects.get(id=self.child.id)
        child.prod_type = self.org2
        with CaptureQueriesContext(connection) as ctx, \
                self.assertRaisesMessage(services.HierarchyTransactionRequiredError, "must run in a database transaction"):
            child.save()
        self.assertEqual([], [q["sql"] for q in ctx.captured_queries if q["sql"].startswith('UPDATE "dojo_product" ')])
        self.assertEqual(self.org1.id, Product.objects.get(id=self.child.id).prod_type_id)
        self.assertEqual(self.parent.id, AssetLink.objects.get(relationship="parent", target_id=self.child.id).source_id)

    def test_autocommit_move_of_an_unlinked_asset_is_refused_before_the_update(self):
        # Unlinked when the save starts is not enough: a link can appear before the UPDATE, so every move is refused.
        loner = Product.objects.get(id=self.loner.id)
        loner.prod_type = self.org2
        with CaptureQueriesContext(connection) as ctx, \
                self.assertRaisesMessage(services.HierarchyTransactionRequiredError, "must run in a database transaction"):
            loner.save()
        self.assertEqual([], [q["sql"] for q in ctx.captured_queries if q["sql"].startswith('UPDATE "dojo_product" ')])
        self.assertEqual(self.org1.id, Product.objects.get(id=self.loner.id).prod_type_id)

    def test_autocommit_creation_of_an_asset_still_works(self):
        self.assertFalse(connection.in_atomic_block)
        created = Product.objects.create(name=f"{self.loner.name} new", prod_type=self.org2, description="n")
        self.addCleanup(Product.objects.filter(id=created.id).delete)
        self.assertEqual(self.org2.id, Product.objects.get(id=created.id).prod_type_id)
        # An ordinary save of an existing asset (no Organization change) is not affected either.
        loner = Product.objects.get(id=self.loner.id)
        loner.description = "edited"
        loner.save()
        self.assertEqual("edited", Product.objects.get(id=self.loner.id).description)


class InsightsIncludeChildAssetsTest(HierarchyWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def findings(self, **params):
        form = InsightsFilterForm(self.query(**params), user=self.admin)
        self.assertTrue(form.is_valid(), form.errors)
        return InsightScope(user=self.admin, filters=form.filters).findings.filter(active=True).count(), form

    def query(self, **params):
        query = QueryDict(mutable=True)
        query["products"] = str(self.root.id)
        for key, value in params.items():
            query[key] = value
        return query

    def test_include_child_assets_switch(self):
        off, form = self.findings()
        self.assertEqual(1, off)  # Root's own active finding only: the switch is off by default
        self.assertNotIn("include_child_assets", form.filters.as_params())
        on, form = self.findings(include_child_assets="true")
        self.assertEqual(1 + 2 + 3 + 4, on)  # plus Branch, Leaf and Contained; Base (derived_from) is not a child
        self.assertEqual("true", form.filters.as_params()["include_child_assets"])
        self.assertEqual(str(self.root.id), form.filters.as_params()["products"])  # the selection itself is kept
        invalid = InsightsFilterForm(self.query(include_child_assets="maybe"), user=self.admin)
        self.assertFalse(invalid.is_valid())
