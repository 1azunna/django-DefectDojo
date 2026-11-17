"""
Attack Surface, part 2: All Dependencies (derived from findings, merged with hand-entered Dependency records, with
New / Edit / Delete Dependency and the Set Support Metadata bulk action), All Source Code and their nav items.
"""
import json
import re
from itertools import starmap

from django.contrib.messages import get_messages
from django.db import connection
from django.db.models import Count, Min, Q
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.models import Dojo_User, Finding, Product, Product_Type, Test_Type
from dojo.pro.attack_surface.models import Dependency, DependencyAsset, DependencyFinding
from dojo.pro.attack_surface.purl import component_purl, purl
from dojo.pro.explorer.queries import dependencies_breakdown
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin
from unittests.pro.test_attack_surface_locations import AttackSurfaceWorld

# Unanchored: pghistory prefixes every write with its own "SELECT set_config(...)" in the same statement.
WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)", re.IGNORECASE)
TIMEOUT_TEXT = "The page took too long to load and was stopped."
# Everything only the Bravo side (hidden from the owner) knows. Compared case-insensitively: Finding.save title-cases.
SECRETS = ("AS2 Bravo Secret", "AS2 bravo secret finding", "libbravo-secret", "bravo-internal", "BravoSupplierSecret",
           "bravo-secret-tag", "SharedSupplierSecret", "shared-secret-tag", "secret/bravo_secret.py", "orphan-secret")


def token(identity):
    return json.dumps(list(identity))


class InventoryWorld(AttackSurfaceWorld):

    """
    Org One holds Alpha (the owner's and the reader's asset); Org Two holds Bravo, which only the superuser sees.
    Findings report components libalpha@1.0 (Alpha only), libshared@2.0 (Alpha and Bravo) and libbravo-secret@9.9
    (Bravo only). Dependency records: support metadata on libalpha (Alpha's alone), on libshared (shared) and on
    libbravo-secret (Bravo's alone); a hand-entered npm package tied to Alpha, one tied to Bravo, and one tied to
    nothing.
    """

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="as2-admin", is_superuser=True, is_staff=True)
        cls.owner = Dojo_User.objects.create(username="as2-owner")
        cls.reader = Dojo_User.objects.create(username="as2-reader")
        cls.outsider = Dojo_User.objects.create(username="as2-outsider")
        cls.test_type, _ = Test_Type.objects.get_or_create(name="AS2 Unit Scan")
        org1 = Product_Type.objects.create(name="AS2 Org One")
        org2 = Product_Type.objects.create(name="AS2 Org Two")
        cls.alpha = Product.objects.create(name="AS2 Alpha", prod_type=org1, description="a")
        cls.bravo = Product.objects.create(name="AS2 Bravo Secret", prod_type=org2, description="b")
        cls.alpha.authorized_users.add(cls.owner, cls.reader)
        cls.alpha_test = cls.make_test(cls.alpha)
        cls.bravo_test = cls.make_test(cls.bravo)
        cls.fa1 = cls.finding(cls.alpha_test, "AS2 alpha one", "High", ("libalpha", "1.0"), "src/app.py", 10)
        cls.fa2 = cls.finding(cls.alpha_test, "AS2 alpha two", "Critical", ("libalpha", "1.0"), "src/app.py", 10)
        cls.fa3 = cls.finding(cls.alpha_test, "AS2 alpha closed", "Low", ("libalpha", "1.0"), "src/app.py", 20,
                              active=False)
        cls.fa4 = cls.finding(cls.alpha_test, "AS2 alpha shared", "Medium", ("libshared", "2.0"), "src/shared.py")
        cls.fa_none = cls.finding(cls.alpha_test, "AS2 alpha no component", "Info")
        cls.fb1 = cls.finding(cls.bravo_test, "AS2 bravo shared", "Critical", ("libshared", "2.0"), "src/shared.py")
        cls.fb2 = cls.finding(cls.bravo_test, "AS2 bravo secret finding", "Critical", ("libbravo-secret", "9.9"),
                              "secret/bravo_secret.py", 1)
        cls.alpha_meta = Dependency.objects.create(name="libalpha", version="1.0", supplier_name="AlphaSupplier",
                                                   support_level="actively_maintained", tags=["alpha-tag"])
        cls.shared_meta = Dependency.objects.create(name="libshared", version="2.0", supplier_name="SharedSupplierSecret",
                                                    support_level="end_of_life", tags=["shared-secret-tag"])
        cls.bravo_meta = Dependency.objects.create(name="libbravo-secret", version="9.9",
                                                   supplier_name="BravoSupplierSecret", support_level="unsupported",
                                                   tags=["bravo-secret-tag"])
        cls.npm_alpha = Dependency.objects.create(purl_type="npm", namespace="@acme", name="widget", version="3.1",
                                                  qualifiers="os=linux", subpath="lib/index.js")
        DependencyAsset.objects.create(dependency=cls.npm_alpha, product=cls.alpha)
        DependencyFinding.objects.create(dependency=cls.npm_alpha, finding=cls.fa1)
        cls.npm_bravo = Dependency.objects.create(purl_type="npm", name="bravo-internal", version="1.0",
                                                  supplier_name="BravoSupplierSecret")
        DependencyAsset.objects.create(dependency=cls.npm_bravo, product=cls.bravo)
        DependencyFinding.objects.create(dependency=cls.npm_bravo, finding=cls.fb2)
        cls.untied = Dependency.objects.create(purl_type="pypi", name="orphan-secret", version="0.1")

    @classmethod
    def finding(cls, test, title, severity, component=(None, None), path=None, line=None, *, active=True):
        finding = Finding(test=test, title=title, severity=severity, reporter=cls.admin, active=active,
                          verified=True, description="d", mitigation="m", impact="i", component_name=component[0],
                          component_version=component[1], file_path=path, line=line)
        finding.save_no_options()
        return finding

    def rows(self, user, **params):
        response = self.get(user, "pro_dependencies", data=params)
        self.assertEqual(200, response.status_code)
        return {row["purl"]: row for row in response.context["rows"]}

    def code(self, user, **params):
        response = self.get(user, "pro_code_locations", data=params)
        self.assertEqual(200, response.status_code)
        return {(row["file_path"], row["line"]): row for row in response.context["page"]}

    def row_html(self, content, value):
        """The <tr> of the list row whose pURL is ``value``."""
        start = content.index(f'data-dependency-key="{value}"')
        return content[start:content.index("</tr>", start)]

    def assert_no_secrets(self, content, *, allowed=()):
        for secret in SECRETS:
            if secret not in allowed:
                self.assertNotIn(secret.lower(), content.lower())

    def post(self, user, name, *args, data=None):
        self.client.cookies.pop("messages", None)  # each response's messages only, not an earlier request's
        return super().post(user, name, *args, data=data)

    def messages(self, response):
        return [str(message) for message in get_messages(response.wsgi_request)]


LIBALPHA = "pkg:generic/libalpha@1.0"
LIBSHARED = "pkg:generic/libshared@2.0"
LIBBRAVO = "pkg:generic/libbravo-secret@9.9"
NPM_ALPHA = "pkg:npm/@acme/widget@3.1?os=linux#lib/index.js"
NPM_BRAVO = "pkg:npm/bravo-internal@1.0"
ORPHAN = "pkg:pypi/orphan-secret@0.1"


class AttackSurfaceDependenciesTest(InventoryWorld, PinnedMfaClockMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_dependencies_scoped_to_user(self):
        self.assertEqual({LIBALPHA, LIBSHARED, NPM_ALPHA}, set(self.rows(self.owner)))
        self.assertEqual({LIBALPHA, LIBSHARED, LIBBRAVO, NPM_ALPHA, NPM_BRAVO, ORPHAN}, set(self.rows(self.admin)))
        self.assertEqual({}, self.rows(self.outsider))
        self.assert_no_secrets(self.get(self.owner, "pro_dependencies").content.decode())
        # Counts match a direct aggregate over the user's own findings, never Bravo's.
        for user in (self.owner, self.admin):
            mine = get_authorized_findings(Permissions.Finding_View, user=user)
            for name in ("libalpha", "libshared"):
                with self.subTest(user=user.username, component=name):
                    direct = mine.filter(component_name=name).aggregate(
                        total=Count("id"), n_active=Count("id", filter=Q(active=True)),
                        assets=Count("test__engagement__product", distinct=True),
                        worst=Min("numerical_severity", filter=Q(active=True)))
                    row = self.rows(user)[component_purl(name, {"libalpha": "1.0", "libshared": "2.0"}[name])]
                    self.assertEqual((direct["total"], direct["n_active"], direct["total"] - direct["n_active"],
                                      direct["assets"], direct["worst"]),
                                     (row["total_findings"], row["active_findings"], row["mitigated_findings"],
                                      row["total_assets"], row["worst"]))
        owner = self.rows(self.owner)
        self.assertEqual((3, 2, 1, 1, "Active", "S0"), (owner[LIBALPHA]["total_findings"],
                                                        owner[LIBALPHA]["active_findings"],
                                                        owner[LIBALPHA]["mitigated_findings"],
                                                        owner[LIBALPHA]["total_assets"],
                                                        owner[LIBALPHA]["overall_status"], owner[LIBALPHA]["worst"]))
        self.assertEqual((1, 1), (owner[LIBSHARED]["total_findings"], owner[LIBSHARED]["total_assets"]))
        self.assertEqual((2, 2), (self.rows(self.admin)[LIBSHARED]["total_findings"],
                                  self.rows(self.admin)[LIBSHARED]["total_assets"]))
        # The hand-entered npm package counts its tied finding and asset.
        self.assertEqual((1, 1, 1), (owner[NPM_ALPHA]["total_findings"], owner[NPM_ALPHA]["total_assets"],
                                     owner[NPM_ALPHA]["active_assets"]))

    def test_derived_and_manual_rows_merge_without_duplicates(self):
        admin = self.rows(self.admin)
        self.assertEqual(6, len(admin))
        self.assertEqual(6, self.get(self.admin, "pro_dependencies").context["total"])
        self.assertEqual(self.alpha_meta.id, admin[LIBALPHA]["dependency_id"])
        self.assertEqual(3, admin[LIBALPHA]["total_findings"])
        # A finding tied by hand to a derived identity joins that row; one already reporting it is counted once.
        DependencyFinding.objects.create(dependency=self.alpha_meta, finding=self.fa1)
        DependencyFinding.objects.create(dependency=self.alpha_meta, finding=self.fa4)
        owner = self.rows(self.owner)
        self.assertEqual(3, len(owner))
        self.assertEqual((4, 3), (owner[LIBALPHA]["total_findings"], owner[LIBALPHA]["active_findings"]))
        self.assertEqual(3, self.get(self.owner, "pro_dependencies").context["total"])
        # A derived identity with no record has no ID.
        plain = self.finding(self.alpha_test, "AS2 plain", "Low", ("libplain", "0.1"))
        row = self.rows(self.owner)[component_purl("libplain", "0.1")]
        self.assertIsNone(row["dependency_id"])
        self.assertEqual((1, 1), (row["total_findings"], row["total_assets"]))
        self.assertTrue(plain.active)

    def test_purl_matches_explorer_panel(self):
        alpha = Finding.objects.filter(test__engagement__product=self.alpha)
        panel, _truncated = dependencies_breakdown(alpha)
        rows = self.rows(self.owner)
        for entry in panel:
            with self.subTest(purl=entry["purl"]):
                self.assertIn(entry["purl"], rows)
                self.assertEqual(entry["purl_type"], rows[entry["purl"]]["p_type"])
        self.assertEqual({LIBALPHA, LIBSHARED}, {entry["purl"] for entry in panel})
        self.assertEqual("pkg:generic/x", component_purl("x", None))
        self.assertEqual("pkg:generic/x@1", component_purl("x", "1"))
        # The database's pURL (filter, sort) equals the Python one for every part, namespace to subpath.
        self.assertEqual(NPM_ALPHA, purl("npm", "@acme", "widget", "3.1", "os=linux", "lib/index.js"))
        self.assertEqual(NPM_ALPHA, self.npm_alpha.purl)
        for value, row in self.rows(self.admin).items():
            self.assertEqual(value, purl(*row["identity"]))

    def test_support_metadata_unavailable_until_set(self):
        page = self.get(self.owner, "pro_dependencies").content.decode()
        alpha = self.row_html(page, LIBALPHA)
        self.assertIn("AlphaSupplier", alpha)
        self.assertIn("Actively Maintained", alpha)
        self.assertIn("alpha-tag", alpha)
        # libshared is also reported by Bravo's finding: its record's fields are not the owner's to read.
        shared = self.row_html(page, LIBSHARED)
        # Supplier, support level, end of support, created and updated (the ID of a record stays).
        self.assertEqual(5, shared.count('class="dd-unavailable"'))
        self.assertIn(f">{self.shared_meta.id}<", shared)
        self.assertIsNone(self.rows(self.owner)[LIBSHARED]["supplier_name"])
        self.assertIn("SharedSupplierSecret", self.row_html(self.get(self.admin, "pro_dependencies").content.decode(),
                                                            LIBSHARED))
        # A derived dependency with no record shows every support field, and its ID, as unavailable.
        self.finding(self.alpha_test, "AS2 plain", "Low", ("libplain", "0.1"))
        plain = self.row_html(self.get(self.owner, "pro_dependencies").content.decode(), "pkg:generic/libplain@0.1")
        self.assertEqual(6, plain.count('class="dd-unavailable"'))  # the ID too: there is no record
        self.assertNotIn("Unknown", plain)
        response = self.post(self.owner, "pro_dependency_support",
                             data={"dependency": [token(("generic", "", "libplain", "0.1", "", ""))],
                                   "supplier_name": "Plain Inc", "support_level": "unknown"})
        self.assertEqual(302, response.status_code)
        plain = self.row_html(self.get(self.owner, "pro_dependencies").content.decode(), "pkg:generic/libplain@0.1")
        self.assertIn("Plain Inc", plain)
        self.assertIn("Unknown", plain)
        self.assertEqual(1, plain.count('class="dd-unavailable"'))  # end of support, still not set

    def test_hidden_metadata_never_leaks_through_a_manual_twin(self):
        # The owner enters libbravo-secret@9.9 by hand on Alpha: the row is the existing (Bravo-only) record.
        response = self.post(self.owner, "pro_dependency_new", data={
            "products": [self.alpha.id], "name": "libbravo-secret", "version": "9.9",
            "supplier_name": "Hijack", "tags": ["mine"]})
        self.assertEqual(302, response.status_code)
        self.assertEqual(1, Dependency.objects.filter(name="libbravo-secret").count())
        row = self.rows(self.owner)[LIBBRAVO]
        self.assertEqual((0, 1, None, None, None), (row["total_findings"], row["total_assets"], row["supplier_name"],
                                                    row["support_level"], row["tags"]))
        content = self.get(self.owner, "pro_dependencies").content.decode()
        self.assert_no_secrets(content, allowed=("libbravo-secret",))
        for params in ({"supplier": "BravoSupplier"}, {"tags": "bravo-secret"}, {"support_level": "unsupported"},
                       {"search": "libbravo", "supplier": "Bravo"}):
            with self.subTest(params=params):
                self.assertNotIn(LIBBRAVO, self.rows(self.owner, **params))
        self.bravo_meta.refresh_from_db()
        self.assertEqual(("BravoSupplierSecret", ["bravo-secret-tag"]), (self.bravo_meta.supplier_name,
                                                                         self.bravo_meta.tags))
        # Its edit page shows neither the record's tags nor its support fields.
        edit = self.get(self.owner, "pro_dependency_edit", self.bravo_meta.id)
        self.assertEqual(200, edit.status_code)
        self.assert_no_secrets(edit.content.decode(), allowed=("libbravo-secret",))
        self.assertFalse(edit.context["form"].owned)

    def test_filters_sort_and_search(self):
        def keys(user, **params):
            return list(self.rows(user, **params))

        self.assertEqual([LIBALPHA], keys(self.owner, name="alpha"))
        self.assertEqual([LIBSHARED], keys(self.owner, version="2.0"))
        self.assertEqual([NPM_ALPHA], keys(self.owner, package_type="npm"))
        self.assertEqual([NPM_ALPHA], keys(self.owner, namespace="acme"))
        self.assertEqual([NPM_ALPHA], keys(self.owner, dependency="os=linux"))
        self.assertEqual([LIBALPHA], keys(self.owner, total_findings="3", total_findings_op="eq"))
        self.assertEqual([LIBALPHA], keys(self.owner, supplier="alphasupp"))
        self.assertEqual([LIBALPHA], keys(self.owner, support_level="actively_maintained"))
        self.assertEqual({LIBSHARED, NPM_ALPHA}, set(keys(self.owner, support_level="not_set")))
        self.assertEqual([LIBALPHA], keys(self.owner, tags="alpha"))
        self.assertEqual([LIBALPHA], keys(self.owner, severity="Critical"))
        self.assertEqual([LIBSHARED], keys(self.owner, search="shared"))
        self.assertEqual([LIBALPHA, LIBSHARED, NPM_ALPHA], keys(self.owner, o="-total_findings"))
        self.assertEqual([LIBALPHA, LIBSHARED, NPM_ALPHA], keys(self.owner))  # default: by name
        self.assertEqual([NPM_ALPHA, LIBSHARED, LIBALPHA], keys(self.owner, o="-name"))
        self.assertEqual([LIBALPHA, LIBSHARED, NPM_ALPHA], keys(self.owner, o="d.id; DROP TABLE x"))
        self.assertEqual([], keys(self.owner, name="%"))  # LIKE wildcards are matched literally
        self.assertEqual([], keys(self.owner, name="lib_lpha"))
        self.assertEqual([], keys(self.owner, overall_status="Mitigated"))

    def test_row_actions_follow_permissions(self):
        page = self.get(self.owner, "pro_dependencies").content.decode()
        npm = self.row_html(page, NPM_ALPHA)
        self.assertIn(reverse("pro_dependency_edit", args=[self.npm_alpha.id]), npm)
        self.assertIn("data-pro-dep-row", npm)
        self.assertIn("data-pro-dep-row", self.row_html(page, LIBALPHA))
        self.assertNotIn("data-pro-dep-row", self.row_html(page, LIBSHARED))  # its fields are not the owner's
        self.assertNotIn(reverse("pro_dependency_delete", args=[self.npm_alpha.id]), page)  # Location_Delete: staff
        self.assertIn(reverse("pro_dependency_new"), page)
        admin = self.get(self.admin, "pro_dependencies").content.decode()
        self.assertIn(reverse("pro_dependency_delete", args=[self.npm_alpha.id]), admin)
        self.read_only(self.reader)
        reader = self.get(self.reader, "pro_dependencies").content.decode()
        body = reader[reader.index("<tbody>"):reader.index("</tbody>")]
        self.assertNotIn("data-pro-dep-row", body)
        self.assertNotIn(reverse("pro_dependency_edit", args=[self.npm_alpha.id]), body)
        self.assertNotIn(reverse("pro_dependency_new"), reader)

    def test_get_does_not_write(self):
        reads = (("pro_dependencies", ()), ("pro_dependency_new", ()), ("pro_dependency_edit", (self.npm_alpha.id,)),
                 ("pro_code_locations", ()))
        for user in (self.admin, self.owner):
            self.client.force_login(user)
            for name, args in reads:
                with self.subTest(user=user.username, page=name), CaptureQueriesContext(connection) as ctx:
                    self.assertEqual(200, self.client.get(reverse(name, args=args)).status_code)
                self.assertEqual([], [q["sql"][:90] for q in ctx.captured_queries
                                      if WRITES.search(q["sql"]) and "django_session" not in q["sql"]])
        self.assertEqual(6, Dependency.objects.count())

    def test_list_query_count_is_bounded(self):
        def queries(user, name):
            self.client.force_login(user)
            self.client.get(reverse(name))  # warm the per-process caches
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(reverse(name)).status_code)
            return len(ctx.captured_queries)

        pages = [(user, name) for user in (self.admin, self.owner)
                 for name in ("pro_dependencies", "pro_code_locations")]
        before = list(starmap(queries, pages))
        for i in range(8):
            finding = self.finding(self.alpha_test, f"AS2 many {i}", "Medium", (f"libmany{i}", "1"), f"src/m{i}.py", i)
            record = Dependency.objects.create(purl_type="npm", name=f"many{i}", version="1", tags=[f"t{i}"],
                                               supplier_name=f"S{i}")
            DependencyAsset.objects.create(dependency=record, product=self.alpha)
            DependencyFinding.objects.create(dependency=record, finding=finding)
        after = list(starmap(queries, pages))
        self.assertEqual(before, after)
        self.assertGreaterEqual(self.get(self.owner, "pro_dependencies").context["total"], 10)

    def test_reads_run_under_the_statement_timeout(self):
        def slow(execute, sql, params, many, context):
            if sql.lstrip().startswith(("WITH", "SELECT")) and "pro_attack_surface_dependency" in sql:
                context["cursor"].execute("SELECT pg_sleep(1)")
            return execute(sql, params, many, context)

        def slow_code(execute, sql, params, many, context):
            if sql.lstrip().startswith("SELECT") and '"dojo_finding"."file_path"' in sql and "GROUP BY" in sql:
                context["cursor"].execute("SELECT pg_sleep(1)")
            return execute(sql, params, many, context)

        self.client.force_login(self.owner)
        for name, wrapper in (("pro_dependencies", slow), ("pro_code_locations", slow_code)):
            with self.subTest(page=name), self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), \
                    self.assertNoLogs("django.request", level="WARNING"), connection.execute_wrapper(wrapper):
                response = self.client.get(reverse(name))
            self.assertEqual(503, response.status_code)
            self.assertContains(response, TIMEOUT_TEXT, status_code=503)

    def test_pages_are_paginated(self):
        for i in range(12):
            self.finding(self.alpha_test, f"AS2 page {i}", "Low", (f"libpage{i:02}", "1"), f"src/p{i}.py", i)
        response = self.get(self.owner, "pro_dependencies")
        self.assertEqual((10, 15), (len(response.context["rows"]), response.context["total"]))
        self.assertEqual(5, len(self.get(self.owner, "pro_dependencies", data={"page": "2"}).context["rows"]))
        self.assertEqual(10, len(self.get(self.owner, "pro_dependencies",
                                          data={"page_size": "100000"}).context["rows"]))
        response = self.get(self.owner, "pro_code_locations")
        self.assertEqual((10, 15), (len(response.context["page"].object_list), response.context["total"]))
        self.assertEqual(5, len(self.get(self.owner, "pro_code_locations", data={"page": "2"}).context["page"]))


class AttackSurfaceDependencyChangesTest(InventoryWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def support(self, user, identities, **fields):
        return self.post(user, "pro_dependency_support",
                         data={"dependency": [token(identity) for identity in identities], **fields})

    def test_bulk_support_sets_only_rows_the_user_may_change(self):
        self.finding(self.alpha_test, "AS2 plain", "Low", ("libplain", "0.1"))
        identities = [self.alpha_meta.identity, ("generic", "", "libplain", "0.1", "", ""), self.shared_meta.identity,
                      self.bravo_meta.identity, self.npm_bravo.identity, self.untied.identity]
        response = self.post(self.owner, "pro_dependency_support", data={
            "dependency": [token(identity) for identity in identities] + ["not json", token(["a", "b"])],
            "supplier_name": "Owner Supplier", "end_of_support_date": "2030-01-31"})
        self.assertEqual(302, response.status_code)
        self.assertEqual(["Support metadata set on 2 components.",
                          "6 selected dependencies were skipped: you cannot change them here."], self.messages(response))
        self.alpha_meta.refresh_from_db()
        self.assertEqual(("Owner Supplier", "2030-01-31", "actively_maintained", self.owner),
                         (self.alpha_meta.supplier_name, self.alpha_meta.end_of_support_date.isoformat(),
                          self.alpha_meta.support_level, self.alpha_meta.support_updated_by))
        plain = Dependency.objects.get(name="libplain")
        self.assertEqual(("Owner Supplier", 0, 0), (plain.supplier_name, plain.asset_ties.count(),
                                                    plain.finding_ties.count()))
        for record in (self.shared_meta, self.bravo_meta, self.npm_bravo, self.untied):
            before = (record.supplier_name, record.end_of_support_date, record.support_updated_by_id)
            record.refresh_from_db()
            self.assertEqual(before, (record.supplier_name, record.end_of_support_date, record.support_updated_by_id))
        self.assertEqual(7, Dependency.objects.count())
        # The superuser may change every row, shared or not.
        response = self.support(self.admin, [self.shared_meta.identity, self.untied.identity], support_level="unknown")
        self.assertEqual(["Support metadata set on 2 components."], self.messages(response))
        self.untied.refresh_from_db()
        self.assertEqual("unknown", self.untied.support_level)

    def test_bulk_support_refuses_readers_bad_input_and_get(self):
        before = list(Dependency.objects.order_by("id").values())
        self.read_only(self.reader)
        response = self.support(self.reader, [self.alpha_meta.identity], supplier_name="Reader")
        self.assertEqual(["1 selected dependency was skipped: you cannot change it here."], self.messages(response))
        response = self.support(self.outsider, [self.alpha_meta.identity], supplier_name="Outsider")
        self.assertEqual(["1 selected dependency was skipped: you cannot change it here."], self.messages(response))
        response = self.support(self.owner, [self.alpha_meta.identity])
        self.assertEqual(["Fill at least one support field."], self.messages(response))
        response = self.support(self.owner, [self.alpha_meta.identity], support_level="bogus-level-x")
        self.assertEqual(["Choose only from the listed options."], self.messages(response))
        response = self.support(self.owner, [], supplier_name="Nothing")
        self.assertEqual(["Choose at least one dependency."], self.messages(response))
        self.client.force_login(self.owner)
        self.assertEqual(405, self.client.get(reverse("pro_dependency_support")).status_code)
        self.assertEqual(before, list(Dependency.objects.order_by("id").values()))
        # The drawer sends the user back to the list it came from, never elsewhere.
        response = self.post(self.owner, "pro_dependency_support", data={
            "dependency": [token(self.alpha_meta.identity)], "supplier_name": "x",
            "return_query": "o=-name&next=//evil.example"})
        self.assertEqual(reverse("pro_dependencies") + "?o=-name&next=%2F%2Fevil.example", response["Location"])

    def test_create_dependency_ties_assets_and_findings(self):
        response = self.post(self.owner, "pro_dependency_new", data={
            "products": [self.alpha.id], "findings": [self.fa4.id], "name": "left-pad", "purl_type": "NPM",
            "version": "1.3.0", "tags": ["Team-A", "team-a"], "supplier_name": "Left Pad Ltd",
            "supplier_url": "https://left-pad.example", "support_level": "community_only"})
        self.assertEqual(302, response.status_code)
        record = Dependency.objects.get(name="left-pad")
        self.assertEqual(("npm", ["team-a"], "Left Pad Ltd", "community_only", self.owner),
                         (record.purl_type, record.tags, record.supplier_name, record.support_level,
                          record.support_updated_by))
        self.assertEqual([self.alpha.id], list(record.asset_ties.values_list("product_id", flat=True)))
        self.assertEqual([self.fa4.id], list(record.finding_ties.values_list("finding_id", flat=True)))
        row = self.rows(self.owner)["pkg:npm/left-pad@1.3.0"]
        self.assertEqual((record.id, 1, 1, "Active"), (row["dependency_id"], row["total_findings"],
                                                       row["total_assets"], row["overall_status"]))
        # A finding alone ties its asset too, so the dependency is seen through that asset.
        self.post(self.owner, "pro_dependency_new", data={"findings": [self.fa1.id], "name": "only-finding"})
        self.assertEqual([self.alpha.id], list(Dependency.objects.get(name="only-finding").asset_ties
                                               .values_list("product_id", flat=True)))

    def test_create_validation_and_permissions(self):
        count = Dependency.objects.count()
        response = self.post(self.owner, "pro_dependency_new", data={"name": "no-ties"})
        self.assertContains(response, "Choose an asset or a finding for this dependency")
        response = self.post(self.owner, "pro_dependency_new",
                             data={"name": "x", "purl_type": "Not A Type!", "products": [self.alpha.id]})
        self.assertContains(response, "Use lowercase letters, digits")
        response = self.post(self.owner, "pro_dependency_new", data={"products": [self.alpha.id]})
        self.assertIn("name", response.context["form"].errors)
        response = self.post(self.owner, "pro_dependency_new",
                             data={"name": "x", "products": [self.alpha.id], "supplier_url": "javascript:alert(1)"})
        self.assertIn("supplier_url", response.context["form"].errors)
        self.assertEqual(count, Dependency.objects.count())
        self.read_only(self.reader)
        for user in (self.reader, self.outsider):
            with self.subTest(user=user.username):
                self.assertEqual(404, self.get(user, "pro_dependency_new").status_code)
                self.assertEqual(404, self.post(user, "pro_dependency_new",
                                                data={"name": "x", "products": [self.alpha.id]}).status_code)
        self.assertEqual(count, Dependency.objects.count())
        # The superuser may record a dependency on nothing (seen by superusers only).
        self.assertEqual(302, self.post(self.admin, "pro_dependency_new", data={"name": "admin-only"}).status_code)
        self.assertNotIn("pkg:generic/admin-only", self.rows(self.owner))

    def test_invalid_postback_never_renders_hidden_choices(self):
        data = {"products": [self.alpha.id, self.bravo.id], "findings": [self.fa4.id, self.fb2.id], "name": "",
                "support_level": "<b>bogus</b>"}
        for name, args in (("pro_dependency_new", ()), ("pro_dependency_edit", (self.npm_alpha.id,))):
            with self.subTest(page=name):
                response = self.post(self.owner, name, *args, data=data)
                self.assertEqual(200, response.status_code)
                content = response.content.decode()
                self.assert_no_secrets(content)
                products = content[content.index('id="id_products"'):]
                findings = content[content.index('id="id_findings"'):]
                self.assertNotIn(f'value="{self.bravo.id}"', products[:products.index("</select>")])
                self.assertNotIn(f'value="{self.fb2.id}"', findings[:findings.index("</select>")])
                self.assertNotIn("bogus", content)
                errors = response.context["form"].errors.as_text()
                self.assertNotIn(str(self.bravo.id), errors)
                self.assertNotIn(str(self.fb2.id), errors)
                self.assertEqual(["Choose only from the listed options."], response.context["form"].errors["products"])
                # The user's own choices survive the postback.
                self.assertEqual(({str(self.alpha.id)}, {str(self.fa4.id)}),
                                 (response.context["selected_products"], response.context["selected_findings"]))
        self.assertFalse(DependencyAsset.objects.filter(product=self.bravo, dependency=self.npm_alpha).exists())

    def test_edit_updates_an_owned_dependency(self):
        response = self.post(self.owner, "pro_dependency_edit", self.npm_alpha.id, data={
            "products": [self.alpha.id], "findings": [], "purl_type": "npm", "namespace": "@acme", "name": "widget",
            "version": "3.2", "tags": ["new-tag"], "supplier_name": "Acme", "support_level": "end_of_life"})
        self.assertEqual(302, response.status_code)
        self.npm_alpha.refresh_from_db()
        self.assertEqual(("3.2", "", "", ["new-tag"], "Acme", "end_of_life"),
                         (self.npm_alpha.version, self.npm_alpha.qualifiers, self.npm_alpha.subpath,
                          self.npm_alpha.tags, self.npm_alpha.supplier_name, self.npm_alpha.support_level))
        self.assertFalse(self.npm_alpha.finding_ties.exists())
        self.assertEqual([self.alpha.id], list(self.npm_alpha.asset_ties.values_list("product_id", flat=True)))
        self.assertIn("pkg:npm/@acme/widget@3.2", self.rows(self.owner))
        # Renaming onto another row's identity is refused.
        response = self.post(self.owner, "pro_dependency_edit", self.npm_alpha.id, data={
            "products": [self.alpha.id], "name": "libalpha", "version": "1.0"})
        self.assertContains(response, "That dependency already exists.")
        self.npm_alpha.refresh_from_db()
        self.assertEqual("widget", self.npm_alpha.name)

    def test_edit_of_a_shared_dependency_changes_only_the_users_ties(self):
        Dependency.objects.filter(pk=self.npm_alpha.pk).update(supplier_name="BravoSupplierSecret",
                                                               tags=["bravo-secret-tag"])
        # A tie to a hidden asset alone, or to a hidden finding alone, takes the row's fields from the owner.
        hidden_asset = DependencyAsset.objects.create(dependency=self.npm_alpha, product=self.bravo)
        self.assertEqual((False, None), (self.rows(self.owner)[NPM_ALPHA]["owned"],
                                         self.rows(self.owner)[NPM_ALPHA]["supplier_name"]))
        hidden_asset.delete()
        self.assertEqual((True, "BravoSupplierSecret"), (self.rows(self.owner)[NPM_ALPHA]["owned"],
                                                         self.rows(self.owner)[NPM_ALPHA]["supplier_name"]))
        DependencyFinding.objects.create(dependency=self.npm_alpha, finding=self.fb2)
        self.assertEqual((False, None, 1), (self.rows(self.owner)[NPM_ALPHA]["owned"],
                                            self.rows(self.owner)[NPM_ALPHA]["supplier_name"],
                                            self.rows(self.owner)[NPM_ALPHA]["total_findings"]))
        DependencyAsset.objects.create(dependency=self.npm_alpha, product=self.bravo)
        edit = self.get(self.owner, "pro_dependency_edit", self.npm_alpha.id)
        self.assertFalse(edit.context["form"].owned)
        self.assert_no_secrets(edit.content.decode())
        self.assertEqual([self.alpha.id], edit.context["form"].initial["products"])
        self.assertEqual([self.fa1.id], edit.context["form"].initial["findings"])
        response = self.post(self.owner, "pro_dependency_edit", self.npm_alpha.id, data={
            "products": [], "findings": [], "name": "renamed", "supplier_name": "Hijack", "tags": ["hijack"]})
        self.assertEqual(302, response.status_code)
        self.npm_alpha.refresh_from_db()
        self.assertEqual(("widget", "BravoSupplierSecret", ["bravo-secret-tag"]),
                         (self.npm_alpha.name, self.npm_alpha.supplier_name, self.npm_alpha.tags))
        self.assertEqual([self.bravo.id], list(self.npm_alpha.asset_ties.values_list("product_id", flat=True)))
        self.assertEqual([self.fb2.id], list(self.npm_alpha.finding_ties.values_list("finding_id", flat=True)))

    def test_edit_and_delete_refuse_dependencies_outside_scope(self):
        for record in (self.npm_bravo, self.untied, self.bravo_meta):
            with self.subTest(record=record.name):
                self.assertEqual(404, self.get(self.owner, "pro_dependency_edit", record.id).status_code)
                self.assertEqual(404, self.post(self.owner, "pro_dependency_edit", record.id,
                                                data={"name": "x", "products": [self.alpha.id]}).status_code)
                self.assertEqual(404, self.post(self.owner, "pro_dependency_delete", record.id).status_code)
        self.assertEqual(404, self.get(self.owner, "pro_dependency_edit", 999999).status_code)
        self.read_only(self.reader)
        self.assertEqual(404, self.get(self.reader, "pro_dependency_edit", self.npm_alpha.id).status_code)
        self.assertEqual(404, self.post(self.owner, "pro_dependency_delete", self.npm_alpha.id).status_code)
        self.assertEqual(6, Dependency.objects.count())
        self.untied.refresh_from_db()
        self.assertEqual("orphan-secret", self.untied.name)
        self.client.force_login(self.admin)
        self.assertEqual(405, self.client.get(reverse("pro_dependency_delete", args=[self.alpha_meta.id])).status_code)
        # The superuser deletes a record; its derived row stays, without the record's fields.
        response = self.post(self.admin, "pro_dependency_delete", self.alpha_meta.id)
        self.assertEqual(302, response.status_code)
        self.assertFalse(Dependency.objects.filter(pk=self.alpha_meta.pk).exists())
        row = self.rows(self.owner)[LIBALPHA]
        self.assertEqual((None, None, 3), (row["dependency_id"], row["supplier_name"], row["total_findings"]))
        self.assertEqual(302, self.post(self.admin, "pro_dependency_delete", self.npm_bravo.id).status_code)
        self.assertFalse(DependencyAsset.objects.filter(dependency_id=self.npm_bravo.id).exists())

    def test_delete_refused_while_a_hidden_asset_records_it(self):
        staff = Dojo_User.objects.create(username="as2-staff-like")
        self.alpha.authorized_users.add(staff)
        self.bravo.authorized_users.add(staff)  # sees and edits both: the row's fields are the user's
        DependencyAsset.objects.create(dependency=self.npm_alpha, product=self.bravo)
        # Location_Delete is staff-only in OSS; a plugin granting it on Alpha alone still cannot delete a row that
        # Bravo also records.
        from dojo.authorization import query_filters  # noqa: PLC0415 -- the override is local to this test
        original = query_filters.get_auth_filter("product.get_authorized_products")

        def deletes_on_alpha(permission, user=None, **kwargs):
            if permission == Permissions.Location_Delete and user is not None and user.pk == staff.pk:
                return Product.objects.filter(pk=self.alpha.pk)
            return original(permission, user=user, **kwargs)

        query_filters.register_auth_filter("product.get_authorized_products", deletes_on_alpha, override=True)
        self.addCleanup(query_filters.register_auth_filter, "product.get_authorized_products", original, override=True)
        self.assertTrue(self.rows(staff)[NPM_ALPHA]["owned"])
        self.assertEqual(404, self.post(staff, "pro_dependency_delete", self.npm_alpha.id).status_code)
        self.assertTrue(Dependency.objects.filter(pk=self.npm_alpha.pk).exists())
        DependencyAsset.objects.filter(dependency=self.npm_alpha, product=self.bravo).delete()
        self.assertEqual(302, self.post(staff, "pro_dependency_delete", self.npm_alpha.id).status_code)
        self.assertFalse(Dependency.objects.filter(pk=self.npm_alpha.pk).exists())


class AttackSurfaceSourceCodeTest(InventoryWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_code_locations_group_by_path_and_line(self):
        owner = self.code(self.owner)
        self.assertEqual({("src/app.py", 10), ("src/app.py", 20), ("src/shared.py", None)}, set(owner))
        self.assertEqual((2, 2, 0, 1, "Active", "S0"), tuple(owner["src/app.py", 10][key] for key in (
            "total_findings", "active_findings", "mitigated_findings", "total_assets", "overall_status", "worst")))
        self.assertEqual((1, 0, 1, "Mitigated", None), tuple(owner["src/app.py", 20][key] for key in (
            "total_findings", "active_findings", "mitigated_findings", "overall_status", "worst")))
        self.assertEqual((1, 1), (owner["src/shared.py", None]["total_findings"],
                                  owner["src/shared.py", None]["total_assets"]))
        admin = self.code(self.admin)
        self.assertEqual((2, 2), (admin["src/shared.py", None]["total_findings"],
                                  admin["src/shared.py", None]["total_assets"]))
        self.assertIn(("secret/bravo_secret.py", 1), admin)
        self.assertEqual({}, self.code(self.outsider))
        # Counts match a direct aggregate over the user's own findings.
        mine = get_authorized_findings(Permissions.Finding_View, user=self.owner).exclude(file_path__isnull=True)
        direct = {(r["file_path"], r["line"]): r["n"]
                  for r in mine.order_by().values("file_path", "line").annotate(n=Count("id"))}
        self.assertEqual(direct, {key: row["total_findings"] for key, row in owner.items()})
        content = self.get(self.owner, "pro_code_locations").content.decode()
        self.assertIn("src/app.py:10", content)
        self.assertIn(">src/shared.py</a>", content)
        self.assert_no_secrets(content)

    def test_code_filters_and_sort(self):
        def keys(**params):
            return list(self.code(self.owner, **params))

        self.assertEqual([("src/shared.py", None)], keys(value="shared"))
        self.assertEqual([("src/app.py", 20)], keys(line="20", line_op="eq"))
        self.assertEqual([("src/app.py", 10)], keys(severity="Critical"))
        self.assertEqual([("src/app.py", 10)], keys(total_findings="2", total_findings_op="eq"))
        self.assertEqual([("src/app.py", 20)], keys(overall_status="Mitigated"))
        self.assertEqual([("src/app.py", 10), ("src/shared.py", None), ("src/app.py", 20)], keys())
        self.assertEqual([("src/app.py", 10), ("src/app.py", 20), ("src/shared.py", None)], keys(o="value"))
        self.assertEqual([("src/app.py", 10), ("src/app.py", 20)], keys(search="app.py", o="value"))


class AttackSurfaceInventoryNavTest(InventoryWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def nav_keys(self, user):
        return [node["key"] for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))]

    def test_nav_shows_dependencies_and_source_code(self):
        keys = [key for key in self.nav_keys(self.owner) if key.startswith("attack_surface.")]
        self.assertEqual(["attack_surface.locations", "attack_surface.urls", "attack_surface.dependencies",
                          "attack_surface.source_code", "attack_surface.components"], keys)

    def test_pages_and_nav_gated_by_locations_enabled(self):
        with override_settings(V3_FEATURE_LOCATIONS=False):
            for name, args in (("pro_dependencies", ()), ("pro_dependency_new", ()),
                               ("pro_dependency_edit", (self.npm_alpha.id,)), ("pro_code_locations", ())):
                with self.subTest(page=name):
                    self.assertEqual(404, self.get(self.admin, name, *args).status_code)
            for name, args, data in (
                    ("pro_dependency_new", (), {"name": "gated"}),
                    ("pro_dependency_edit", (self.npm_alpha.id,), {"name": "gated"}),
                    ("pro_dependency_delete", (self.npm_alpha.id,), {}),
                    ("pro_dependency_support", (), {"dependency": [token(self.alpha_meta.identity)],
                                                    "supplier_name": "gated"})):
                with self.subTest(post=name):
                    self.assertEqual(404, self.post(self.admin, name, *args, data=data).status_code)
            keys = self.nav_keys(self.admin)
            self.assertNotIn("attack_surface.dependencies", keys)
            self.assertNotIn("attack_surface.source_code", keys)
        self.assertEqual(6, Dependency.objects.count())
        self.assertFalse(Dependency.objects.filter(supplier_name="gated").exists())
