"""
Attack Surface, part 2: All Dependencies (derived from findings, merged with the Dependency records of each
Organization, with New / Edit / Delete Dependency and the Set Support Metadata bulk action), All Source Code and their
nav items.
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
from dojo.pro.attack_surface import queries as as_queries
from dojo.pro.attack_surface import services as as_services
from dojo.pro.attack_surface.models import Dependency, DependencyAsset, DependencyFinding
from dojo.pro.attack_surface.purl import component_purl, purl
from dojo.pro.explorer.filtering import Condition
from dojo.pro.explorer.queries import dependencies_breakdown
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_attack_surface_locations import AttackSurfaceWorld

# Unanchored: pghistory prefixes every write with its own "SELECT set_config(...)" in the same statement.
WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)", re.IGNORECASE)
TIMEOUT_TEXT = "The page took too long to load and was stopped."
# Everything the owner must never see: Org Two's (Bravo's) data and Alpha Two (Org One, not the owner's asset).
# Compared case-insensitively: Finding.save title-cases titles.
SECRETS = ("AS2 Bravo Secret", "AS2 bravo secret finding", "AS2 Org Two", "libbravo-secret", "bravo-internal",
           "BravoSupplierSecret", "bravo-secret-tag", "SharedSupplierSecret", "shared-secret-tag",
           "secret/bravo_secret.py", "orphan-secret", "AS2 Alpha Two Hidden", "AS2 alpha two hidden finding",
           "src/alpha2_hidden.py")
# The banner the earlier design showed on a record shared with hidden data; it must exist nowhere.
SHARED_BANNER = "also recorded by an asset or finding you cannot see"

LIBALPHA = "pkg:generic/libalpha@1.0"
LIBSHARED = "pkg:generic/libshared@2.0"
LIBBRAVO = "pkg:generic/libbravo-secret@9.9"
LIBPLAIN = "pkg:generic/libplain@0.1"
NPM_ALPHA = "pkg:npm/@acme/widget@3.1?os=linux#lib/index.js"
NPM_BRAVO = "pkg:npm/bravo-internal@1.0"
ORPHAN = "pkg:pypi/orphan-secret@0.1"
ALPHA_ORPHAN = "pkg:pypi/alpha-orphan@0.2"
PLAIN = ("generic", "", "libplain", "0.1", "", "")


def token(organization, identity):
    return json.dumps([organization.pk if hasattr(organization, "pk") else organization, *identity])


class InventoryWorld(AttackSurfaceWorld):

    """
    Org One holds Alpha (the owner's and the reader's asset) and Alpha Two (the teammate's, hidden from the owner);
    Org Two holds Bravo (the Bravo member's). Findings report libalpha@1.0 (Alpha and Alpha Two), libshared@2.0
    (Alpha and Bravo) and libbravo-secret@9.9 (Bravo). Org One's records: libalpha and libshared metadata, an npm
    package tied to Alpha and one of its findings, and an untied pypi package. Org Two's records: libshared and
    libbravo-secret metadata, an npm package tied to Bravo, and an untied pypi package.
    """

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="as2-admin", is_superuser=True, is_staff=True)
        cls.owner = Dojo_User.objects.create(username="as2-owner")
        cls.reader = Dojo_User.objects.create(username="as2-reader")
        cls.teammate = Dojo_User.objects.create(username="as2-teammate")
        cls.bravo_user = Dojo_User.objects.create(username="as2-bravo-member")
        cls.outsider = Dojo_User.objects.create(username="as2-outsider")
        cls.test_type, _ = Test_Type.objects.get_or_create(name="AS2 Unit Scan")
        cls.org1 = Product_Type.objects.create(name="AS2 Org One")
        cls.org2 = Product_Type.objects.create(name="AS2 Org Two")
        cls.alpha = Product.objects.create(name="AS2 Alpha", prod_type=cls.org1, description="a")
        cls.alpha2 = Product.objects.create(name="AS2 Alpha Two Hidden", prod_type=cls.org1, description="a2")
        cls.bravo = Product.objects.create(name="AS2 Bravo Secret", prod_type=cls.org2, description="b")
        cls.alpha.authorized_users.add(cls.owner, cls.reader)
        cls.alpha2.authorized_users.add(cls.teammate)
        cls.bravo.authorized_users.add(cls.bravo_user)
        cls.alpha_test = cls.make_test(cls.alpha)
        cls.alpha2_test = cls.make_test(cls.alpha2)
        cls.bravo_test = cls.make_test(cls.bravo)
        cls.fa1 = cls.finding(cls.alpha_test, "AS2 alpha one", "High", ("libalpha", "1.0"), "src/app.py", 10)
        cls.fa2 = cls.finding(cls.alpha_test, "AS2 alpha two", "Critical", ("libalpha", "1.0"), "src/app.py", 10)
        cls.fa3 = cls.finding(cls.alpha_test, "AS2 alpha closed", "Low", ("libalpha", "1.0"), "src/app.py", 20,
                              active=False)
        cls.fa4 = cls.finding(cls.alpha_test, "AS2 alpha shared", "Medium", ("libshared", "2.0"), "src/shared.py")
        cls.fa_none = cls.finding(cls.alpha_test, "AS2 alpha no component", "Info")
        cls.fh = cls.finding(cls.alpha2_test, "AS2 alpha two hidden finding", "Critical", ("libalpha", "1.0"),
                             "src/alpha2_hidden.py", 3)
        cls.fb1 = cls.finding(cls.bravo_test, "AS2 bravo shared", "Critical", ("libshared", "2.0"), "src/shared.py")
        cls.fb2 = cls.finding(cls.bravo_test, "AS2 bravo secret finding", "Critical", ("libbravo-secret", "9.9"),
                              "secret/bravo_secret.py", 1)
        cls.alpha_meta = Dependency.objects.create(organization=cls.org1, name="libalpha", version="1.0",
                                                   supplier_name="AlphaSupplier",
                                                   support_level="actively_maintained", tags=["alpha-tag"])
        cls.shared_alpha = Dependency.objects.create(organization=cls.org1, name="libshared", version="2.0",
                                                     supplier_name="AlphaShared")
        cls.npm_alpha = Dependency.objects.create(organization=cls.org1, purl_type="npm", namespace="@acme",
                                                  name="widget", version="3.1", qualifiers="os=linux",
                                                  subpath="lib/index.js")
        DependencyAsset.objects.create(dependency=cls.npm_alpha, product=cls.alpha)
        DependencyFinding.objects.create(dependency=cls.npm_alpha, finding=cls.fa1)
        cls.alpha_orphan = Dependency.objects.create(organization=cls.org1, purl_type="pypi", name="alpha-orphan",
                                                     version="0.2", supplier_name="OrphanCare")
        cls.shared_bravo = Dependency.objects.create(organization=cls.org2, name="libshared", version="2.0",
                                                     supplier_name="SharedSupplierSecret", support_level="end_of_life",
                                                     tags=["shared-secret-tag"])
        cls.bravo_meta = Dependency.objects.create(organization=cls.org2, name="libbravo-secret", version="9.9",
                                                   supplier_name="BravoSupplierSecret", support_level="unsupported",
                                                   tags=["bravo-secret-tag"])
        cls.npm_bravo = Dependency.objects.create(organization=cls.org2, purl_type="npm", name="bravo-internal",
                                                  version="1.0", supplier_name="BravoSupplierSecret")
        DependencyAsset.objects.create(dependency=cls.npm_bravo, product=cls.bravo)
        DependencyFinding.objects.create(dependency=cls.npm_bravo, finding=cls.fb2)
        cls.untied_bravo = Dependency.objects.create(organization=cls.org2, purl_type="pypi", name="orphan-secret",
                                                     version="0.1")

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
        return {(row["p_org"], row["purl"]): row for row in response.context["rows"]}

    def code(self, user, **params):
        response = self.get(user, "pro_code_locations", data=params)
        self.assertEqual(200, response.status_code)
        return {(row["file_path"], row["line"]): row for row in response.context["page"]}

    def row_html(self, content, organization, value):
        """The <tr> of the list row whose Organization and pURL are given."""
        start = content.index(f'data-dependency-key="{value}" data-organization="{organization.pk}"')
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

    def support(self, user, keys, **fields):
        return self.post(user, "pro_dependency_support", data={"dependency": keys, **fields})


class AttackSurfaceDependenciesTest(PinnedRulesListenerMixin, InventoryWorld, PinnedMfaClockMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_dependencies_scoped_to_user(self):
        o1, o2 = self.org1.pk, self.org2.pk
        owner = {(o1, LIBALPHA), (o1, LIBSHARED), (o1, NPM_ALPHA), (o1, ALPHA_ORPHAN)}
        bravo = {(o2, LIBSHARED), (o2, LIBBRAVO), (o2, NPM_BRAVO), (o2, ORPHAN)}
        self.assertEqual(owner, set(self.rows(self.owner)))
        self.assertEqual(bravo, set(self.rows(self.bravo_user)))
        self.assertEqual(owner | bravo, set(self.rows(self.admin)))
        self.assertEqual({}, self.rows(self.outsider))
        self.assert_no_secrets(self.get(self.owner, "pro_dependencies").content.decode())
        # Counts match a direct aggregate over the user's own findings in the row's Organization.
        for user in (self.owner, self.admin):
            mine = get_authorized_findings(Permissions.Finding_View, user=user)
            for name, version in (("libalpha", "1.0"), ("libshared", "2.0")):
                with self.subTest(user=user.username, component=name):
                    direct = mine.filter(component_name=name, test__engagement__product__prod_type=self.org1).aggregate(
                        total=Count("id"), n_active=Count("id", filter=Q(active=True)),
                        assets=Count("test__engagement__product", distinct=True),
                        worst=Min("numerical_severity", filter=Q(active=True)))
                    row = self.rows(user)[o1, component_purl(name, version)]
                    self.assertEqual((direct["total"], direct["n_active"], direct["total"] - direct["n_active"],
                                      direct["assets"], direct["worst"]),
                                     (row["total_findings"], row["active_findings"], row["mitigated_findings"],
                                      row["total_assets"], row["worst"]))
        mine = self.rows(self.owner)
        self.assertEqual((3, 2, 1, 1, "Active", "S0"), tuple(mine[o1, LIBALPHA][key] for key in (
            "total_findings", "active_findings", "mitigated_findings", "total_assets", "overall_status", "worst")))
        self.assertEqual((4, 2), (self.rows(self.admin)[o1, LIBALPHA]["total_findings"],
                                  self.rows(self.admin)[o1, LIBALPHA]["total_assets"]))
        self.assertEqual((1, 1, 1), (mine[o1, NPM_ALPHA]["total_findings"], mine[o1, NPM_ALPHA]["total_assets"],
                                     mine[o1, NPM_ALPHA]["active_assets"]))
        self.assertEqual("AS2 Org One", mine[o1, LIBALPHA]["organization_name"])

    def test_derived_and_manual_rows_merge_without_duplicates(self):
        admin = self.rows(self.admin)
        self.assertEqual(8, len(admin))
        self.assertEqual(8, self.get(self.admin, "pro_dependencies").context["total"])
        self.assertEqual(self.alpha_meta.id, admin[self.org1.pk, LIBALPHA]["dependency_id"])
        # The same package in two Organizations is two rows, each joined to its own Organization's record only.
        self.assertEqual((self.shared_alpha.id, "AlphaShared", 1),
                         tuple(admin[self.org1.pk, LIBSHARED][k] for k in ("dependency_id", "supplier_name",
                                                                           "total_findings")))
        self.assertEqual((self.shared_bravo.id, "SharedSupplierSecret", 1),
                         tuple(admin[self.org2.pk, LIBSHARED][k] for k in ("dependency_id", "supplier_name",
                                                                           "total_findings")))
        # A finding tied by hand joins the derived row; one already reporting it is counted once.
        DependencyFinding.objects.create(dependency=self.alpha_meta, finding=self.fa1)
        DependencyFinding.objects.create(dependency=self.alpha_meta, finding=self.fa4)
        owner = self.rows(self.owner)
        self.assertEqual(4, len(owner))
        self.assertEqual((4, 3), (owner[self.org1.pk, LIBALPHA]["total_findings"],
                                  owner[self.org1.pk, LIBALPHA]["active_findings"]))
        # A derived identity with no record has no ID.
        self.finding(self.alpha_test, "AS2 plain", "Low", ("libplain", "0.1"))
        row = self.rows(self.owner)[self.org1.pk, LIBPLAIN]
        self.assertIsNone(row["dependency_id"])
        self.assertEqual((1, 1), (row["total_findings"], row["total_assets"]))

    def test_purl_matches_explorer_panel(self):
        panel, _truncated = dependencies_breakdown(Finding.objects.filter(test__engagement__product=self.alpha))
        rows = {value: row for (_org, value), row in self.rows(self.owner).items()}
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
        for (_org, value), row in self.rows(self.admin).items():
            self.assertEqual(value, purl(*row["identity"]))

    def test_support_metadata_unavailable_until_set(self):
        page = self.get(self.owner, "pro_dependencies").content.decode()
        alpha = self.row_html(page, self.org1, LIBALPHA)
        self.assertIn("AlphaSupplier", alpha)
        self.assertIn("Actively Maintained", alpha)
        self.assertIn("alpha-tag", alpha)
        # Org One's own record for libshared, never Org Two's.
        shared = self.row_html(page, self.org1, LIBSHARED)
        self.assertIn("AlphaShared", shared)
        self.assertEqual(2, shared.count('class="dd-unavailable"'))  # support level and end of support, not set
        # A derived dependency with no record shows its ID and every record field as unavailable.
        self.finding(self.alpha_test, "AS2 plain", "Low", ("libplain", "0.1"))
        plain = self.row_html(self.get(self.owner, "pro_dependencies").content.decode(), self.org1, LIBPLAIN)
        self.assertEqual(6, plain.count('class="dd-unavailable"'))
        self.assertNotIn("Unknown", plain)
        response = self.support(self.owner, [token(self.org1, PLAIN)], supplier_name="Plain Inc",
                                support_level="unknown")
        self.assertEqual(302, response.status_code)
        plain = self.row_html(self.get(self.owner, "pro_dependencies").content.decode(), self.org1, LIBPLAIN)
        self.assertIn("Plain Inc", plain)
        self.assertIn("Unknown", plain)
        self.assertEqual(1, plain.count('class="dd-unavailable"'))  # end of support, still not set

    def test_other_organizations_never_change_a_teams_view(self):
        """Condition 2: another Organization's findings, records and ties never hide, change or reveal anything."""
        owner_before = self.rows(self.owner)
        # Org Two records and reports the owner's packages, with its own notes on them.
        self.finding(self.bravo_test, "AS2 bravo alpha twin", "Critical", ("libalpha", "1.0"))
        twin = Dependency.objects.create(organization=self.org2, name="libalpha", version="1.0",
                                         supplier_name="BravoSupplierSecret", tags=["bravo-secret-tag"],
                                         support_level="end_of_life")
        DependencyAsset.objects.create(dependency=twin, product=self.bravo)
        npm_twin = Dependency.objects.create(organization=self.org2, purl_type="npm", namespace="@acme", name="widget",
                                             version="3.1", qualifiers="os=linux", subpath="lib/index.js",
                                             supplier_name="BravoSupplierSecret")
        DependencyAsset.objects.create(dependency=npm_twin, product=self.bravo)
        self.support(self.admin, [token(self.org2, self.shared_bravo.identity)], supplier_name="BravoSupplierSecret")
        self.assertEqual(owner_before, self.rows(self.owner))
        self.assert_no_secrets(self.get(self.owner, "pro_dependencies").content.decode())
        # And the owner's changes in Org One never reach the Bravo member's view.
        bravo_before = self.rows(self.bravo_user)
        self.support(self.owner, [token(self.org1, self.shared_alpha.identity)], supplier_name="Owner Note")
        self.post(self.owner, "pro_dependency_new", data={"organization": self.org1.pk, "name": "libbravo-secret",
                                                          "version": "9.9", "supplier_name": "Owner Twin"})
        self.post(self.owner, "pro_dependency_edit", self.npm_alpha.id, data={
            "purl_type": "npm", "namespace": "@acme", "name": "widget", "version": "3.1", "qualifiers": "os=linux",
            "subpath": "lib/index.js", "products": [self.alpha.id], "supplier_name": "Owner Npm"})
        self.assertEqual(bravo_before, self.rows(self.bravo_user))
        self.assertEqual("Owner Note", self.rows(self.owner)[self.org1.pk, LIBSHARED]["supplier_name"])

    def test_records_outside_reach_are_never_shown_or_editable(self):
        """Condition 1: no ID, Edit action or edit page for another Organization's record, and no shared banner."""
        page = self.get(self.owner, "pro_dependencies").content.decode()
        for record in (self.shared_bravo, self.bravo_meta, self.npm_bravo, self.untied_bravo):
            with self.subTest(record=record.name):
                self.assertNotIn(reverse("pro_dependency_edit", args=[record.id]), page)
                self.assertEqual(404, self.get(self.owner, "pro_dependency_edit", record.id).status_code)
                self.assertEqual(404, self.post(self.owner, "pro_dependency_edit", record.id,
                                                data={"name": "x"}).status_code)
        self.assertNotIn(self.shared_bravo.id, [row["dependency_id"] for row in self.rows(self.owner).values()])
        pages = [page, self.get(self.owner, "pro_dependency_edit", self.npm_alpha.id).content.decode(),
                 self.get(self.owner, "pro_dependency_new").content.decode(),
                 self.get(self.admin, "pro_dependency_edit", self.npm_bravo.id).content.decode()]
        DependencyAsset.objects.create(dependency=self.npm_alpha, product=self.alpha2)
        pages.append(self.get(self.owner, "pro_dependency_edit", self.npm_alpha.id).content.decode())
        for content in pages:
            self.assertNotIn(SHARED_BANNER, content)
        self.assert_no_secrets(pages[-1])

    def test_existence_outside_reach_is_never_confirmed(self):
        """Condition 3: create, rename and the drawer look for collisions only inside the user's Organization."""
        # Org Two's identities are free in Org One.
        response = self.post(self.owner, "pro_dependency_new", data={
            "organization": self.org1.pk, "purl_type": "pypi", "name": "orphan-secret", "version": "0.1"})
        self.assertEqual(302, response.status_code)
        self.assertEqual({self.org1.pk, self.org2.pk}, set(Dependency.objects.filter(name="orphan-secret")
                                                          .values_list("organization_id", flat=True)))
        response = self.post(self.owner, "pro_dependency_edit", self.npm_alpha.id, data={
            "purl_type": "npm", "name": "bravo-internal", "version": "1.0", "products": [self.alpha.id]})
        self.assertEqual(302, response.status_code)
        self.npm_alpha.refresh_from_db()
        self.assertEqual(("bravo-internal", ""), (self.npm_alpha.name, self.npm_alpha.namespace))
        # A collision inside the Organization may say so.
        response = self.post(self.owner, "pro_dependency_new", data={
            "organization": self.org1.pk, "purl_type": "pypi", "name": "orphan-secret", "version": "0.1"})
        self.assertContains(response, "That dependency already exists.")
        # Org Two cannot be chosen, and choosing it names nothing.
        response = self.post(self.owner, "pro_dependency_new", data={"organization": self.org2.pk, "name": "x"})
        self.assertEqual(["Choose only from the listed options."], response.context["form"].errors["organization"])
        self.assert_no_secrets(response.content.decode())
        # The drawer answers an existing Org Two record exactly as it answers a key that names nothing.
        existing = self.support(self.owner, [token(self.org2, self.untied_bravo.identity)], supplier_name="x")
        missing = self.support(self.owner, [token(self.org2, ("pypi", "", "no-such", "0", "", ""))],
                               supplier_name="x")
        self.assertEqual(self.messages(existing), self.messages(missing))
        self.assertEqual(["1 selected dependency was skipped: you cannot change it here."], self.messages(missing))
        self.untied_bravo.refresh_from_db()
        self.assertEqual("", self.untied_bravo.supplier_name)
        self.assertFalse(Dependency.objects.filter(name="no-such").exists())

    def test_finding_links_carry_the_namespace(self):
        maven = Dependency.objects.create(organization=self.org1, purl_type="maven", namespace="org.example",
                                          name="lib", version="2.1")
        DependencyFinding.objects.create(dependency=maven, finding=self.fa4)
        DependencyAsset.objects.create(dependency=maven, product=self.alpha)
        page = self.get(self.owner, "pro_dependencies").content.decode()
        # As scanners store them: npm "@scope/name" (Snyk, npm audit), Maven "group:artifact" (Snyk, Trivy).
        self.assertIn("?component_name=%40acme/widget&amp;component_version=3.1",
                      self.row_html(page, self.org1, NPM_ALPHA))
        self.assertIn("?component_name=org.example%3Alib&amp;component_version=2.1",
                      self.row_html(page, self.org1, "pkg:maven/org.example/lib@2.1"))
        self.assertIn("?component_name=libalpha&amp;component_version=1.0", self.row_html(page, self.org1, LIBALPHA))

    def test_unknown_filter_operators_are_refused(self):
        with self.assertRaises(ValueError):
            as_queries.DependencyRows(self.owner, conditions=[Condition("total_findings", "regex", 3)])
        self.assertEqual(1, as_queries.DependencyRows(self.owner,
                                                      conditions=[Condition("total_findings", "eq", 3)]).count())

    def test_filters_sort_and_search(self):
        def keys(user, **params):
            return [value for (_org, value) in self.rows(user, **params)]

        self.assertEqual([LIBALPHA], keys(self.owner, name="libalpha"))
        self.assertEqual([LIBSHARED], keys(self.owner, version="2.0"))
        self.assertEqual([NPM_ALPHA], keys(self.owner, package_type="npm"))
        self.assertEqual([NPM_ALPHA], keys(self.owner, namespace="acme"))
        self.assertEqual([NPM_ALPHA], keys(self.owner, dependency="os=linux"))
        self.assertEqual([LIBALPHA], keys(self.owner, total_findings="3", total_findings_op="eq"))
        self.assertEqual([LIBALPHA], keys(self.owner, supplier="alphasupp"))
        self.assertEqual([LIBALPHA], keys(self.owner, support_level="actively_maintained"))
        self.assertEqual({ALPHA_ORPHAN, LIBSHARED, NPM_ALPHA}, set(keys(self.owner, support_level="not_set")))
        self.assertEqual([LIBALPHA], keys(self.owner, tags="alpha"))
        self.assertEqual([LIBALPHA], keys(self.owner, severity="Critical"))
        self.assertEqual([LIBSHARED], keys(self.owner, search="shared"))
        self.assertEqual([LIBSHARED, LIBSHARED], keys(self.admin, search="shared", o="organization"))
        self.assertEqual([LIBSHARED], keys(self.admin, search="shared", organization="two"))
        self.assertEqual([LIBALPHA, LIBSHARED, NPM_ALPHA, ALPHA_ORPHAN], keys(self.owner, o="-total_findings"))
        self.assertEqual([ALPHA_ORPHAN, LIBALPHA, LIBSHARED, NPM_ALPHA], keys(self.owner))  # default: by name
        self.assertEqual([NPM_ALPHA, LIBSHARED, LIBALPHA, ALPHA_ORPHAN], keys(self.owner, o="-name"))
        self.assertEqual([ALPHA_ORPHAN, LIBALPHA, LIBSHARED, NPM_ALPHA], keys(self.owner, o="d.id; DROP TABLE x"))
        self.assertEqual([], keys(self.owner, name="%"))  # LIKE wildcards are matched literally
        self.assertEqual([], keys(self.owner, name="lib_lpha"))
        self.assertEqual([ALPHA_ORPHAN], keys(self.owner, overall_status="Mitigated"))

    def test_row_actions_follow_permissions(self):
        page = self.get(self.owner, "pro_dependencies").content.decode()
        npm = self.row_html(page, self.org1, NPM_ALPHA)
        self.assertIn(reverse("pro_dependency_edit", args=[self.npm_alpha.id]), npm)
        for value in (NPM_ALPHA, LIBALPHA, LIBSHARED, ALPHA_ORPHAN):
            self.assertIn("data-pro-dep-row", self.row_html(page, self.org1, value))
        self.assertNotIn(reverse("pro_dependency_delete", args=[self.npm_alpha.id]), page)  # Location_Delete: staff
        self.assertIn(reverse("pro_dependency_new"), page)
        admin = self.get(self.admin, "pro_dependencies").content.decode()
        self.assertIn(reverse("pro_dependency_delete", args=[self.npm_alpha.id]), admin)
        self.read_only(self.reader)
        reader = self.get(self.reader, "pro_dependencies").content.decode()
        body = reader[reader.index("<tbody>"):reader.index("</tbody>")]
        self.assertIn(NPM_ALPHA, body)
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
        self.assertEqual(8, Dependency.objects.count())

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
            record = Dependency.objects.create(organization=self.org1, purl_type="npm", name=f"many{i}", version="1",
                                               tags=[f"t{i}"], supplier_name=f"S{i}")
            DependencyAsset.objects.create(dependency=record, product=self.alpha)
            DependencyFinding.objects.create(dependency=record, finding=finding)
        after = list(starmap(queries, pages))
        self.assertEqual(before, after)
        self.assertGreaterEqual(self.get(self.owner, "pro_dependencies").context["total"], 20)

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
        self.assertEqual((10, 16), (len(response.context["rows"]), response.context["total"]))
        self.assertEqual(6, len(self.get(self.owner, "pro_dependencies", data={"page": "2"}).context["rows"]))
        self.assertEqual(10, len(self.get(self.owner, "pro_dependencies",
                                          data={"page_size": "100000"}).context["rows"]))
        response = self.get(self.owner, "pro_code_locations")
        self.assertEqual((10, 15), (len(response.context["page"].object_list), response.context["total"]))
        self.assertEqual(5, len(self.get(self.owner, "pro_code_locations", data={"page": "2"}).context["page"]))


class AttackSurfaceDependencyChangesTest(InventoryWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_bulk_support_sets_only_rows_the_user_may_change(self):
        self.finding(self.alpha_test, "AS2 plain", "Low", ("libplain", "0.1"))
        keys = [token(self.org1, self.alpha_meta.identity), token(self.org1, PLAIN),
                token(self.org2, self.shared_bravo.identity), token(self.org2, self.bravo_meta.identity),
                token(self.org2, self.npm_bravo.identity), token(self.org2, self.untied_bravo.identity),
                "not json", json.dumps(["a", "b"]), json.dumps([True, *PLAIN])]
        response = self.support(self.owner, keys, supplier_name="Owner Supplier", end_of_support_date="2030-01-31")
        self.assertEqual(302, response.status_code)
        self.assertEqual(["Support metadata set on 2 components.",
                          "7 selected dependencies were skipped: you cannot change them here."], self.messages(response))
        self.alpha_meta.refresh_from_db()
        self.assertEqual(("Owner Supplier", "2030-01-31", "actively_maintained", self.owner),
                         (self.alpha_meta.supplier_name, self.alpha_meta.end_of_support_date.isoformat(),
                          self.alpha_meta.support_level, self.alpha_meta.support_updated_by))
        for record in (self.shared_bravo, self.bravo_meta, self.npm_bravo, self.untied_bravo):
            before = (record.supplier_name, record.end_of_support_date, record.support_updated_by_id)
            record.refresh_from_db()
            self.assertEqual(before, (record.supplier_name, record.end_of_support_date, record.support_updated_by_id))
        self.assertEqual(9, Dependency.objects.count())
        response = self.support(self.admin, [token(self.org2, self.shared_bravo.identity),
                                             token(self.org2, self.untied_bravo.identity)], support_level="unknown")
        self.assertEqual(["Support metadata set on 2 components."], self.messages(response))
        self.untied_bravo.refresh_from_db()
        self.assertEqual("unknown", self.untied_bravo.support_level)

    def test_bulk_support_on_a_derived_row_ties_the_record(self):
        """Condition 4: the record is created in the row's Organization, tied to what the user sees reporting it."""
        plain = self.finding(self.alpha_test, "AS2 plain", "Low", ("libplain", "0.1"))
        hidden = self.finding(self.alpha2_test, "AS2 alpha two hidden finding plain", "Low", ("libplain", "0.1"))
        self.finding(self.bravo_test, "AS2 bravo plain", "Low", ("libplain", "0.1"))
        self.support(self.owner, [token(self.org1, PLAIN)], supplier_name="Plain Inc")
        record = Dependency.objects.get(name="libplain")
        self.assertEqual(self.org1.pk, record.organization_id)
        self.assertEqual([self.alpha.id], list(record.asset_ties.values_list("product_id", flat=True)))
        self.assertEqual([plain.id], list(record.finding_ties.values_list("finding_id", flat=True)))
        self.assertNotEqual(hidden.id, plain.id)
        # Closing, then deleting, the finding leaves the record tied to its asset.
        Finding.objects.filter(pk=plain.pk).update(active=False)
        row = self.rows(self.owner)[self.org1.pk, LIBPLAIN]
        self.assertEqual(("Plain Inc", 1, 0), (row["supplier_name"], row["total_findings"], row["active_findings"]))
        plain.delete()
        row = self.rows(self.owner)[self.org1.pk, LIBPLAIN]
        self.assertEqual(("Plain Inc", 0, 1), (row["supplier_name"], row["total_findings"], row["total_assets"]))
        # With no tie left, it stays with its Organization's users, never superuser-only.
        DependencyAsset.objects.filter(dependency=record).delete()
        self.assertEqual("Plain Inc", self.rows(self.owner)[self.org1.pk, LIBPLAIN]["supplier_name"])
        self.assertEqual("Plain Inc", self.rows(self.teammate)[self.org1.pk, LIBPLAIN]["supplier_name"])
        self.assertNotIn((self.org1.pk, LIBPLAIN), self.rows(self.bravo_user))
        self.assertEqual({}, self.rows(self.outsider))
        self.assertIsNone(self.rows(self.bravo_user)[self.org2.pk, LIBPLAIN]["dependency_id"])

    def test_bulk_support_refuses_readers_bad_input_and_get(self):
        before = list(Dependency.objects.order_by("id").values())
        key = token(self.org1, self.alpha_meta.identity)
        self.read_only(self.reader)
        response = self.support(self.reader, [key], supplier_name="Reader")
        self.assertEqual(["1 selected dependency was skipped: you cannot change it here."], self.messages(response))
        response = self.support(self.outsider, [key], supplier_name="Outsider")
        self.assertEqual(["1 selected dependency was skipped: you cannot change it here."], self.messages(response))
        response = self.support(self.owner, [key])
        self.assertEqual(["Fill at least one support field."], self.messages(response))
        response = self.support(self.owner, [key], support_level="bogus-level-x")
        self.assertEqual(["Choose only from the listed options."], self.messages(response))
        response = self.support(self.owner, [], supplier_name="Nothing")
        self.assertEqual(["Choose at least one dependency."], self.messages(response))
        self.client.force_login(self.owner)
        self.assertEqual(405, self.client.get(reverse("pro_dependency_support")).status_code)
        self.assertEqual(before, list(Dependency.objects.order_by("id").values()))
        response = self.post(self.owner, "pro_dependency_support", data={
            "dependency": [key], "supplier_name": "x", "return_query": "o=-name&next=//evil.example"})
        self.assertEqual(reverse("pro_dependencies") + "?o=-name&next=%2F%2Fevil.example", response["Location"])

    def test_create_dependency_ties_assets_and_findings(self):
        response = self.post(self.owner, "pro_dependency_new", data={
            "organization": self.org1.pk, "products": [self.alpha.id], "findings": [self.fa4.id], "name": "left-pad",
            "purl_type": "NPM", "version": "1.3.0", "tags": ["Team-A", "team-a"], "supplier_name": "Left Pad Ltd",
            "supplier_url": "https://left-pad.example", "support_level": "community_only"})
        self.assertEqual(302, response.status_code)
        record = Dependency.objects.get(name="left-pad")
        self.assertEqual((self.org1.pk, "npm", ["team-a"], "Left Pad Ltd", "community_only", self.owner),
                         (record.organization_id, record.purl_type, record.tags, record.supplier_name,
                          record.support_level, record.support_updated_by))
        self.assertEqual([self.alpha.id], list(record.asset_ties.values_list("product_id", flat=True)))
        self.assertEqual([self.fa4.id], list(record.finding_ties.values_list("finding_id", flat=True)))
        row = self.rows(self.owner)[self.org1.pk, "pkg:npm/left-pad@1.3.0"]
        self.assertEqual((record.id, 1, 1, "Active"), (row["dependency_id"], row["total_findings"],
                                                       row["total_assets"], row["overall_status"]))
        # A finding alone ties its asset too; a tie outside the record's Organization is never made.
        self.post(self.owner, "pro_dependency_new", data={"organization": self.org1.pk, "findings": [self.fa1.id],
                                                          "name": "only-finding"})
        self.assertEqual([self.alpha.id], list(Dependency.objects.get(name="only-finding").asset_ties
                                               .values_list("product_id", flat=True)))
        stray = as_services.create_dependency(self.admin, self.org1, ("generic", "", "stray", "", "", ""),
                                              products=[self.bravo], findings=[self.fb2])
        self.assertEqual((0, 0), (stray.asset_ties.count(), stray.finding_ties.count()))

    def test_create_validation_and_permissions(self):
        count = Dependency.objects.count()
        response = self.post(self.owner, "pro_dependency_new", data={"name": "no-org"})
        self.assertIn("organization", response.context["form"].errors)
        response = self.post(self.owner, "pro_dependency_new",
                             data={"organization": self.org1.pk, "name": "x", "purl_type": "Not A Type!"})
        self.assertContains(response, "Use lowercase letters, digits")
        response = self.post(self.owner, "pro_dependency_new", data={"organization": self.org1.pk})
        self.assertIn("name", response.context["form"].errors)
        response = self.post(self.owner, "pro_dependency_new", data={"organization": self.org1.pk, "name": "x",
                                                                     "supplier_url": "javascript:alert(1)"})
        self.assertIn("supplier_url", response.context["form"].errors)
        # The superuser may choose any asset, but only of the dependency's Organization.
        response = self.post(self.admin, "pro_dependency_new", data={
            "organization": self.org1.pk, "name": "x", "products": [self.bravo.id], "findings": [self.fb2.id]})
        self.assertEqual((["Choose only from the selected organization."],
                          ["Choose only from the selected organization."]),
                         (response.context["form"].errors.get("products"), response.context["form"].errors.get("findings")))
        self.assertEqual(count, Dependency.objects.count())
        self.read_only(self.reader)
        for user in (self.reader, self.outsider):
            with self.subTest(user=user.username):
                self.assertEqual(404, self.get(user, "pro_dependency_new").status_code)
                self.assertEqual(404, self.post(user, "pro_dependency_new",
                                                data={"organization": self.org1.pk, "name": "x"}).status_code)
        self.assertEqual(count, Dependency.objects.count())
        # A dependency tied to nothing is its Organization's, so its users see it.
        self.assertEqual(302, self.post(self.owner, "pro_dependency_new",
                                        data={"organization": self.org1.pk, "name": "untied"}).status_code)
        self.assertIn((self.org1.pk, "pkg:generic/untied"), self.rows(self.teammate))
        self.assertNotIn("pkg:generic/untied", [v for _o, v in self.rows(self.bravo_user)])

    def test_invalid_postback_never_renders_hidden_choices(self):
        data = {"organization": self.org2.pk, "products": [self.alpha.id, self.bravo.id, self.alpha2.id],
                "findings": [self.fa4.id, self.fb2.id, self.fh.id], "name": "", "support_level": "<b>bogus</b>"}
        for name, args in (("pro_dependency_new", ()), ("pro_dependency_edit", (self.npm_alpha.id,))):
            with self.subTest(page=name):
                response = self.post(self.owner, name, *args, data=data)
                self.assertEqual(200, response.status_code)
                content = response.content.decode()
                self.assert_no_secrets(content)
                products = content[content.index('id="id_products"'):]
                findings = content[content.index('id="id_findings"'):]
                for hidden in (self.bravo.id, self.alpha2.id):
                    self.assertNotIn(f'value="{hidden}"', products[:products.index("</select>")])
                for hidden in (self.fb2.id, self.fh.id):
                    self.assertNotIn(f'value="{hidden}"', findings[:findings.index("</select>")])
                self.assertNotIn("bogus", content)
                errors = response.context["form"].errors.as_text()
                for hidden in (self.bravo.id, self.fb2.id, self.org2.pk):
                    self.assertNotIn(f" {hidden} ", errors)
                self.assertEqual(["Choose only from the listed options."], response.context["form"].errors["products"])
                self.assertEqual(({str(self.alpha.id)}, {str(self.fa4.id)}),
                                 (response.context["selected_products"], response.context["selected_findings"]))
        self.assertFalse(DependencyAsset.objects.filter(product=self.bravo, dependency=self.npm_alpha).exists())

    def test_edit_updates_a_dependency(self):
        response = self.post(self.owner, "pro_dependency_edit", self.npm_alpha.id, data={
            "products": [self.alpha.id], "findings": [], "purl_type": "npm", "namespace": "@acme", "name": "widget",
            "version": "3.2", "tags": ["new-tag"], "supplier_name": "Acme", "support_level": "end_of_life"})
        self.assertEqual(302, response.status_code)
        self.npm_alpha.refresh_from_db()
        self.assertEqual(("3.2", "", "", ["new-tag"], "Acme", "end_of_life", self.org1.pk),
                         (self.npm_alpha.version, self.npm_alpha.qualifiers, self.npm_alpha.subpath,
                          self.npm_alpha.tags, self.npm_alpha.supplier_name, self.npm_alpha.support_level,
                          self.npm_alpha.organization_id))
        self.assertFalse(self.npm_alpha.finding_ties.exists())
        self.assertEqual([self.alpha.id], list(self.npm_alpha.asset_ties.values_list("product_id", flat=True)))
        self.assertIn((self.org1.pk, "pkg:npm/@acme/widget@3.2"), self.rows(self.owner))
        response = self.post(self.owner, "pro_dependency_edit", self.npm_alpha.id, data={
            "products": [self.alpha.id], "name": "libalpha", "version": "1.0"})
        self.assertContains(response, "That dependency already exists.")
        self.npm_alpha.refresh_from_db()
        self.assertEqual("widget", self.npm_alpha.name)

    def test_edit_keeps_ties_outside_the_users_reach(self):
        DependencyAsset.objects.create(dependency=self.npm_alpha, product=self.alpha2)
        DependencyFinding.objects.create(dependency=self.npm_alpha, finding=self.fh)
        edit = self.get(self.owner, "pro_dependency_edit", self.npm_alpha.id)
        self.assert_no_secrets(edit.content.decode())
        self.assertEqual(([self.alpha.id], [self.fa1.id]), (edit.context["form"].initial["products"],
                                                             edit.context["form"].initial["findings"]))
        response = self.post(self.owner, "pro_dependency_edit", self.npm_alpha.id, data={
            "products": [], "findings": [], "purl_type": "npm", "name": "widget2", "supplier_name": "Owner"})
        self.assertEqual(302, response.status_code)
        self.npm_alpha.refresh_from_db()
        self.assertEqual(("widget2", "Owner"), (self.npm_alpha.name, self.npm_alpha.supplier_name))
        self.assertEqual([self.alpha2.id], list(self.npm_alpha.asset_ties.values_list("product_id", flat=True)))
        self.assertEqual([self.fh.id], list(self.npm_alpha.finding_ties.values_list("finding_id", flat=True)))

    def test_edit_and_delete_refuse_dependencies_outside_scope(self):
        for record in (self.npm_bravo, self.untied_bravo, self.bravo_meta, self.shared_bravo):
            with self.subTest(record=record.name):
                self.assertEqual(404, self.post(self.owner, "pro_dependency_delete", record.id).status_code)
                self.assertEqual(404, self.post(self.bravo_user, "pro_dependency_delete", record.id).status_code)
        self.assertEqual(404, self.get(self.owner, "pro_dependency_edit", 999999).status_code)
        self.assertEqual(404, self.get(self.bravo_user, "pro_dependency_edit", self.npm_alpha.id).status_code)
        self.assertEqual(200, self.get(self.bravo_user, "pro_dependency_edit", self.npm_bravo.id).status_code)
        self.read_only(self.reader)
        self.assertEqual(404, self.get(self.reader, "pro_dependency_edit", self.npm_alpha.id).status_code)
        self.assertEqual(404, self.post(self.owner, "pro_dependency_delete", self.npm_alpha.id).status_code)
        self.assertEqual(8, Dependency.objects.count())
        self.client.force_login(self.admin)
        self.assertEqual(405, self.client.get(reverse("pro_dependency_delete", args=[self.alpha_meta.id])).status_code)
        response = self.post(self.admin, "pro_dependency_delete", self.alpha_meta.id)
        self.assertEqual(302, response.status_code)
        self.assertFalse(Dependency.objects.filter(pk=self.alpha_meta.pk).exists())
        row = self.rows(self.owner)[self.org1.pk, LIBALPHA]
        self.assertEqual((None, None, 3), (row["dependency_id"], row["supplier_name"], row["total_findings"]))
        self.assertEqual(302, self.post(self.admin, "pro_dependency_delete", self.npm_bravo.id).status_code)
        self.assertFalse(DependencyAsset.objects.filter(dependency_id=self.npm_bravo.id).exists())

    def test_delete_refused_while_a_tie_lies_outside_the_users_delete_scope(self):
        staff = Dojo_User.objects.create(username="as2-staff-like")
        self.alpha.authorized_users.add(staff)
        self.alpha2.authorized_users.add(staff)
        DependencyAsset.objects.create(dependency=self.npm_alpha, product=self.alpha2)
        # Location_Delete is staff-only in OSS; a plugin granting it on Alpha alone still cannot delete a record that
        # Alpha Two also uses.
        from dojo.authorization import query_filters  # noqa: PLC0415 -- the override is local to this test
        original = query_filters.get_auth_filter("product.get_authorized_products")

        def deletes_on_alpha(permission, user=None, **kwargs):
            if permission == Permissions.Location_Delete and user is not None and user.pk == staff.pk:
                return Product.objects.filter(pk=self.alpha.pk)
            return original(permission, user=user, **kwargs)

        query_filters.register_auth_filter("product.get_authorized_products", deletes_on_alpha, override=True)
        self.addCleanup(query_filters.register_auth_filter, "product.get_authorized_products", original, override=True)
        self.assertEqual(404, self.post(staff, "pro_dependency_delete", self.npm_alpha.id).status_code)
        self.assertTrue(Dependency.objects.filter(pk=self.npm_alpha.pk).exists())
        DependencyAsset.objects.filter(dependency=self.npm_alpha, product=self.alpha2).delete()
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
                          "attack_surface.source_code", "attack_surface.cloud_resources",
                          "attack_surface.container_images", "attack_surface.domains",
                          "attack_surface.ip_addresses", "attack_surface.certificates",
                          "attack_surface.components"], keys)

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
                    ("pro_dependency_support", (), {"dependency": [token(self.org1, self.alpha_meta.identity)],
                                                    "supplier_name": "gated"})):
                with self.subTest(post=name):
                    self.assertEqual(404, self.post(self.admin, name, *args, data=data).status_code)
            keys = self.nav_keys(self.admin)
            self.assertNotIn("attack_surface.dependencies", keys)
            self.assertNotIn("attack_surface.source_code", keys)
        self.assertEqual(8, Dependency.objects.count())
        self.assertFalse(Dependency.objects.filter(supplier_name="gated").exists())
