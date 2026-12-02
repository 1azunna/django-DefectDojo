"""
Attack Surface, phase 1: All Locations, All URLs, the Location detail (Referenced By, Affected Open Findings and its
Reference Status bulk action), New URL / Edit URL, All Components and the Explore > Attack Surface nav group.
"""
import re

from crum import get_current_user
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.authorization import query_filters
from dojo.authorization.roles_permissions import Action, permission_to_action
from dojo.location.models import Location, LocationFindingReference, LocationProductReference
from dojo.location.status import FindingLocationStatus
from dojo.models import (
    Dojo_User,
    DojoMeta,
    Engagement,
    Finding,
    Product,
    Product_Type,
    Test,
    Test_Type,
)
from dojo.pro.shell import services as shell_services
from dojo.url.models import URL
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin

# Unanchored: pghistory prefixes every write with its own "SELECT set_config(...)" in the same statement.
WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)", re.IGNORECASE)
TIMEOUT_TEXT = "The page took too long to load and was stopped."


class AttackSurfaceWorld:

    """
    Org One holds Alpha (the owner's and the reader's asset). Org Two holds Bravo, which only the superuser sees.
    Locations: Shared (referenced by Alpha and Bravo), Own (Alpha only) and Hidden (Bravo only).
    """

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="as1-admin", is_superuser=True, is_staff=True)
        cls.owner = Dojo_User.objects.create(username="as1-owner")
        cls.reader = Dojo_User.objects.create(username="as1-reader")
        cls.outsider = Dojo_User.objects.create(username="as1-outsider")
        cls.test_type, _ = Test_Type.objects.get_or_create(name="AS1 Unit Scan")
        org1 = Product_Type.objects.create(name="AS1 Org One")
        org2 = Product_Type.objects.create(name="AS1 Org Two")
        cls.alpha = Product.objects.create(name="AS1 Alpha", prod_type=org1, description="a")
        cls.bravo = Product.objects.create(name="AS1 Bravo Secret", prod_type=org2, description="b")
        cls.alpha.authorized_users.add(cls.owner, cls.reader)
        cls.alpha_test = cls.make_test(cls.alpha)
        cls.bravo_test = cls.make_test(cls.bravo)
        cls.fa_high = cls.make_finding(cls.alpha_test, "AS1 alpha high", "High", component=("libalpha", "1.0"))
        cls.fa_crit = cls.make_finding(cls.alpha_test, "AS1 alpha critical", "Critical", component=("libalpha", "1.1"))
        cls.fa_closed = cls.make_finding(cls.alpha_test, "AS1 alpha closed", "Low", active=False)
        cls.fb = cls.make_finding(cls.bravo_test, "AS1 bravo secret finding", "Critical",
                                  component=("libbravo-secret", "9.9"))
        cls.shared = URL.get_or_create_from_values(protocol="https", host="shared.example.com", path="login")
        cls.own = URL.get_or_create_from_values(protocol="https", host="own.example.com", path="home")
        cls.hidden = URL.get_or_create_from_values(protocol="https", host="hidden-secret.example.com")
        for finding in (cls.fa_high, cls.fa_crit, cls.fa_closed):
            cls.shared.location.associate_with_finding(finding)
        cls.shared.location.associate_with_finding(cls.fb)
        cls.own.location.associate_with_finding(cls.fa_high)
        cls.hidden.location.associate_with_finding(cls.fb)
        cls.shared.location.tags.add("shared-secret-tag")
        cls.own.location.tags.add("own-tag")

    @classmethod
    def make_test(cls, product):
        engagement = Engagement.objects.create(name=f"Eng {product.name}", product=product,
                                               target_start=timezone.now(), target_end=timezone.now())
        return Test.objects.create(engagement=engagement, test_type=cls.test_type, scan_type=cls.test_type.name,
                                   target_start=timezone.now(), target_end=timezone.now())

    @classmethod
    def make_finding(cls, test, title, severity, *, active=True, component=(None, None)):
        finding = Finding(test=test, title=title, severity=severity, reporter=cls.admin, active=active,
                          verified=True, description="d", mitigation="m", impact="i",
                          component_name=component[0], component_version=component[1])
        finding.save_no_options()
        return finding

    def get(self, user, name, *args, data=None, **headers):
        self.client.force_login(user)
        return self.client.get(reverse(name, args=args), data or {}, headers=headers)

    def post(self, user, name, *args, data=None):
        self.client.force_login(user)
        return self.client.post(reverse(name, args=args), data or {})

    def row_ids(self, response):
        return {row["location"].id for row in response.context["rows"]}

    def read_only(self, user):
        """
        A view-only role for ``user``. The fork's legacy authorization has none (membership grants view and edit), so
        this registers overrides the way an RBAC plugin does: the user keeps every View result and gets nothing for
        any other action, on assets, findings, locations and finding references.
        """
        keys = ("product.get_authorized_products", "finding.get_authorized_findings",
                "location.get_authorized_locations", "location.get_authorized_location_finding_reference")
        for key in keys:
            original = query_filters.get_auth_filter(key)

            def restricted(permission, *args, _original=original, _key=key, **kwargs):
                acting = kwargs.get("user") or get_current_user()
                if acting is not None and acting.pk == user.pk and permission_to_action(permission) != Action.View:
                    return _original(Action.View, *args, **kwargs).none()
                return _original(permission, *args, **kwargs)

            query_filters.register_auth_filter(key, restricted, override=True)
            self.addCleanup(query_filters.register_auth_filter, key, original, override=True)


class AttackSurfaceListTest(PinnedRulesListenerMixin, AttackSurfaceWorld, PinnedMfaClockMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_lists_only_authorized_locations(self):
        expected = {
            self.admin: {self.shared.location_id, self.own.location_id, self.hidden.location_id},
            self.owner: {self.shared.location_id, self.own.location_id},
            self.outsider: set(),
        }
        for user, ids in expected.items():
            for name in ("pro_locations", "pro_urls"):
                with self.subTest(user=user.username, page=name):
                    response = self.get(user, name)
                    self.assertEqual(200, response.status_code)
                    self.assertEqual(ids, self.row_ids(response) & {self.shared.location_id, self.own.location_id,
                                                                     self.hidden.location_id})
        page = self.get(self.owner, "pro_locations").content.decode()
        self.assertNotIn("hidden-secret.example.com", page)
        self.assertEqual(2, self.get(self.owner, "pro_locations").context["total"])

    def test_counts_exclude_other_assets_references(self):
        def counts(user):
            rows = {row["location"].id: row["location"] for row in self.get(user, "pro_locations").context["rows"]}
            shared = rows[self.shared.location_id]
            return (shared.total_findings, shared.active_findings, shared.mitigated_findings, shared.total_products,
                    shared.active_products, shared.overall_status)

        # Alpha: three findings at Shared (two active); Bravo adds one finding and one asset the owner cannot see.
        self.assertEqual((3, 2, 1, 1, 1, "Active"), counts(self.owner))
        self.assertEqual((4, 3, 1, 2, 2, "Active"), counts(self.admin))

    def test_tags_of_a_shared_location_are_not_shown(self):
        page = self.get(self.owner, "pro_locations").content.decode()
        self.assertIn("own-tag", page)
        self.assertNotIn("shared-secret-tag", page)
        self.assertEqual(set(), self.row_ids(self.get(self.owner, "pro_locations", data={"tags": "shared-secret"})))
        self.assertIn("shared-secret-tag", self.get(self.admin, "pro_locations").content.decode())

    def test_filters_sort_and_search(self):
        def ids(user, name, **params):
            return [row["location"].id for row in self.get(user, name, data=params).context["rows"]]

        own, shared = self.own.location_id, self.shared.location_id
        self.assertEqual([shared], ids(self.owner, "pro_locations", search="shared.example"))
        self.assertEqual([own], ids(self.owner, "pro_locations", total_findings="1", total_findings_op="eq"))
        self.assertEqual([shared, own], ids(self.owner, "pro_locations", o="-total_findings"))
        self.assertEqual([own, shared], ids(self.owner, "pro_locations", o="total_findings"))
        self.assertEqual([own], ids(self.owner, "pro_locations", value="own."))
        self.assertEqual([], ids(self.owner, "pro_locations", type="dependency"))
        self.assertEqual({own, shared}, set(ids(self.owner, "pro_locations", type="url", overall_status="Active")))
        self.assertEqual([own], ids(self.owner, "pro_urls", host="own"))
        self.assertEqual([own], ids(self.owner, "pro_urls", path="home"))
        self.assertEqual({own, shared}, set(ids(self.owner, "pro_urls", port="443", port_op="eq")))
        # Unknown sort keys fall back to the default order, never an ORM path.
        self.assertEqual(sorted([own, shared]), ids(self.owner, "pro_locations", o="url__location__id"))

    def test_row_actions_follow_permissions(self):
        owner_page = self.get(self.owner, "pro_locations").content.decode()
        self.assertIn(reverse("pro_url_edit", args=[self.own.id]), owner_page)
        self.assertIn(reverse("add_endpoint_meta_data", args=[self.own.location_id]), owner_page)
        self.assertNotIn(reverse("delete_endpoint", args=[self.own.location_id]), owner_page)  # staff only
        self.assertIn(reverse("delete_endpoint", args=[self.own.location_id]),
                      self.get(self.admin, "pro_locations").content.decode())
        self.read_only(self.reader)
        reader_page = self.get(self.reader, "pro_locations").content.decode()
        self.assertIn(reverse("pro_location", args=[self.own.location_id]), reader_page)
        self.assertNotIn(reverse("pro_url_edit", args=[self.own.id]), reader_page)
        self.assertNotIn(reverse("pro_url_new"), reader_page)
        # Pro's lists have per-row menus and no row selection.
        body = reader_page[reader_page.index("<tbody>"):reader_page.index("</tbody>")]
        self.assertNotIn('type="checkbox"', body)

    def test_urls_list_links_every_url_to_its_location(self):
        self.read_only(self.reader)
        page = self.get(self.reader, "pro_urls").content.decode()
        body = page[page.index("<tbody>"):page.index("</tbody>")]
        for url in (self.own, self.shared):
            detail = reverse("pro_location", args=[url.location_id])
            row = body[body.index(f'data-location-id="{url.location_id}"'):]
            row = row[:row.index("</tr>")]
            # Linked twice: the URL value and the row menu's View Location (a read-only user gets no other item).
            self.assertEqual(2, row.count(f'href="{detail}"'), row)
            self.assertIn("View Location", row)
            self.assertNotIn(reverse("pro_url_edit", args=[url.id]), row)

    def test_list_query_count_is_bounded(self):
        def queries(name, **params):
            self.client.force_login(self.admin)
            self.client.get(reverse(name), params)  # warm the per-process caches
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(reverse(name), params).status_code)
            return len(ctx.captured_queries)

        pages = (("pro_locations", {}), ("pro_urls", {}), ("pro_components", {}))
        before = {name: queries(name, **params) for name, params in pages}
        for i in range(8):
            url = URL.get_or_create_from_values(protocol="https", host=f"many{i}.example.com")
            finding = self.make_finding(self.alpha_test, f"AS1 many {i}", "Medium", component=(f"libmany{i}", "1"))
            url.location.associate_with_finding(finding)
            url.location.tags.add(f"many-tag-{i}")
        after = {name: queries(name, **params) for name, params in pages}
        self.assertEqual(before, after)

    def test_get_does_not_write(self):
        location = self.shared.location_id
        reads = (("pro_locations", ()), ("pro_urls", ()), ("pro_location", (location,)),
                 ("pro_location_assets", (location,)), ("pro_location_findings", (location,)), ("pro_url_new", ()),
                 ("pro_url_edit", (self.own.id,)), ("pro_components", ()))
        for user in (self.admin, self.owner):
            self.client.force_login(user)
            for name, args in reads:
                with self.subTest(user=user.username, page=name), CaptureQueriesContext(connection) as ctx:
                    self.assertEqual(200, self.client.get(reverse(name, args=args)).status_code)
                self.assertEqual([], [q["sql"][:90] for q in ctx.captured_queries
                                      if WRITES.search(q["sql"]) and "django_session" not in q["sql"]])

    def test_reads_run_under_the_statement_timeout(self):
        def slow(execute, sql, params, many, context):
            if sql.lstrip().startswith("SELECT") and '"dojo_location"' in sql and "COUNT(" in sql.upper():
                context["cursor"].execute("SELECT pg_sleep(1)")
            return execute(sql, params, many, context)

        self.client.force_login(self.owner)
        for name, args, headers in (("pro_locations", (), {}), ("pro_urls", (), {})):
            with self.subTest(page=name), self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), \
                    self.assertNoLogs("django.request", level="WARNING"), connection.execute_wrapper(slow):
                response = self.client.get(reverse(name, args=args), headers=headers)
            self.assertEqual(503, response.status_code)
            self.assertContains(response, TIMEOUT_TEXT, status_code=503)
            self.assertTemplateUsed(response, "pro/attack_surface/timeout.html")

        def slow_refs(execute, sql, params, many, context):
            if sql.lstrip().startswith("SELECT") and '"dojo_locationproductreference"' in sql:
                context["cursor"].execute("SELECT pg_sleep(1)")
            return execute(sql, params, many, context)

        with self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), connection.execute_wrapper(slow_refs):
            response = self.client.get(reverse("pro_location_assets", args=[self.shared.location_id]),
                                       headers={"HX-Request": "true"})
        self.assertEqual(503, response.status_code)
        self.assertTemplateUsed(response, "pro/attack_surface/_timeout_fragment.html")
        self.assertTemplateNotUsed(response, "pro/attack_surface/timeout.html")

    def test_pages_are_paginated(self):
        for i in range(12):
            URL.get_or_create_from_values(host=f"page{i}.example.com").location.associate_with_product(self.alpha)
        response = self.get(self.owner, "pro_locations")
        self.assertEqual((10, 14), (len(response.context["rows"]), response.context["total"]))
        response = self.get(self.owner, "pro_locations", data={"page_size": "100000"})
        self.assertEqual(10, len(response.context["rows"]))  # page sizes are whitelisted
        self.assertEqual(4, len(self.get(self.owner, "pro_locations", data={"page": "2"}).context["rows"]))


class AttackSurfaceDetailTest(AttackSurfaceWorld, PinnedMfaClockMixin, PinnedRulesListenerMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_detail_404_for_unscoped_location(self):
        hidden = self.hidden.location_id
        for name in ("pro_location", "pro_location_assets", "pro_location_findings"):
            with self.subTest(page=name):
                self.assertEqual(404, self.get(self.owner, name, hidden).status_code)
                self.assertEqual(404, self.get(self.outsider, name, self.shared.location_id).status_code)
                self.assertEqual(200, self.get(self.admin, name, hidden).status_code)
        self.assertEqual(404, self.post(self.owner, "pro_location_reference_status", hidden,
                                        data={"status": "Mitigated", "finding": [self.fb.id]}).status_code)
        self.assertEqual(404, self.get(self.owner, "pro_url_edit", self.hidden.id).status_code)

    def test_detail_never_names_or_counts_hidden_assets_or_findings(self):
        location = self.shared.location_id
        page = self.get(self.owner, "pro_location", location)
        assets = self.get(self.owner, "pro_location_assets", location).content.decode()
        findings = self.get(self.owner, "pro_location_findings", location)
        content = page.content.decode() + assets + findings.content.decode()
        for secret in ("AS1 Bravo Secret", "AS1 bravo secret finding", "shared-secret-tag"):
            self.assertNotIn(secret.lower(), content.lower())  # Finding.save title-cases titles
        metrics = page.context["metrics"]
        self.assertEqual({"Critical": 1, "High": 1, "Medium": 0, "Low": 0, "Info": 0},
                         {row["severity"]: row["count"] for row in metrics["severity"]["rows"]})
        self.assertEqual(2, metrics["severity"]["total"])
        self.assertEqual(2, sum(sum(values) for values in metrics["monthly"]["series"].values()))
        self.assertEqual({self.fa_high.id, self.fa_crit.id}, {row["finding"].id for row in findings.context["rows"]})
        self.assertEqual(2, findings.context["total"])
        self.assertIn("AS1 Alpha", assets)
        # The superuser sees both assets and Bravo's finding.
        admin = self.get(self.admin, "pro_location", location)
        self.assertEqual(3, admin.context["metrics"]["severity"]["total"])
        self.assertIn("AS1 Bravo Secret", self.get(self.admin, "pro_location_assets", location).content.decode())

    def test_seen_dates_come_from_the_users_own_references(self):
        shared = self.shared.location
        early, late = timezone.now() - timezone.timedelta(days=4000), timezone.now() + timezone.timedelta(days=4000)
        # Bravo's references (hidden from the owner) span far wider than Alpha's.
        LocationProductReference.unfiltered.filter(location=shared, product=self.bravo).update(created=early, updated=late)
        LocationFindingReference.unfiltered.filter(location=shared, finding=self.fb).update(created=early, updated=late)
        Location.objects.filter(pk=shared.pk).update(created=early, updated=late)
        alpha = [*LocationProductReference.unfiltered.filter(location=shared, product=self.alpha),
                 *LocationFindingReference.unfiltered.filter(location=shared, finding__test=self.alpha_test)]
        page = self.get(self.owner, "pro_location", shared.id)
        self.assertEqual((min(r.created for r in alpha), max(r.updated for r in alpha)),
                         (page.context["first_seen"], page.context["last_seen"]))
        admin = self.get(self.admin, "pro_location", shared.id)
        self.assertEqual((early, late), (admin.context["first_seen"], admin.context["last_seen"]))
        # A location no one references has no seen dates of anyone's: unavailable, never the row's own timestamps.
        orphan = URL.get_or_create_from_values(host="orphan.example.com").location
        Location.objects.filter(pk=orphan.pk).update(created=early, updated=late)
        page = self.get(self.admin, "pro_location", orphan.id)
        self.assertEqual((None, None), (page.context["first_seen"], page.context["last_seen"]))
        content = page.content.decode()
        first = content[content.index('data-testid="location-first-seen"'):]
        self.assertIn('class="dd-unavailable"', first[:first.index("</span></span>") + 14])
        self.assertNotIn(early.strftime("%b. %d, %Y"), content)
        self.assertNotIn(late.strftime("%b. %d, %Y"), content)

    def test_findings_table_sorts_and_filters(self):
        location = self.shared.location_id

        def ids(**params):
            return [r["finding"].id for r in self.get(self.owner, "pro_location_findings", location,
                                                      data=params).context["rows"]]

        self.assertEqual([self.fa_crit.id, self.fa_high.id], ids())  # worst severity first
        self.assertEqual([self.fa_high.id, self.fa_crit.id], ids(o="severity"))
        self.assertEqual([self.fa_high.id], ids(severity="High"))
        self.assertEqual([self.fa_crit.id], ids(search="critical"))
        self.assertEqual([self.fa_crit.id, self.fa_high.id], ids(product=str(self.alpha.id)))
        # Not a choice for the owner: the value is dropped, never used to probe another asset's findings.
        self.assertEqual([self.fa_crit.id, self.fa_high.id], ids(product=str(self.bravo.id)))
        options = self.get(self.owner, "pro_location_findings", location).context["columns"][3].options
        self.assertEqual(((self.alpha.id, "AS1 Alpha"),), options)

    def test_custom_fields_hidden_when_shared_with_unauthorized_asset(self):
        shared = self.shared.location
        DojoMeta.objects.create(location=shared, location_product=self.alpha, name="alpha-field", value="alpha-value")
        DojoMeta.objects.create(location=shared, location_product=self.bravo, name="bravo-field", value="bravo-secret")
        DojoMeta.objects.create(location=shared, name="unscoped-field", value="unscoped-secret")
        owner = self.get(self.owner, "pro_location", shared.id)
        self.assertEqual(["alpha-field"], [field.name for field in owner.context["custom_fields"]])
        self.assertNotContains(owner, "bravo-secret")
        self.assertNotContains(owner, "unscoped-secret")
        admin = self.get(self.admin, "pro_location", shared.id)
        self.assertEqual(["alpha-field", "bravo-field", "unscoped-field"],
                         [field.name for field in admin.context["custom_fields"]])
        # On a location that is the owner's alone, the unscoped fields are the owner's too.
        DojoMeta.objects.create(location=self.own.location, name="own-unscoped", value="own-value")
        self.assertContains(self.get(self.owner, "pro_location", self.own.location_id), "own-value")

    def test_bulk_status_skips_unauthorized_references(self):
        shared = self.shared.location
        response = self.post(self.owner, "pro_location_reference_status", shared.id,
                             data={"status": "FalsePositive", "finding": [self.fa_high.id, self.fb.id, 999999]})
        self.assertRedirects(response, reverse("pro_location", args=[shared.id]), fetch_redirect_response=False)
        alpha_ref = LocationFindingReference.objects.get(location=shared, finding=self.fa_high)
        self.assertEqual((FindingLocationStatus.FalsePositive, self.owner.id),
                         (alpha_ref.status, alpha_ref.auditor_id))
        self.assertIsNotNone(alpha_ref.audit_time)
        bravo_ref = LocationFindingReference.objects.get(location=shared, finding=self.fb)
        self.assertEqual((FindingLocationStatus.Active, None), (bravo_ref.status, bravo_ref.auditor_id))
        # Untouched: the critical finding was not selected, and the finding itself never changes.
        self.assertEqual(FindingLocationStatus.Active,
                         LocationFindingReference.objects.get(location=shared, finding=self.fa_crit).status)
        self.assertTrue(Finding.objects.get(pk=self.fa_high.pk).active)
        messages = [str(m) for m in response.wsgi_request._messages]
        self.assertIn("1 location reference updated successfully.", messages)
        self.assertIn("2 selected findings were skipped: you cannot edit them here.", messages)
        # The other location's reference on the same finding is not this location's to change.
        self.assertEqual(FindingLocationStatus.Active,
                         LocationFindingReference.objects.get(location=self.own.location, finding=self.fa_high).status)

    def test_bulk_status_refuses_readers_bad_input_and_get(self):
        shared = self.shared.location
        self.read_only(self.reader)
        self.post(self.reader, "pro_location_reference_status", shared.id,
                  data={"status": "Mitigated", "finding": [self.fa_high.id]})
        self.assertEqual(FindingLocationStatus.Active,
                         LocationFindingReference.objects.get(location=shared, finding=self.fa_high).status)
        for data in ({"status": "Bogus", "finding": [self.fa_high.id]}, {"status": "Mitigated"}):
            self.post(self.owner, "pro_location_reference_status", shared.id, data=data)
            self.assertEqual(FindingLocationStatus.Active,
                             LocationFindingReference.objects.get(location=shared, finding=self.fa_high).status)
        self.assertEqual(405, self.get(self.owner, "pro_location_reference_status", shared.id).status_code)
        # Rows the reader cannot edit offer no selection.
        reader_rows = self.get(self.reader, "pro_location_findings", shared.id)
        self.assertFalse(reader_rows.context["selectable"])
        self.assertTrue(self.get(self.owner, "pro_location_findings", shared.id).context["selectable"])

    def test_detail_query_count_is_bounded(self):
        location = self.shared.location_id

        def queries(name):
            self.client.force_login(self.admin)
            self.client.get(reverse(name, args=[location]))
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(reverse(name, args=[location])).status_code)
            return len(ctx.captured_queries)

        names = ("pro_location", "pro_location_assets", "pro_location_findings")
        before = {name: queries(name) for name in names}
        for i in range(6):
            product = Product.objects.create(name=f"AS1 Extra {i}", prod_type=self.alpha.prod_type, description="x")
            finding = self.make_finding(self.make_test(product), f"AS1 extra {i}", "Low")
            self.shared.location.associate_with_finding(finding)
            DojoMeta.objects.create(location=self.shared.location, location_product=product, name=f"f{i}", value="v")
        self.assertEqual(before, {name: queries(name) for name in names})


class AttackSurfaceURLFormTest(AttackSurfaceWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def form(self, **fields):
        return {"protocol": "https", "host": "new.example.com", "port": "", "path": "", "query": "", "fragment": "",
                "user_info": "", **fields}

    def test_create_ties_the_url_to_chosen_assets_and_findings(self):
        response = self.post(self.owner, "pro_url_new", data=self.form(
            path="/api", products=[self.alpha.id], findings=[self.fa_crit.id], tags=["Edge", "edge", "api"]))
        self.assertRedirects(response, reverse("pro_urls"), fetch_redirect_response=False)
        url = URL.objects.get(host="new.example.com")
        self.assertEqual(("api", 443), (url.path, url.port))  # normalised by the OSS model
        self.assertEqual({self.alpha.id}, set(LocationProductReference.objects.filter(location=url.location)
                                              .values_list("product_id", flat=True)))
        self.assertTrue(LocationFindingReference.objects.filter(location=url.location, finding=self.fa_crit).exists())
        self.assertEqual({"edge", "api"}, set(url.location.tags.values_list("name", flat=True)))

    def test_create_validation_and_permissions(self):
        before = URL.objects.count()
        cases = {
            "hidden asset": self.form(products=[self.bravo.id]),
            "hidden finding": self.form(findings=[self.fb.id]),
            "no asset or finding": self.form(),
            "no host": self.form(host="", products=[self.alpha.id]),
            "port": self.form(port="70000", products=[self.alpha.id]),
            "bad tag": self.form(products=[self.alpha.id], tags=["two words"]),
        }
        for label, data in cases.items():
            with self.subTest(case=label):
                response = self.post(self.owner, "pro_url_new", data=data)
                self.assertEqual(200, response.status_code)
                self.assertTrue(response.context["form"].errors)
        self.assertEqual(before, URL.objects.count())
        # Superusers may record a URL tied to nothing (they see every location).
        self.post(self.admin, "pro_url_new", data=self.form(host="admin-only.example.com"))
        self.assertTrue(URL.objects.filter(host="admin-only.example.com").exists())
        self.assertEqual(404, self.get(self.outsider, "pro_url_new").status_code)
        self.read_only(self.reader)
        self.assertEqual(404, self.get(self.reader, "pro_url_new").status_code)
        self.assertEqual(404, self.post(self.reader, "pro_url_new",
                                        data=self.form(products=[self.alpha.id])).status_code)
        self.assertEqual(404, self.get(self.reader, "pro_url_edit", self.own.id).status_code)

    def assert_postback_hides(self, response):
        """The re-rendered form names neither the hidden asset nor the hidden finding, nor carries their ids."""
        self.assertEqual(200, response.status_code)
        self.assertTrue(response.context["form"].errors)
        content = response.content.decode()
        for secret in ("AS1 Bravo Secret", "AS1 bravo secret finding", "CVE-2099-0001"):
            self.assertNotIn(secret.lower(), content.lower())  # Finding.save title-cases titles
        products = content[content.index('id="id_products"'):]
        findings = content[content.index('id="id_findings"'):]
        self.assertNotIn(f'value="{self.bravo.id}"', products[:products.index("</select>")])
        self.assertNotIn(f'value="{self.fb.id}"', findings[:findings.index("</select>")])
        errors = response.context["form"].errors.as_text()
        self.assertNotIn(str(self.bravo.id), errors)
        self.assertNotIn(str(self.fb.id), errors)

    def test_invalid_postback_never_renders_hidden_choices(self):
        Finding.objects.filter(pk=self.fb.pk).update(cve="CVE-2099-0001")
        hidden = {"products": [self.alpha.id, self.bravo.id], "findings": [self.fa_high.id, self.fb.id]}
        self.assert_postback_hides(self.post(self.owner, "pro_url_new", data=self.form(host="", **hidden)))
        self.assert_postback_hides(self.post(self.owner, "pro_url_edit", self.own.id,
                                             data=self.form(host="", **hidden)))
        # The user's own choices survive the postback.
        response = self.post(self.owner, "pro_url_new", data=self.form(host="", **hidden))
        self.assertEqual(({str(self.alpha.id)}, {str(self.fa_high.id)}),
                         (response.context["selected_products"], response.context["selected_findings"]))
        self.assertEqual(0, URL.objects.filter(host="").count())

    def test_edit_renames_a_url_the_user_holds_alone(self):
        response = self.post(self.owner, "pro_url_edit", self.own.id, data=self.form(
            host="own.example.com", path="renamed", products=[self.alpha.id], findings=[self.fa_high.id],
            tags=["fresh"]))
        self.assertRedirects(response, reverse("pro_urls"), fetch_redirect_response=False)
        self.own.refresh_from_db()
        self.assertEqual("renamed", self.own.path)
        self.assertEqual("https://own.example.com/renamed", Location.objects.get(pk=self.own.location_id).location_value)
        self.assertEqual(["fresh"], list(self.own.location.tags.values_list("name", flat=True)))

    def test_edit_refuses_renaming_a_shared_url_and_keeps_hidden_references(self):
        response = self.post(self.owner, "pro_url_edit", self.shared.id, data=self.form(
            host="hijacked.example.com", path="login", products=[self.alpha.id]))
        self.assertEqual(200, response.status_code)
        self.assertIn("cannot be changed here", " ".join(response.context["form"].non_field_errors()))
        self.shared.refresh_from_db()
        self.assertEqual("shared.example.com", self.shared.host)
        # Dropping every association the owner can see leaves Bravo's references alone.
        self.post(self.owner, "pro_url_edit", self.shared.id, data=self.form(host="shared.example.com", path="login"))
        refs = LocationProductReference.objects.filter(location=self.shared.location)
        self.assertEqual({self.bravo.id}, set(refs.values_list("product_id", flat=True)))
        self.assertTrue(LocationFindingReference.objects.filter(location=self.shared.location, finding=self.fb).exists())
        self.assertFalse(LocationFindingReference.objects.filter(location=self.shared.location,
                                                                 finding=self.fa_high).exists())
        self.assertEqual(["shared-secret-tag"], list(self.shared.location.tags.values_list("name", flat=True)))

    def test_edit_refuses_a_duplicate_value_and_hidden_choices(self):
        response = self.post(self.admin, "pro_url_edit", self.own.id, data=self.form(
            host="shared.example.com", path="login", products=[self.alpha.id]))
        self.assertIn("That URL already exists.", " ".join(response.context["form"].non_field_errors()))
        response = self.post(self.owner, "pro_url_edit", self.own.id, data=self.form(
            host="own.example.com", path="home", products=[self.alpha.id, self.bravo.id]))
        self.assertIn("products", response.context["form"].errors)
        self.assertFalse(LocationProductReference.objects.filter(location=self.own.location, product=self.bravo).exists())
        edit = self.get(self.owner, "pro_url_edit", self.shared.id)
        self.assertEqual([self.alpha.id], edit.context["form"].initial["products"])
        self.assertNotContains(edit, "AS1 Bravo Secret")
        self.assertNotContains(edit, "shared-secret-tag")


class AttackSurfaceComponentsTest(AttackSurfaceWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def rows(self, user, **params):
        return {row["component_name"]: row for row in self.get(user, "pro_components", data=params).context["page"]}

    def test_components_count_only_the_users_findings(self):
        rows = self.rows(self.owner)
        self.assertNotIn("libbravo-secret", rows)
        self.assertEqual(("1.0, 1.1", 2, 2, 0), (rows["libalpha"]["component_version"], rows["libalpha"]["total"],
                                                 rows["libalpha"]["active"], rows["libalpha"]["duplicate"]))
        self.assertEqual((1, 0), (rows[None]["total"], rows[None]["active"]))
        self.assertNotContains(self.get(self.owner, "pro_components"), "libbravo-secret")
        self.assertIn("libbravo-secret", self.rows(self.admin))
        self.assertEqual({}, self.rows(self.outsider))

    def test_components_filters_and_sort(self):
        self.assertEqual(["libalpha"], list(self.rows(self.owner, component="alpha")))
        self.assertEqual(["libalpha"], list(self.rows(self.owner, version="1.1")))
        self.assertEqual(["libalpha"], list(self.rows(self.owner, total="2", total_op="eq")))
        names = [r["component_name"] for r in self.get(self.admin, "pro_components").context["page"]]
        self.assertEqual("libalpha", names[0])  # Pro's default: most findings first


class AttackSurfaceFeatureFlagTest(AttackSurfaceWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def nav_keys(self, user):
        return {node["key"] for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))}

    def test_nav_shows_the_phase_one_items(self):
        keys = self.nav_keys(self.owner)
        self.assertTrue({"attack_surface.locations", "attack_surface.urls", "attack_surface.components"} <= keys)
        self.assertFalse({"attack_surface.endpoints", "attack_surface.hosts"} & keys)
        self.assertNotIn("attack_surface.migrate", keys)
        self.assertIn("attack_surface.migrate", self.nav_keys(self.admin))

    def test_pages_and_nav_gated_by_locations_enabled(self):
        location = self.shared.location_id
        with override_settings(V3_FEATURE_LOCATIONS=False):
            for name, args in (("pro_locations", ()), ("pro_urls", ()), ("pro_location", (location,)),
                               ("pro_location_assets", (location,)), ("pro_location_findings", (location,)),
                               ("pro_url_new", ()), ("pro_url_edit", (self.own.id,))):
                with self.subTest(page=name):
                    self.assertEqual(404, self.get(self.admin, name, *args).status_code)
            self.assertEqual(404, self.post(self.admin, "pro_location_reference_status", location,
                                            data={"status": "Mitigated", "finding": [self.fa_high.id]}).status_code)
            keys = self.nav_keys(self.admin)
            self.assertFalse({"attack_surface.locations", "attack_surface.urls"} & keys)
            self.assertIn("attack_surface.components", keys)
            self.assertEqual(200, self.get(self.admin, "pro_components").status_code)
        self.assertEqual(FindingLocationStatus.Active,
                         LocationFindingReference.objects.get(location=location, finding=self.fa_high).status)
