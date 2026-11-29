"""
Location Map (P8 8.3; remediation-explorer.md "Location Map"): one asset's locations by region (URLs, Source Code,
Dependencies, Container Images, Certificates) and group, as JSON nodes and edges for the hierarchy canvas.
"""
import json
import re

from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.location.models import LocationProductReference
from dojo.models import Dojo_User, Engagement, Finding, Product, Product_Type, Test, Test_Type
from dojo.pro.attack_surface.models import (
    Certificate,
    CertificateAsset,
    CertificateFinding,
    ContainerImage,
    ContainerImageAsset,
    ContainerImageFinding,
)
from dojo.url.models import URL
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld

# Unanchored: pghistory prefixes every write with its own "SELECT set_config(...)" in the same statement.
WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)", re.IGNORECASE)
ENDPOINTS = ("pro_asset_location_map", "pro_asset_location_map_load", "pro_asset_location_map_expand",
             "pro_asset_location_map_stats")
SECRETS = ("hidden-secret.example.com", "bravo", "lmap secret")


def make_test(product, test_type):
    now = timezone.now()
    engagement = Engagement.objects.create(name=f"Eng {product.name}", product=product, target_start=now,
                                           target_end=now)
    return Test.objects.create(engagement=engagement, test_type=test_type, scan_type=test_type.name,
                               target_start=now, target_end=now)


def make_finding(test, title, severity, reporter, *, active=True, file_path=None, component=(None, None)):
    finding = Finding(test=test, title=title, severity=severity, reporter=reporter, active=active, verified=True,
                      description="d", mitigation="m", impact="i", file_path=file_path,
                      component_name=component[0], component_version=component[1])
    finding.save_no_options()
    return finding


class LocationMapWorld:

    """
    Org One holds Alpha (the owner's asset). Org Two holds Bravo, seen only by the superuser.
    Alpha: findings High (src/app/views.py, libalpha 1.0), Critical (src/app/models.py, libalpha 1.1) and a closed Low
    (src/app/views.py). URLs: shared.example.com/login (Alpha's High and Bravo's Critical), own.example.com/home
    (Alpha's High) and own.example.com/admin (Alpha references it, no finding); hidden-secret.example.com (Bravo only).
    One image and one certificate on Alpha (each with Alpha's Critical), one image only on Bravo.
    """

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="lmap-admin", is_superuser=True, is_staff=True)
        cls.owner = Dojo_User.objects.create(username="lmap-owner")
        cls.outsider = Dojo_User.objects.create(username="lmap-outsider")
        cls.test_type, _ = Test_Type.objects.get_or_create(name="LMap Unit Scan")
        cls.org1 = Product_Type.objects.create(name="LMap Org One")
        org2 = Product_Type.objects.create(name="LMap Org Two")
        cls.alpha = Product.objects.create(name="LMap Alpha", prod_type=cls.org1, description="a")
        cls.bravo = Product.objects.create(name="LMap Bravo Secret", prod_type=org2, description="b")
        cls.alpha.authorized_users.add(cls.owner)
        cls.alpha_test = make_test(cls.alpha, cls.test_type)
        bravo_test = make_test(cls.bravo, cls.test_type)
        cls.fa_high = make_finding(cls.alpha_test, "LMap alpha high", "High", cls.admin,
                                   file_path="src/app/views.py", component=("libalpha", "1.0"))
        cls.fa_crit = make_finding(cls.alpha_test, "LMap alpha critical", "Critical", cls.admin,
                                   file_path="src/app/models.py", component=("libalpha", "1.1"))
        cls.fa_closed = make_finding(cls.alpha_test, "LMap alpha closed", "Low", cls.admin, active=False,
                                     file_path="src/app/views.py")
        cls.fb = make_finding(bravo_test, "LMap secret finding", "Critical", cls.admin,
                              file_path="secret/bravo.py", component=("libbravo-secret", "9.9"))
        cls.shared = URL.get_or_create_from_values(protocol="https", host="shared.example.com", path="login")
        cls.own = URL.get_or_create_from_values(protocol="https", host="own.example.com", path="home")
        cls.admin_url = URL.get_or_create_from_values(protocol="https", host="own.example.com", path="admin")
        cls.hidden = URL.get_or_create_from_values(protocol="https", host="hidden-secret.example.com")
        cls.shared.location.associate_with_finding(cls.fa_high)
        cls.shared.location.associate_with_finding(cls.fb)
        cls.own.location.associate_with_finding(cls.fa_high)
        cls.hidden.location.associate_with_finding(cls.fb)
        LocationProductReference.objects.create(location=cls.admin_url.location, product=cls.alpha)
        now = timezone.now()
        cls.image = ContainerImage.objects.create(organization=cls.org1, registry="registry.example.com",
                                                  repository="team/web", tag="1.0")
        ContainerImageAsset.objects.create(image=cls.image, product=cls.alpha, last_seen=now)
        ContainerImageFinding.objects.create(image=cls.image, finding=cls.fa_crit)
        bravo_image = ContainerImage.objects.create(organization=org2, registry="registry.example.com",
                                                    repository="bravo/secret", tag="1.0")
        ContainerImageAsset.objects.create(image=bravo_image, product=cls.bravo, last_seen=now)
        ContainerImageFinding.objects.create(image=bravo_image, finding=cls.fb)
        cls.certificate = Certificate.objects.create(organization=cls.org1, sha256_fingerprint="ab" * 32,
                                                     common_name="www.alpha.example.com", issuer="CN=LMap CA")
        CertificateAsset.objects.create(certificate=cls.certificate, product=cls.alpha, host="www.alpha.example.com",
                                        first_seen=now, last_seen=now)
        CertificateFinding.objects.create(certificate=cls.certificate, finding=cls.fa_crit)

    def load(self, user, product=None, **params):
        self.client.force_login(user)
        response = self.client.get(reverse("pro_asset_location_map_load", args=[(product or self.alpha).id]), params)
        self.assertEqual(200, response.status_code, response.content[:300])
        return response.json()

    def expand(self, user, product=None, **params):
        self.client.force_login(user)
        response = self.client.get(reverse("pro_asset_location_map_expand", args=[(product or self.alpha).id]),
                                   params)
        self.assertEqual(200, response.status_code, response.content[:300])
        return response.json()

    @staticmethod
    def by_kind(data, kind):
        return {(node["location_type"], node["name"]): node for node in data["nodes"] if node["node_kind"] == kind}


class LocationMapTest(LocationMapWorld, PinnedMfaClockMixin, PinnedRulesListenerMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_map_json_has_regions_groups_and_edges_with_counts(self):
        data = self.load(self.owner)
        self.assertEqual({"id": self.alpha.id, "name": "LMap Alpha"}, data["asset"])
        regions = self.by_kind(data, "type")
        self.assertEqual(["url", "code", "dependency", "image", "certificate"],
                         [node["location_type"] for node in data["nodes"] if node["node_kind"] == "type"])
        summary = {row["type"]: (row["locations"], row["groups"], row["findings"]) for row in data["location_types"]}
        # URLs: shared/login, own/home, own/admin in two hosts; distinct active findings High (twice) -> 1.
        self.assertEqual({"url": (3, 2, 1), "code": (2, 1, 2), "dependency": (2, 1, 2), "image": (1, 1, 1),
                          "certificate": (1, 1, 1)}, summary)
        groups = self.by_kind(data, "group")
        self.assertEqual({("url", "own.example.com"), ("url", "shared.example.com"), ("code", "src/app"),
                          ("dependency", "libalpha"), ("image", "registry.example.com/team/web"),
                          ("certificate", "CN=LMap CA")}, set(groups))
        own = groups["url", "own.example.com"]
        self.assertEqual((2, 1, "High", "Active", 2, True),
                         (own["locations_count"], own["findings_count"], own["severity"], own["status"],
                          own["total_children"], own["has_more_children"]))
        code = groups["code", "src/app"]
        self.assertEqual((2, 2, "Critical"), (code["locations_count"], code["findings_count"], code["severity"]))
        url_region = regions["url", "URLs"]
        self.assertEqual((3, 1, 2, False), (url_region["locations_count"], url_region["findings_count"],
                                            url_region["total_children"], url_region["has_more_children"]))
        edges = {(edge["source_id"], edge["target_id"]) for edge in data["edges"]}
        self.assertIn((url_region["id"], own["id"]), edges)
        self.assertEqual(len(groups), len(edges))
        self.assertEqual({10, 100}, {data["limits"]["per_level"], data["limits"]["max_limit"]})

    def test_expand_a_group_lists_its_locations_and_stats_count_by_severity(self):
        data = self.expand(self.owner, type="url", group="own.example.com")
        leaves = self.by_kind(data, "location")
        self.assertEqual({("url", "https://own.example.com/admin"), ("url", "https://own.example.com/home")},
                         set(leaves))
        home = leaves["url", "https://own.example.com/home"]
        admin = leaves["url", "https://own.example.com/admin"]
        self.assertEqual((1, "Active", "High", self.own.location_id), (home["findings_count"], home["status"],
                                                                         home["severity"], home["location_id"]))
        self.assertEqual((0, "Mitigated", None), (admin["findings_count"], admin["status"], admin["severity"]))
        self.assertEqual(reverse("pro_location", args=[self.own.location_id]), home["url"])
        self.assertEqual((2, False), (data["total"], data["has_more"]))
        code = self.by_kind(self.expand(self.owner, type="code", group="src/app"), "location")
        self.assertEqual({"src/app/views.py": 1, "src/app/models.py": 1},
                         {name: node["findings_count"] for (_type, name), node in code.items()})
        self.client.force_login(self.owner)
        stats = self.client.get(reverse("pro_asset_location_map_stats", args=[self.alpha.id]),
                                {"type": "code", "group": "src/app"}).json()
        self.assertEqual({"Critical": 1, "High": 1, "Medium": 0, "Low": 0, "Info": 0, "total": 2},
                         {**{row["severity"]: row["count"] for row in stats["rows"]}, "total": stats["total"]})
        stats = self.client.get(reverse("pro_asset_location_map_stats", args=[self.alpha.id]),
                                {"type": "url", "group": "shared.example.com",
                                 "value": "https://shared.example.com/login"}).json()
        self.assertEqual(1, stats["total"])  # Bravo's Critical on the same location is not counted

    def test_hidden_assets_locations_and_findings_never_show_or_count(self):
        def everything(user):
            texts, totals = [], []
            data = self.load(user)
            texts.append(json.dumps(data))
            totals.append([(node["id"], node["findings_count"]) for node in data["nodes"]])
            for node in data["nodes"]:
                if node["node_kind"] == "group":
                    expanded = self.expand(user, type=node["location_type"], group=node["name"])
                    texts.append(json.dumps(expanded))
                    for leaf in expanded["nodes"]:
                        self.client.force_login(user)
                        stats = self.client.get(reverse("pro_asset_location_map_stats", args=[self.alpha.id]),
                                                {"type": leaf["location_type"], "group": node["name"],
                                                 "value": leaf["location_value"]}).json()
                        totals.append((leaf["name"], stats["total"]))
            return "\n".join(texts).lower(), totals

        owner_text, owner_totals = everything(self.owner)
        for secret in SECRETS:
            self.assertNotIn(secret, owner_text)
        admin_text, admin_totals = everything(self.admin)
        # Alpha's map is Alpha's for the superuser too: Bravo's finding on the shared location never counts.
        self.assertEqual(owner_totals, admin_totals)
        shared = self.by_kind(self.load(self.admin), "group")["url", "shared.example.com"]
        self.assertEqual((1, "High"), (shared["findings_count"], shared["severity"]))
        self.assertIn(("https://shared.example.com/login", 1), admin_totals)
        for secret in SECRETS:
            self.assertNotIn(secret, admin_text)
        # Bravo's own map is seen by the superuser only.
        self.client.force_login(self.owner)
        for name in ENDPOINTS:
            with self.subTest(endpoint=name):
                self.assertEqual(404, self.client.get(reverse(name, args=[self.bravo.id]),
                                                      {"type": "url", "group": "x"}).status_code)
        bravo = self.load(self.admin, self.bravo)
        self.assertIn(("url", "hidden-secret.example.com"), self.by_kind(bravo, "group"))
        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.get(reverse("pro_asset_location_map_load",
                                                      args=[self.alpha.id])).status_code)

    def test_cap_aggregates_the_overflow_and_load_returns_the_rest(self):
        for i in range(13):
            url = URL.get_or_create_from_values(protocol="https", host=f"h{i:02d}.cap.example.com", path="p")
            if i < 4:
                url.location.associate_with_finding(self.fa_crit)
            else:
                LocationProductReference.objects.create(location=url.location, product=self.alpha)
        data = self.load(self.owner)
        url_groups = [node for node in data["nodes"] if node["node_kind"] == "group" and node["location_type"] == "url"]
        self.assertEqual(10, len(url_groups))
        more = [node for node in data["nodes"] if node["node_kind"] == "more" and node["location_type"] == "url"]
        self.assertEqual(1, len(more))
        region = self.by_kind(data, "type")["url", "URLs"]
        self.assertEqual((15, 16, 2, True), (region["total_children"], region["locations_count"],
                                             region["findings_count"], region["has_more_children"]))
        # Groups with active findings come first (the six hosts carrying Alpha's High or Critical), then by name.
        drawn = {node["name"] for node in url_groups}
        findings_of = {f"h{i:02d}.cap.example.com": ({self.fa_crit.id} if i < 4 else set()) for i in range(13)}
        findings_of |= {"own.example.com": {self.fa_high.id}, "shared.example.com": {self.fa_high.id}}
        self.assertTrue({host for host, ids in findings_of.items() if ids} <= drawn)
        rest = set(findings_of) - drawn
        self.assertEqual({f"h{i:02d}.cap.example.com" for i in range(8, 13)}, rest)
        self.assertEqual((5, 5, 0, region["id"]),
                         (more[0]["total_children"], more[0]["locations_count"], more[0]["findings_count"],
                          more[0]["parent_id"]))
        self.assertIn((region["id"], more[0]["id"]), {(e["source_id"], e["target_id"]) for e in data["edges"]})
        page = self.expand(self.owner, type="url", offset=10, limit=10)
        self.assertEqual(rest, {node["name"] for node in page["nodes"] if node["node_kind"] == "group"})
        self.assertEqual((15, False), (page["total"], page["has_more"]))
        self.assertFalse([node for node in page["nodes"] if node["node_kind"] == "more"])
        small = self.expand(self.owner, type="url", offset=0, limit=5)
        self.assertEqual({f"h{i:02d}.cap.example.com" for i in range(4)} | {"own.example.com"},
                         {node["name"] for node in small["nodes"] if node["node_kind"] == "group"})
        self.assertTrue(small["has_more"])
        # The summary of what this page left out: shared.example.com (Alpha's High) and h04-h12 (no findings).
        summary = small["nodes"][-1]
        self.assertEqual(("more", 10, 10, 1, "High"), (summary["node_kind"], summary["total_children"],
                                                       summary["locations_count"], summary["findings_count"],
                                                       summary["severity"]))
        capped = self.expand(self.owner, type="url", offset=0, limit=100000)
        self.assertEqual(15, len([node for node in capped["nodes"] if node["node_kind"] == "group"]))
        self.assertEqual(100, capped["limit"])

    def test_query_count_does_not_grow_with_locations(self):
        def counts():
            self.client.force_login(self.owner)
            out = []
            for name, params in (("pro_asset_location_map_load", {}),
                                 ("pro_asset_location_map_expand", {"type": "url", "group": "bulk.example.com"}),
                                 ("pro_asset_location_map_expand", {"type": "code", "group": "src/app"}),
                                 ("pro_asset_location_map_stats", {"type": "url"}),
                                 ("pro_asset_location_map", {})):
                url = reverse(name, args=[self.alpha.id])
                self.client.get(url, params)
                with CaptureQueriesContext(connection) as ctx:
                    self.assertEqual(200, self.client.get(url, params).status_code)
                out.append(len(ctx.captured_queries))
            return out

        def grow(start, stop):
            for i in range(start, stop):
                URL.get_or_create_from_values(protocol="https", host="bulk.example.com",
                                              path=f"p{i}").location.associate_with_finding(self.fa_high)
                URL.get_or_create_from_values(protocol="https", host=f"g{i}.example.com",
                                              path="x").location.associate_with_finding(self.fa_crit)
                make_finding(self.alpha_test, f"LMap extra {i}", "Medium", self.admin, file_path=f"src/app/f{i}.py",
                             component=(f"pkg{i}", "1"))

        grow(0, 3)
        small = counts()
        grow(3, 30)
        self.assertEqual(small, counts())

    def test_get_writes_nothing(self):
        self.client.force_login(self.owner)
        for name, params in (("pro_asset_location_map", {}), ("pro_asset_location_map_load", {}),
                             ("pro_asset_location_map_expand", {"type": "url", "group": "own.example.com"}),
                             ("pro_asset_location_map_stats", {"type": "url"})):
            with self.subTest(endpoint=name), CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(reverse(name, args=[self.alpha.id]), params).status_code)
            # The page's breadcrumb is kept in the session, as on every OSS page: the only write allowed.
            self.assertEqual([], [q["sql"][:90] for q in ctx.captured_queries
                                  if WRITES.search(q["sql"]) and "django_session" not in q["sql"]])
            self.assertEqual(405, self.client.post(reverse(name, args=[self.alpha.id]), params).status_code)

    def test_bad_parameters_are_refused(self):
        self.client.force_login(self.owner)
        expand = reverse("pro_asset_location_map_expand", args=[self.alpha.id])
        self.assertEqual(400, self.client.get(expand, {"type": "nope"}).status_code)
        self.assertEqual(400, self.client.get(expand, {"type": "url", "offset": "-3"}).status_code)
        stats = reverse("pro_asset_location_map_stats", args=[self.alpha.id])
        self.assertEqual(400, self.client.get(stats, {"type": "cloud"}).status_code)

    def test_huge_counts_are_refused_not_a_database_error(self):
        # A count past the cap is a 400 naming the parameter, never a 500 from the database (bigint overflow).
        self.client.force_login(self.owner)
        expand = reverse("pro_asset_location_map_expand", args=[self.alpha.id])
        for name in ("offset", "limit"):
            with self.subTest(parameter=name):
                response = self.client.get(expand, {"type": "url", name: str(10 ** 30)})
                self.assertEqual(400, response.status_code)
                self.assertIn(name, response.json()["detail"])
        self.assertEqual(400, self.client.get(expand, {"type": "url", "offset": "1000001"}).status_code)
        at_cap = self.client.get(expand, {"type": "url", "offset": "1000000"})
        self.assertEqual(200, at_cap.status_code)
        self.assertEqual([], [node for node in at_cap.json()["nodes"] if node["node_kind"] != "summary"])

    def test_page_renders_the_canvas_config_and_asset_button(self):
        self.client.force_login(self.owner)
        response = self.client.get(reverse("pro_asset_location_map", args=[self.alpha.id]))
        self.assertEqual(200, response.status_code)
        config = response.context["lmap_config"]
        self.assertEqual(reverse("pro_asset_location_map_load", args=[self.alpha.id]), config["urls"]["load"])
        self.assertEqual(["url", "code", "dependency", "image", "certificate"],
                         [row["type"] for row in config["types"]])
        asset_page = self.client.get(reverse("view_product", args=[self.alpha.id]))
        self.assertContains(asset_page, reverse("pro_asset_location_map", args=[self.alpha.id]))
        with override_settings(V3_FEATURE_LOCATIONS=False):
            asset_page = self.client.get(reverse("view_product", args=[self.alpha.id]))
        self.assertNotContains(asset_page, reverse("pro_asset_location_map", args=[self.alpha.id]))

    @override_settings(V3_FEATURE_LOCATIONS=False)
    def test_locations_off_is_404_everywhere(self):
        self.client.force_login(self.admin)
        for name in ENDPOINTS:
            with self.subTest(endpoint=name):
                self.assertEqual(404, self.client.get(reverse(name, args=[self.alpha.id]),
                                                      {"type": "url"}).status_code)


class LocationMapRbacOnTest(PinnedMfaClockMixin, RbacShadowMixin, RbacWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world("lmaprbac")
        a1_finding, b1_finding = cls.findings[cls.a1.pk], cls.findings[cls.b1.pk]
        Finding.objects.filter(pk=a1_finding.pk).update(file_path="src/a1.py")
        Finding.objects.filter(pk=b1_finding.pk).update(file_path="src/lmaprbac-b1-secret.py")
        cls.shared = URL.get_or_create_from_values(protocol="https", host="rbac-shared.example.com")
        cls.shared.location.associate_with_finding(Finding.objects.get(pk=a1_finding.pk))
        cls.shared.location.associate_with_finding(Finding.objects.get(pk=b1_finding.pk))
        cls.b1_only = URL.get_or_create_from_values(protocol="https", host="lmaprbac-b1-only.example.com")
        cls.b1_only.location.associate_with_finding(Finding.objects.get(pk=b1_finding.pk))

    def test_reader_sees_a1_only_and_never_b1(self):
        url = reverse("pro_asset_location_map_load", args=[self.a1.id])
        for user in (self.direct["Reader"], self.group_pt, self.global_reader, self.admin):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                data = self.client.get(url).json()
                groups = {(n["location_type"], n["name"]): n for n in data["nodes"] if n["node_kind"] == "group"}
                self.assertEqual({("url", "rbac-shared.example.com"), ("code", "src")}, set(groups))
                self.assertEqual(1, groups["url", "rbac-shared.example.com"]["findings_count"])
                self.assertNotIn("b1", json.dumps(data).lower())
        for user in (self.outsider, self.direct["Reader"]):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                if user is self.outsider:
                    self.assertEqual(404, self.client.get(url).status_code)
                for name in ENDPOINTS[1:]:
                    self.assertEqual(404, self.client.get(reverse(name, args=[self.b1.id]),
                                                          {"type": "url"}).status_code)
