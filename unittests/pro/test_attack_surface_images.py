"""
Attack Surface, part 3: Container Images. The import hook that records the image a Trivy, Grype or Anchore scan ran on,
All Images and the Container Image detail (Runs In, Built From with Link Repository / Unlink, Findings in This Image),
the derived_from links Link Repository draws through the hierarchy services, and the hierarchy's deploys_to edge
suggestions generated from the images.
"""
import re
from itertools import starmap
from unittest.mock import patch

from django.apps import apps
from django.contrib.messages import get_messages
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.importers.default_importer import DefaultImporter
from dojo.importers.default_reimporter import DefaultReImporter
from dojo.models import Development_Environment, Dojo_User, Engagement, Finding, Product, Product_Type, Test_Type
from dojo.pro.attack_surface import oci, tasks
from dojo.pro.attack_surface import services as as_services
from dojo.pro.attack_surface.models import ContainerImage, ContainerImageAsset, ContainerImageFinding
from dojo.pro.hierarchy import edges
from dojo.pro.hierarchy import services as hierarchy
from dojo.pro.hierarchy.models import AssetLink, EdgeSuggestion, Origin, Relationship
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_attack_surface_locations import AttackSurfaceWorld

# Unanchored: pghistory prefixes every write with its own "SELECT set_config(...)" in the same statement.
WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)", re.IGNORECASE)
TIMEOUT_TEXT = "The page took too long to load and was stopped."
TRIVY, GRYPE, ANCHORE = "Trivy Scan", "Anchore Grype", "Anchore Enterprise Policy Check"
TEAMDOJO = "index.docker.io/library/teamdojo:latest"
VULNERABLE = "index.docker.io/library/vulnerable-image@sha256:9d8825ab20ac86b40eb71495bece1608a302fb180384740697a28c2b0a5a0fc6"
BUILDER = "gcr.io/jenkinsxio/builder-maven@sha256:8fdd536f0caa79bb924b9c1b9451b49957322d1b07ab23def8c9a49448e5d462"
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
# Everything the owner must never see: the hidden asset of Org One, its finding and image, and Org Two's data.
# Compared case-insensitively: Finding.save title-cases titles.
SECRETS = ("AS3 Hidden Secret Runner", "AS3 hidden secret finding", "hidden-secret/app", "AS3 Bravo Secret",
           "AS3 bravo secret finding", "bravo-secret/api", "AS3 Org Two")


def image(repository, *, registry="registry.example.com", tag="1.0", digest=""):
    return {"registry": registry, "repository": repository, "tag": tag, "digest": digest, "oci_source": "",
            "oci_revision": ""}


class ImageWorld(AttackSurfaceWorld):

    """
    Org One holds Alpha Repo and Runner (the owner's and the reader's assets) and Hidden Secret Runner (the teammate's,
    hidden from the owner); Org Two holds Bravo Secret (the Bravo member's). The editor may edit every asset of Org One.
    Images: web (runs in Runner and in the hidden runner), hidden-secret/app (only in the hidden runner) and, in Org Two,
    bravo-secret/api.
    """

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="as3-admin", is_superuser=True, is_staff=True)
        cls.owner = Dojo_User.objects.create(username="as3-owner")
        cls.reader = Dojo_User.objects.create(username="as3-reader")
        cls.teammate = Dojo_User.objects.create(username="as3-teammate")
        cls.editor = Dojo_User.objects.create(username="as3-org-editor")
        cls.bravo_user = Dojo_User.objects.create(username="as3-bravo-member")
        cls.outsider = Dojo_User.objects.create(username="as3-outsider")
        cls.test_type, _ = Test_Type.objects.get_or_create(name="AS3 Unit Scan")
        cls.org1 = Product_Type.objects.create(name="AS3 Org One")
        cls.org2 = Product_Type.objects.create(name="AS3 Org Two")
        cls.org1.authorized_users.add(cls.editor)
        cls.repo = Product.objects.create(name="AS3 Alpha Repo", prod_type=cls.org1, description="r")
        cls.runner = Product.objects.create(name="AS3 Runner", prod_type=cls.org1, description="a")
        cls.hidden = Product.objects.create(name="AS3 Hidden Secret Runner", prod_type=cls.org1, description="h")
        cls.bravo = Product.objects.create(name="AS3 Bravo Secret", prod_type=cls.org2, description="b")
        for product in (cls.repo, cls.runner):
            product.authorized_users.add(cls.owner, cls.reader)
        cls.hidden.authorized_users.add(cls.teammate)
        cls.bravo.authorized_users.add(cls.bravo_user)
        cls.runner_test = cls.make_test(cls.runner)
        cls.hidden_test = cls.make_test(cls.hidden)
        cls.bravo_test = cls.make_test(cls.bravo)
        cls.f_high = cls.make_finding(cls.runner_test, "AS3 runner high", "High")
        cls.f_closed = cls.make_finding(cls.runner_test, "AS3 runner closed", "Low", active=False)
        cls.f_hidden = cls.make_finding(cls.hidden_test, "AS3 hidden secret finding", "Critical")
        cls.f_bravo = cls.make_finding(cls.bravo_test, "AS3 bravo secret finding", "Critical")
        cls.web = cls.record(cls.runner, image("acme/web", digest=DIGEST_A), cls.f_high, cls.f_closed)
        cls.record(cls.hidden, image("acme/web", digest=DIGEST_A), cls.f_hidden)
        cls.secret = cls.record(cls.hidden, image("hidden-secret/app"), cls.f_hidden)
        cls.bravo_image = cls.record(cls.bravo, image("bravo-secret/api", digest=DIGEST_B), cls.f_bravo)

    @classmethod
    def record(cls, product, data, *findings):
        ids = as_services.record_images(product.id, [{"image": data, "finding_ids": [f.id for f in findings]}])
        return ContainerImage.objects.get(pk=ids[0])

    def post(self, user, name, *args, data=None):
        self.client.cookies.pop("messages", None)  # each response's messages only, not an earlier request's
        return super().post(user, name, *args, data=data)

    def messages(self, response):
        return [str(message) for message in get_messages(response.wsgi_request)]

    def assert_no_secrets(self, content):
        for secret in SECRETS:
            self.assertNotIn(secret.lower(), content.lower())

    def assert_asset_id_not_echoed(self, content, asset_id):
        """Every place a page names an asset by id: its link, a form or picker value, and a JSON payload key."""
        echoes = (rf"/product/{asset_id}(?!\d)", rf'value="{asset_id}"', rf'data-value="{asset_id}"',
                  rf'"(?:id|pk|product|product_id|asset|asset_id|built_from|built_from_id)"\s*:\s*"?{asset_id}(?!\d)')
        for echo in echoes:
            self.assertIsNone(re.search(echo, content), echo)

    def rows(self, user, **params):
        response = self.get(user, "pro_container_images", data=params)
        self.assertEqual(200, response.status_code)
        return {row.value_text: row for row in response.context["page"].object_list}

    def link(self, user, target, product, revision=""):
        return self.post(user, "pro_container_image_link", target.id, data={"product": product.id,
                                                                            "revision": revision})

    def derived(self):
        return set(AssetLink.objects.filter(relationship=Relationship.DERIVED_FROM)
                   .values_list("source_id", "target_id", "origin"))


class ContainerImageIdentityTest(DojoTestCase):

    def test_image_identity_follows_pros_rules(self):
        hub = oci.normalise({"registry": "docker.io", "repository": "nginx", "tag": "1.25"})
        self.assertEqual(oci.normalise({"registry": "", "repository": "library/nginx", "tag": "1.25"}), hub)
        self.assertEqual(("index.docker.io", "library/nginx", False), (hub["registry"], hub["repository"],
                                                                         hub["digest_known"]))
        self.assertEqual("index.docker.io/library/nginx:1.25", oci.value(hub["registry"], hub["repository"], hub["tag"],
                                                                         hub["digest"], hub["digest_known"]))
        pinned = oci.normalise({"registry": "HTTPS://GHCR.io/", "repository": "acme/api", "tag": "1",
                                "digest": DIGEST_A.upper().replace("SHA256", "sha256")})
        self.assertEqual(("ghcr.io", DIGEST_A, True), (pinned["registry"], pinned["digest"], pinned["digest_known"]))
        # The digest is the identity when known; a tag-only image of the same repository is another image.
        self.assertEqual(f"ghcr.io/acme/api@{DIGEST_A}", oci.value("ghcr.io", "acme/api", "1", DIGEST_A, digest_known=True))
        self.assertNotEqual(oci.value("ghcr.io", "acme/api", "1", DIGEST_A, digest_known=True),
                            oci.value("ghcr.io", "acme/api", "1", "", digest_known=False))
        self.assertEqual(f"pkg:oci/api@{DIGEST_A}?repository_url=ghcr.io/acme/api&tag=1",
                         oci.purl("ghcr.io", "acme/api", "1", DIGEST_A, digest_known=True))
        # A malformed digest is unknown, never stored; no repository, or a part longer than its column, is no image.
        self.assertEqual(("", False), tuple(oci.normalise({"repository": "a", "digest": "md5:1"})[k]
                                            for k in ("digest", "digest_known")))
        self.assertIsNone(oci.normalise({"registry": "r", "repository": " "}))
        self.assertIsNone(oci.normalise({"repository": "a", "tag": "t" * 129}))
        self.assertIsNone(oci.normalise("not a dict"))


class ContainerImageImportHookTest(ImageWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.environment, _ = Development_Environment.objects.get_or_create(name="Development")
        cls.target = Product.objects.create(name="AS3 Import Target", prod_type=cls.org1, description="t")

    def engagement(self):
        return Engagement.objects.create(name="AS3 import", product=self.target, target_start=timezone.now(),
                                         target_end=timezone.now())

    def run_import(self, importer_class, path, scan_type, *, dispatch_error=None, **options):
        """A real import or reimport; the image hook's dispatches are collected, checked and run."""
        with patch("dojo.pro.attack_surface.signals.dojo_dispatch_task", side_effect=dispatch_error) as dispatch, \
                self.captureOnCommitCallbacks(execute=True), \
                (get_unit_tests_scans_path("") / path).open(encoding="utf-8") as scan:
            test = importer_class(scan_type=scan_type, user=self.admin, lead=self.admin, environment=self.environment,
                                  minimum_severity="Info", active=True, verified=True, scan_date=None,
                                  close_old_findings=False, **options).process_scan(scan)[0]
        calls = list(dispatch.call_args_list)
        if dispatch_error is None:
            for call in calls:
                task, product_id, images = call.args
                self.assertIs(tasks.capture_images, task)
                self.assertEqual((test.engagement.product_id, {}), (product_id, call.kwargs))
                task(product_id, images)
        return test, calls

    def images_of(self, product):
        return {i.value: i for i in ContainerImage.objects.filter(runs_in_ties__product=product)}

    def assert_captured(self, test, value, finding_count):
        found = self.images_of(self.target)
        self.assertEqual([value], list(found))
        record = found[value]
        self.assertEqual(self.org1.id, record.organization_id)
        self.assertEqual([self.target.id], list(ContainerImageAsset.objects.filter(image=record)
                                                .values_list("product_id", flat=True)))
        tied = set(ContainerImageFinding.objects.filter(image=record).values_list("finding_id", flat=True))
        self.assertEqual(set(Finding.objects.filter(test=test).values_list("id", flat=True)), tied)
        self.assertEqual(finding_count, len(tied))
        return record

    def test_trivy_import_records_the_image_and_reimport_is_idempotent(self):
        test, calls = self.run_import(DefaultImporter, "trivy/scheme_2_many_vulns.json", TRIVY,
                                      engagement=self.engagement())
        self.assertEqual(1, len(calls))
        self.assertEqual([image("teamdojo", registry="", tag="latest")], [e["image"] for e in calls[0].args[2]])
        record = self.assert_captured(test, TEAMDOJO, 5)
        self.assertEqual((False, "", None), (record.digest_known, record.digest, record.built_from_id))
        first_seen = ContainerImageAsset.objects.get(image=record).last_seen
        rows = (ContainerImage.objects.count(), ContainerImageAsset.objects.count(),
                ContainerImageFinding.objects.count())
        _test, calls = self.run_import(DefaultReImporter, "trivy/scheme_2_many_vulns.json", TRIVY, test=test)
        self.assertEqual(1, len(calls))
        again = self.assert_captured(test, TEAMDOJO, 5)
        self.assertEqual(record.id, again.id)
        self.assertEqual(rows, (ContainerImage.objects.count(), ContainerImageAsset.objects.count(),
                                ContainerImageFinding.objects.count()))
        self.assertGreater(ContainerImageAsset.objects.get(image=record).last_seen, first_seen)

    def test_grype_import_records_the_image(self):
        test, calls = self.run_import(DefaultImporter, "anchore_grype/check_all_fields.json", GRYPE,
                                      engagement=self.engagement())
        self.assertEqual(1, len(calls))
        record = self.assert_captured(test, VULNERABLE, Finding.objects.filter(test=test).count())
        self.assertEqual((True, "latest"), (record.digest_known, record.tag))
        _test, calls = self.run_import(DefaultReImporter, "anchore_grype/check_all_fields.json", GRYPE, test=test)
        self.assertEqual(record.id, self.assert_captured(test, VULNERABLE, record.finding_ties.count()).id)
        self.assertEqual(1, ContainerImage.objects.filter(organization=self.org1, repository__contains="vuln").count())

    def test_anchore_import_records_the_image(self):
        test, calls = self.run_import(DefaultImporter, "anchore_enterprise/one_check.json", ANCHORE,
                                      engagement=self.engagement())
        self.assertEqual(1, len(calls))
        record = self.assert_captured(test, BUILDER, 1)
        self.assertEqual(("gcr.io", "jenkinsxio/builder-maven", "latest"), (record.registry, record.repository,
                                                                            record.tag))
        _test, calls = self.run_import(DefaultReImporter, "anchore_enterprise/one_check.json", ANCHORE, test=test)
        self.assertEqual(record.id, self.assert_captured(test, BUILDER, 1).id)

    def test_other_scan_types_record_nothing(self):
        before = ContainerImage.objects.count()
        # Trivy Operator reports the image too, but it is not one of the three scanners; Trivy's Kubernetes scan
        # reports none.
        _test, calls = self.run_import(DefaultImporter, "trivy_operator/vulnerabilityreport_extended.json",
                                       "Trivy Operator Scan", engagement=self.engagement())
        self.assertEqual([], calls)
        _test, calls = self.run_import(DefaultImporter, "trivy/kubernetes.json", TRIVY, engagement=self.engagement())
        self.assertEqual([], calls)
        self.assertEqual(before, ContainerImage.objects.count())
        self.assertEqual({}, self.images_of(self.target))

    def test_a_failing_capture_never_breaks_the_import(self):
        with self.assertLogs("dojo.pro.hooks", level="ERROR") as logs:
            test, calls = self.run_import(DefaultImporter, "trivy/scheme_2_many_vulns.json", TRIVY,
                                          engagement=self.engagement(), dispatch_error=RuntimeError("broker down"))
        self.assertEqual(1, len(calls))
        self.assertTrue(any("post-import handler" in line for line in logs.output))
        self.assertEqual(5, Finding.objects.filter(test=test).count())
        self.assertEqual({}, self.images_of(self.target))
        # A malformed image, or one for an asset that is gone, records nothing and raises nothing.
        self.assertEqual([], as_services.record_images(self.target.id, [{"image": {"repository": ""}},
                                                                        {"image": "junk"}, "junk"]))
        self.assertEqual([], as_services.record_images(0, [{"image": image("acme/gone")}]))


class ContainerImagePagesTest(PinnedRulesListenerMixin, ImageWorld, PinnedMfaClockMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_list_shows_only_images_the_user_may_see(self):
        web = f"registry.example.com/acme/web@{DIGEST_A}"
        secret = "registry.example.com/hidden-secret/app:1.0"
        bravo = f"registry.example.com/bravo-secret/api@{DIGEST_B}"
        self.assertEqual({web}, set(self.rows(self.owner)))
        self.assertEqual({web, secret}, set(self.rows(self.teammate)))
        self.assertEqual({bravo}, set(self.rows(self.bravo_user)))
        self.assertEqual({web, secret, bravo}, set(self.rows(self.admin)))
        self.assertEqual({}, self.rows(self.outsider))
        self.assert_no_secrets(self.get(self.owner, "pro_container_images").content.decode())
        # Counts: the user's own findings and Runs In assets only.
        mine, every = self.rows(self.owner)[web], self.rows(self.admin)[web]
        self.assertEqual((2, 1, 1, 1, 1, "Active"), (mine.total_findings, mine.active_findings,
                                                     mine.mitigated_findings, mine.total_assets, mine.active_assets,
                                                     mine.overall_status))
        self.assertEqual((3, 2, 2, 2), (every.total_findings, every.active_findings, every.total_assets,
                                        every.active_assets))

    def test_filters_sort_and_search(self):
        self.record(self.runner, image("acme/tagonly", tag="edge"), self.f_high)
        tagonly = "registry.example.com/acme/tagonly:edge"
        web = f"registry.example.com/acme/web@{DIGEST_A}"
        self.assertEqual({tagonly}, set(self.rows(self.owner, digest_known="false")))
        self.assertEqual({web}, set(self.rows(self.owner, digest_known="true")))
        self.assertEqual({tagonly}, set(self.rows(self.owner, tag="edg")))
        self.assertEqual({web}, set(self.rows(self.owner, repository="acme/web", registry="example.com")))
        self.assertEqual({tagonly}, set(self.rows(self.owner, search="tagonly")))
        self.assertEqual({}, self.rows(self.owner, organization="Org Two"))
        self.assertEqual({web}, set(self.rows(self.owner, total_findings="2", total_findings_op="eq")))
        response = self.get(self.owner, "pro_container_images", data={"o": "repository"})
        self.assertEqual([tagonly, web], [row.value_text for row in response.context["page"].object_list])
        response = self.get(self.owner, "pro_container_images", data={"o": "nonsense"})
        self.assertEqual([tagonly, web], [row.value_text for row in response.context["page"].object_list])
        # Built From filters on names the user may view only: the hidden runner built the web image.
        as_services.link_repository(self.teammate, self.web, self.hidden)
        self.assertEqual({}, self.rows(self.owner, built_from="Hidden"))
        self.assertIsNone(self.rows(self.owner)[web].built_from_name)
        self.assertEqual({web}, set(self.rows(self.teammate, built_from="hidden")))

    def test_detail_never_names_hidden_assets_or_findings(self):
        # The teammate links the hidden runner as the web image's Built From asset.
        as_services.link_repository(self.teammate, self.web, self.hidden, "c0ffee")
        response = self.get(self.owner, "pro_container_image", self.web.id)
        self.assertEqual(200, response.status_code)
        content = response.content.decode()
        self.assert_no_secrets(content)
        self.assertIsNone(response.context["built_from"])
        self.assertContains(response, "No asset linked yet.")
        self.assertEqual([{"id": self.runner.id, "name": "AS3 Runner"}], response.context["runs_in"])
        self.assertEqual(1, response.context["severity"]["total"])
        findings = self.get(self.owner, "pro_container_image_findings", self.web.id)
        self.assertEqual({self.f_high.id, self.f_closed.id}, {row["finding"].id for row in findings.context["rows"]})
        self.assert_no_secrets(findings.content.decode())
        teammate = self.get(self.teammate, "pro_container_image", self.web.id)
        self.assertEqual({"id": self.hidden.id, "name": "AS3 Hidden Secret Runner"}, teammate.context["built_from"])
        self.assertContains(teammate, "c0ffee")

    def test_hidden_built_from_revision_is_never_shown(self):
        # The teammate links the hidden runner, at a revision naming a hidden branch, as the web image's Built From.
        as_services.link_repository(self.teammate, self.web, self.hidden, "HiddenBranch-Secret-Rev")
        for name, args, data in (("pro_container_image", (self.web.id,), {}), ("pro_container_images", (), {}),
                                 ("pro_container_images", (), {"built_from": "hidden"}),
                                 ("pro_container_images", (), {"search": "HiddenBranch"}),
                                 ("pro_container_image_findings", (self.web.id,), {})):
            with self.subTest(page=name, data=data):
                response = self.get(self.owner, name, *args, data=data)
                self.assertEqual(200, response.status_code)
                content = response.content.decode().lower()
                self.assert_no_secrets(content)
                self.assertNotIn("hiddenbranch-secret-rev", content)
                self.assertNotIn("as3-teammate", content)
        # No Link Repository, Change or Unlink for a Built From the owner cannot see: the dialog is not rendered.
        page = self.get(self.owner, "pro_container_image", self.web.id)
        self.assertFalse(page.context["can_edit"])
        for marker in ('id="pro-link-repository"', 'data-testid="image-link-repository"',
                       'data-testid="image-unlink-repository"', f'value="{self.hidden.id}"'):
            self.assertNotContains(page, marker)
        # The teammate, who sees the hidden runner, gets the revision and the actions.
        teammate = self.get(self.teammate, "pro_container_image", self.web.id)
        self.assertTrue(teammate.context["can_edit"])
        self.assertContains(teammate, 'value="HiddenBranch-Secret-Rev"')

    def test_hidden_built_from_cannot_be_unlinked_or_replaced(self):
        as_services.link_repository(self.teammate, self.web, self.hidden, "HiddenBranch-Secret-Rev")
        events = apps.get_model("pro_attack_surface", "ContainerImageEvent").objects.filter(pgh_obj=self.web)
        before = (events.count(), self.derived())
        # The signed-in user's id on <body> is not an asset id, even when the two are equal.
        self.assert_asset_id_not_echoed(f'<body data-user-id="{self.hidden.id}">', self.hidden.id)
        for name, data in (("pro_container_image_unlink", {}),
                           ("pro_container_image_link", {"product": self.repo.id, "revision": "mine"}),
                           ("pro_container_image_link", {"product": "", "revision": ""})):
            with self.subTest(post=name, data=data):
                response = self.post(self.owner, name, self.web.id, data=data)
                self.assertEqual(404, response.status_code)
                content = response.content.decode().lower()
                self.assert_no_secrets(content)
                self.assertNotIn("hiddenbranch-secret-rev", content)
                self.assert_asset_id_not_echoed(content, self.hidden.id)
                self.assertEqual([], self.messages(response))
        for call in (lambda: as_services.unlink_repository(self.owner, self.web),
                     lambda: as_services.link_repository(self.owner, self.web, self.repo)):
            with self.assertRaises(as_services.ImagePermissionError):
                call()
        self.web.refresh_from_db()
        self.assertEqual((self.hidden.id, "HiddenBranch-Secret-Rev", self.teammate.id),
                         (self.web.built_from_id, self.web.built_from_revision, self.web.built_from_by_id))
        self.assertEqual(before, (events.count(), self.derived()))
        # Whoever sees the current Built From may still change it.
        self.assertEqual(302, self.post(self.admin, "pro_container_image_unlink", self.web.id).status_code)
        self.web.refresh_from_db()
        self.assertIsNone(self.web.built_from_id)

    def test_detail_and_posts_404_outside_scope(self):
        for user, target in ((self.owner, self.secret), (self.owner, self.bravo_image), (self.outsider, self.web),
                             (self.bravo_user, self.web)):
            with self.subTest(user=user.username, image=target.id):
                self.assertEqual(404, self.get(user, "pro_container_image", target.id).status_code)
                self.assertEqual(404, self.get(user, "pro_container_image_findings", target.id).status_code)
                self.assertEqual(404, self.link(user, target, self.runner).status_code)
                self.assertEqual(404, self.post(user, "pro_container_image_unlink", target.id).status_code)
        self.assertEqual(404, self.get(self.owner, "pro_container_image", 999999).status_code)
        self.assertEqual(200, self.get(self.admin, "pro_container_image", self.bravo_image.id).status_code)
        self.assertEqual(405, self.client.get(reverse("pro_container_image_link", args=[self.web.id])).status_code)
        self.assertFalse(ContainerImage.objects.filter(built_from__isnull=False).exists())

    def test_link_repository_permission_matrix(self):
        # The reader may view the image but not change it: no Link button, and the POSTs 404.
        self.read_only(self.reader)
        page = self.get(self.reader, "pro_container_image", self.web.id)
        self.assertEqual((200, False), (page.status_code, page.context["can_edit"]))
        self.assertNotContains(page, 'data-testid="image-link-repository"')
        self.assertEqual(404, self.link(self.reader, self.web, self.repo).status_code)
        self.assertEqual(404, self.post(self.reader, "pro_container_image_unlink", self.web.id).status_code)
        # The owner's picker offers only Org One assets the owner may edit.
        page = self.get(self.owner, "pro_container_image", self.web.id)
        self.assertEqual([(self.repo.id, "AS3 Alpha Repo"), (self.runner.id, "AS3 Runner")],
                         page.context["repository_options"])
        # Another Organization's asset and a hidden asset of the same Organization are refused alike, naming nothing.
        for product in (self.bravo, self.hidden):
            with self.subTest(product=product.id):
                response = self.link(self.owner, self.web, product)
                self.assertEqual(400, response.status_code)
                self.assertContains(response, "Choose only from the listed options.", status_code=400)
                content = response.content.decode()
                self.assert_no_secrets(content)
                self.assertNotIn(f'value="{product.id}"', content)
        self.web.refresh_from_db()
        self.assertIsNone(self.web.built_from_id)
        response = self.link(self.owner, self.web, self.repo, "abcdef1234567890")
        self.assertRedirects(response, reverse("pro_container_image", args=[self.web.id]),
                             fetch_redirect_response=False)
        self.web.refresh_from_db()
        self.assertEqual((self.repo.id, "abcdef1234567890", self.owner.id),
                         (self.web.built_from_id, self.web.built_from_revision, self.web.built_from_by_id))
        events = apps.get_model("pro_attack_surface", "ContainerImageEvent").objects.filter(pgh_obj=self.web)
        self.assertEqual(1, events.filter(pgh_label="update", built_from=self.repo, built_from_by=self.owner).count())
        self.assertEqual(302, self.post(self.owner, "pro_container_image_unlink", self.web.id).status_code)
        self.web.refresh_from_db()
        self.assertEqual((None, ""), (self.web.built_from_id, self.web.built_from_revision))

    def test_get_does_not_write(self):
        as_services.link_repository(self.owner, self.web, self.repo)
        reads = (("pro_container_images", ()), ("pro_container_image", (self.web.id,)),
                 ("pro_container_image_findings", (self.web.id,)))
        counts = (ContainerImage.objects.count(), ContainerImageAsset.objects.count(),
                  EdgeSuggestion.objects.count(), AssetLink.objects.count())
        for user in (self.admin, self.owner):
            self.client.force_login(user)
            for name, args in reads:
                with self.subTest(user=user.username, page=name), CaptureQueriesContext(connection) as ctx:
                    self.assertEqual(200, self.client.get(reverse(name, args=args)).status_code)
                self.assertEqual([], [q["sql"][:90] for q in ctx.captured_queries
                                      if WRITES.search(q["sql"]) and "django_session" not in q["sql"]])
        self.assertEqual(counts, (ContainerImage.objects.count(), ContainerImageAsset.objects.count(),
                                  EdgeSuggestion.objects.count(), AssetLink.objects.count()))

    def test_query_counts_are_bounded(self):
        def queries(user, name, args=()):
            self.client.force_login(user)
            self.client.get(reverse(name, args=args))  # warm the per-process caches
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(reverse(name, args=args)).status_code)
            return len(ctx.captured_queries)

        pages = [(user, name, args) for user in (self.admin, self.owner)
                 for name, args in (("pro_container_images", ()), ("pro_container_image", (self.web.id,)),
                                    ("pro_container_image_findings", (self.web.id,)))]
        before = list(starmap(queries, pages))
        for i in range(7):
            finding = self.make_finding(self.runner_test, f"AS3 many {i}", "Medium")
            self.record(self.runner, image(f"acme/many{i}"), finding)
            self.record(self.runner, image("acme/web", digest=DIGEST_A), finding)
            product = Product.objects.create(name=f"AS3 runner {i}", prod_type=self.org1, description="m")
            product.authorized_users.add(self.owner)
            self.record(product, image("acme/web", digest=DIGEST_A))
        self.assertEqual(before, list(starmap(queries, pages)))
        self.assertEqual(8, self.get(self.owner, "pro_container_images").context["total"])

    def test_reads_run_under_the_statement_timeout(self):
        def slow(execute, sql, params, many, context):
            if sql.lstrip().startswith("SELECT") and "pro_attack_surface_containerimage" in sql:
                context["cursor"].execute("SELECT pg_sleep(1)")
            return execute(sql, params, many, context)

        self.client.force_login(self.owner)
        for name, args in (("pro_container_images", ()), ("pro_container_image", (self.web.id,))):
            with self.subTest(page=name), self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), \
                    self.assertNoLogs("django.request", level="WARNING"), connection.execute_wrapper(slow):
                response = self.client.get(reverse(name, args=args))
            self.assertEqual(503, response.status_code)
            self.assertContains(response, TIMEOUT_TEXT, status_code=503)

    def test_pages_are_paginated(self):
        for i in range(12):
            self.record(self.runner, image(f"acme/page{i:02}"), self.f_high)
        response = self.get(self.owner, "pro_container_images")
        self.assertEqual((10, 13), (len(response.context["page"].object_list), response.context["total"]))
        self.assertEqual(3, len(self.get(self.owner, "pro_container_images", data={"page": "2"})
                                .context["page"].object_list))
        self.assertEqual(10, len(self.get(self.owner, "pro_container_images", data={"page_size": "100000"})
                                 .context["page"].object_list))

    def test_nav_and_pages_gated_by_locations_enabled(self):
        def nav(user):
            return [node["key"] for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))
                    if node["key"].startswith("attack_surface.")]

        self.assertEqual(["attack_surface.locations", "attack_surface.urls", "attack_surface.dependencies",
                          "attack_surface.source_code", "attack_surface.cloud_resources",
                          "attack_surface.container_images", "attack_surface.domains",
                          "attack_surface.ip_addresses", "attack_surface.certificates",
                          "attack_surface.components"], nav(self.owner))
        with override_settings(V3_FEATURE_LOCATIONS=False):
            self.assertNotIn("attack_surface.container_images", nav(self.admin))
            for name in ("pro_container_images", "pro_container_image", "pro_container_image_findings"):
                with self.subTest(page=name):
                    args = () if name == "pro_container_images" else (self.web.id,)
                    self.assertEqual(404, self.get(self.admin, name, *args).status_code)
            self.assertEqual(404, self.link(self.admin, self.web, self.repo).status_code)
            self.assertEqual(404, self.post(self.admin, "pro_container_image_unlink", self.web.id).status_code)
        self.assertFalse(ContainerImage.objects.filter(built_from__isnull=False).exists())


class ContainerImageHierarchyTest(ImageWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.runner2 = Product.objects.create(name="AS3 Runner Two", prod_type=cls.org1, description="2")
        cls.runner2.authorized_users.add(cls.owner)
        cls.record(cls.runner2, image("acme/web", digest=DIGEST_A))

    def test_link_repository_draws_derived_from_through_the_services(self):
        # A connector already drew Alpha Repo derived_from Runner, so Runner derived_from Alpha Repo would close a
        # derived_from loop: the hierarchy services refuse that one link, and the others are drawn.
        hierarchy.add_link(self.repo, self.runner, Relationship.DERIVED_FROM, user=None)
        response = self.link(self.owner, self.web, self.repo, "c0ffee")
        self.assertEqual(302, response.status_code)
        messages = self.messages(response)
        self.assertIn("Derived-from links drawn to the repository's asset from: AS3 Runner Two.", messages)
        self.assertTrue(any(m.startswith("No derived-from link was drawn from AS3 Runner: Relationship 'derived_from' "
                                         "would create a cycle") for m in messages))
        self.assert_no_secrets(" ".join(messages))
        link = AssetLink.objects.get(source=self.runner2, target=self.repo)
        self.assertEqual((Relationship.DERIVED_FROM, Origin.CONTAINER_EVIDENCE, self.owner.id),
                         (link.relationship, link.origin, link.created_by_id))
        # The hidden runner runs the image too, but the owner may not edit it: no link from it.
        self.assertFalse(AssetLink.objects.filter(source=self.hidden).exists())
        self.assertEqual({(self.repo.id, self.runner.id, Origin.CONNECTOR),
                          (self.runner2.id, self.repo.id, Origin.CONTAINER_EVIDENCE)}, self.derived())
        # The teammate, who may edit only the hidden runner, cannot see Alpha Repo (the current Built From asset), so
        # may not replace it: refused, and Built From and the links stay as they are.
        with self.assertRaises(as_services.ImagePermissionError):
            as_services.link_repository(self.teammate, self.web, self.hidden)
        self.web.refresh_from_db()
        self.assertEqual((self.repo.id, "c0ffee", self.owner.id),
                         (self.web.built_from_id, self.web.built_from_revision, self.web.built_from_by_id))
        self.assertEqual({(self.repo.id, self.runner.id, Origin.CONNECTOR),
                          (self.runner2.id, self.repo.id, Origin.CONTAINER_EVIDENCE)}, self.derived())

    def test_service_checks_permission_and_organization(self):
        with self.assertRaises(as_services.ImagePermissionError):
            as_services.link_repository(self.owner, self.web, self.bravo)  # another Organization
        with self.assertRaises(as_services.ImagePermissionError):
            as_services.link_repository(self.owner, self.web, self.hidden)  # an asset the owner may not edit
        with self.assertRaises(as_services.ImagePermissionError):
            as_services.link_repository(self.outsider, self.web, self.repo)  # an image the outsider cannot edit
        with self.assertRaises(as_services.ImagePermissionError):
            as_services.unlink_repository(self.bravo_user, self.web)
        self.web.refresh_from_db()
        self.assertIsNone(self.web.built_from_id)
        self.assertEqual(set(), self.derived())

    def test_unlink_removes_only_the_links_this_image_drew(self):
        other = self.record(self.runner, image("acme/worker", digest=DIGEST_B), self.f_high)
        as_services.link_repository(self.owner, self.web, self.repo)
        as_services.link_repository(self.owner, other, self.repo)
        hierarchy.add_link(self.runner2, self.runner, Relationship.DERIVED_FROM, user=None)  # a connector's link
        drawn = {(self.runner.id, self.repo.id, Origin.CONTAINER_EVIDENCE),
                 (self.runner2.id, self.repo.id, Origin.CONTAINER_EVIDENCE)}
        self.assertEqual(drawn | {(self.runner2.id, self.runner.id, Origin.CONNECTOR)}, self.derived())
        # The worker image still justifies Runner -> Alpha Repo; nothing justifies Runner Two -> Alpha Repo any more.
        result = as_services.unlink_repository(self.owner, self.web)
        self.assertEqual(1, result.removed)
        self.assertEqual({(self.runner.id, self.repo.id, Origin.CONTAINER_EVIDENCE),
                          (self.runner2.id, self.runner.id, Origin.CONNECTOR)}, self.derived())
        # Changing the worker's repository removes its old link; the new one (Runner derived_from Runner Two) would
        # close a loop with the connector's link, so the hierarchy services refuse it, and the connector's link stays.
        result = as_services.link_repository(self.owner, other, self.runner2)
        self.assertEqual((1, [], ["AS3 Runner"]), (result.removed, result.drawn, [name for name, _ in result.refused]))
        self.assertIn("would create a cycle", result.refused[0][1])
        self.assertEqual({(self.runner2.id, self.runner.id, Origin.CONNECTOR)}, self.derived())
        other.refresh_from_db()
        self.assertEqual(self.runner2.id, other.built_from_id)


class EdgeSuggestionGenerationTest(PinnedRulesListenerMixin, ImageWorld, PinnedMfaClockMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.runner2 = Product.objects.create(name="AS3 Runner Two", prod_type=cls.org1, description="2")
        cls.runner2.authorized_users.add(cls.owner)
        cls.record(cls.runner2, image("acme/web", digest=DIGEST_A))

    def pairs(self, status=None):
        rows = EdgeSuggestion.objects.all() if status is None else EdgeSuggestion.objects.filter(status=status)
        return set(rows.values_list("source_id", "target_id", "relationship"))

    def api(self, user, method, path, data=None):
        self.client.force_login(user)
        if method == "get":
            return self.client.get(path, data or {})
        return self.client.post(path, data or {}, content_type="application/json")

    def test_generate_suggests_deploys_to_from_container_evidence(self):
        self.assertEqual(set(), self.pairs())  # no image has a Built From asset yet
        # An Org Two asset tied to the Org One image (an asset moved Organization) is never paired.
        ContainerImageAsset.objects.create(image=self.web, product=self.bravo, last_seen=timezone.now())
        hierarchy.add_link(self.repo, self.runner2, Relationship.DEPLOYS_TO, user=None)  # already drawn
        as_services.link_repository(self.owner, self.web, self.repo)
        deploys = Relationship.DEPLOYS_TO
        self.assertEqual({(self.repo.id, self.runner.id, deploys), (self.repo.id, self.hidden.id, deploys)},
                         self.pairs())
        suggestion = EdgeSuggestion.objects.get(target=self.runner)
        self.assertEqual((1, [{"repository": "acme/web", "tag": "1.0", "short_digest": "a" * 12}]),
                         (suggestion.evidence_count, suggestion.evidence))
        # Generating draws nothing; a second image adds evidence; a dismissed pair stays dismissed.
        self.assertEqual(1, AssetLink.objects.filter(relationship=deploys).count())
        edges.dismiss(EdgeSuggestion.objects.get(target=self.hidden), self.admin, "a cluster")
        worker = self.record(self.runner, image("acme/worker", tag="2"), self.f_high)
        self.record(self.hidden, image("acme/worker", tag="2"))
        as_services.link_repository(self.owner, worker, self.repo)
        self.assertEqual((2, "suggested"), tuple(EdgeSuggestion.objects.filter(target=self.runner)
                                                 .values_list("evidence_count", "status").get()))
        self.assertEqual((2, "dismissed"), tuple(EdgeSuggestion.objects.filter(target=self.hidden)
                                                 .values_list("evidence_count", "status").get()))
        # Accepting draws the edge through the hierarchy services; a later generate keeps the decision.
        edges.accept(EdgeSuggestion.objects.get(target=self.runner), self.owner)
        link = AssetLink.objects.get(relationship=deploys, target=self.runner)
        self.assertEqual((self.repo.id, Origin.CONTAINER_EVIDENCE, self.owner.id),
                         (link.source_id, link.origin, link.created_by_id))
        edges.generate()
        self.assertEqual({"accepted", "dismissed"}, set(EdgeSuggestion.objects.values_list("status", flat=True)))
        # With no evidence left, an open suggestion goes; decided ones are kept as the record.
        as_services.unlink_repository(self.owner, self.web)
        as_services.unlink_repository(self.owner, worker)
        self.assertEqual({"accepted", "dismissed"}, set(EdgeSuggestion.objects.values_list("status", flat=True)))
        EdgeSuggestion.objects.filter(status="dismissed").update(status="suggested")
        edges.generate()
        self.assertEqual({"accepted"}, set(EdgeSuggestion.objects.values_list("status", flat=True)))

    def test_edge_endpoints_list_accept_and_dismiss(self):
        as_services.link_repository(self.owner, self.web, self.repo)
        suggestion = EdgeSuggestion.objects.get(target=self.runner)
        hidden_pair = EdgeSuggestion.objects.get(target=self.hidden)
        second = EdgeSuggestion.objects.get(target=self.runner2)
        body = self.api(self.owner, "get", "/api/vue/edge_suggestions").json()
        self.assertEqual((2, {suggestion.id, second.id}, {True}), (
            body["count"], {r["id"] for r in body["results"]}, {r["can_edit"] for r in body["results"]}))
        self.assert_no_secrets(str(body))
        self.assertEqual({"suggested": 2}, self.api(self.owner, "get", "/api/vue/edge_suggestions/summary").json())
        self.assertEqual({"suggested": 3}, self.api(self.admin, "get", "/api/vue/edge_suggestions/summary").json())
        for user in (self.outsider, self.owner):  # the outsider sees neither; the owner not the hidden pair
            self.assertEqual(404, self.api(user, "post", f"/api/vue/edge_suggestions/{hidden_pair.id}/accept")
                             .status_code)
        self.assertEqual(404, self.api(self.outsider, "post", f"/api/vue/edge_suggestions/{suggestion.id}/accept")
                         .status_code)
        self.read_only(self.reader)
        response = self.api(self.reader, "post", f"/api/vue/edge_suggestions/{suggestion.id}/accept")
        self.assertEqual((403, "permission_denied"), (response.status_code, response.json()["code"]))
        self.assertFalse(AssetLink.objects.filter(relationship=Relationship.DEPLOYS_TO).exists())
        response = self.api(self.owner, "post", f"/api/vue/edge_suggestions/{suggestion.id}/dismiss",
                            {"reason": "build host"})
        self.assertEqual((200, "dismissed"), (response.status_code, response.json()["status"]))
        self.assertEqual([suggestion.id], [r["id"] for r in self.api(
            self.owner, "get", "/api/vue/edge_suggestions", {"status": "dismissed"}).json()["results"]])
        self.api(self.owner, "post", f"/api/vue/edge_suggestions/{suggestion.id}/reopen")
        response = self.api(self.owner, "post", f"/api/vue/edge_suggestions/{suggestion.id}/accept")
        self.assertEqual((200, "accepted"), (response.status_code, response.json()["status"]))
        self.assertTrue(AssetLink.objects.filter(relationship=Relationship.DEPLOYS_TO, source=self.repo,
                                                 target=self.runner, origin=Origin.CONTAINER_EVIDENCE).exists())

    def test_advisor_lists_edge_suggestions_bounded(self):
        as_services.link_repository(self.owner, self.web, self.repo)
        page = self.get(self.editor, "pro_advisor_hierarchy")
        self.assertEqual(200, page.status_code)
        self.assertEqual({(self.runner.id, True), (self.runner2.id, True), (self.hidden.id, True)},
                         {(row["target"]["id"], row["can_edit"]) for row in page.context["edge_rows"]})
        self.assertContains(page, 'data-advisor-edge="accept"')
        self.assertNotContains(page, "data-advisor-edges-unavailable")

        def count():
            self.client.force_login(self.editor)
            self.client.get(reverse("pro_advisor_hierarchy"))
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(reverse("pro_advisor_hierarchy")).status_code)
            return len(ctx.captured_queries)

        before = count()
        for i in range(5):
            product = Product.objects.create(name=f"AS3 host {i}", prod_type=self.org1, description="h")
            self.record(product, image("acme/web", digest=DIGEST_A))
        as_services.refresh_edge_suggestions(self.org1.id)
        self.assertEqual(8, len(self.get(self.editor, "pro_advisor_hierarchy").context["edge_rows"]))
        self.assertEqual(before, count())
