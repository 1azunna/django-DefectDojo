"""
Component Support Metadata from SBOMs (P7 7.7; remediation-explorer.md "Component Support Metadata from SBOMs"): the
CycloneDX and SPDX parse, the importer seam and post-import dispatch, the task that records supplier, author and support
data on the asset's Organization's Dependency records, the manual > SBOM > none precedence, the Dependencies list and FDA
inventory display, the FDA CycloneDX export, scoping with RBAC off and on, and query counts.
"""
import base64
import datetime
import zlib
from unittest.mock import patch

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.importers.default_importer import DefaultImporter
from dojo.importers.default_reimporter import DefaultReImporter
from dojo.models import Development_Environment, Dojo_User, Engagement, Finding, Product, Product_Type, Test, Test_Type
from dojo.pro import hooks
from dojo.pro.attack_surface import queries, sbom, services, tasks
from dojo.pro.attack_surface.models import Dependency, DependencyAsset, DependencyFinding
from dojo.pro.compliance import fda
from dojo.pro.compliance.models import RegulatoryProfile
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_read_only_mcp import set_read_only_mode

CYCLONEDX, SPDX = "CycloneDX Scan", "SPDX Scan"
FIXTURES = get_unit_tests_scans_path("pro") / "sbom"
LEFT_PAD = ("npm", "", "left-pad", "1.3.0", "", "")
NESTED = ("npm", "", "nested", "2.0", "", "")
CORE = ("maven", "org.example", "core", "2.0", "", "")
PLAIN = ("generic", "acme", "plain-lib", "0.1", "", "")
EOS = datetime.date(2027, 6, 30)


def fixture(name):
    return (FIXTURES / name).read_bytes()


def fields(supplier_name="", supplier_url="", author="", support_level="", end_of_support_date=None):
    return {"supplier_name": supplier_name, "supplier_url": supplier_url, "author": author,
            "support_level": support_level, "end_of_support_date": end_of_support_date}


def parsed(data, scan_type, name):
    return {entry["identity"]: {key: entry[key] for key in fields()} for entry in sbom.parse(data, scan_type, name)}


def cyclonedx_expected(version):
    left_pad = fields("Left Pad Org", "https://left-pad.example.com", "Jane Dev, Joe Dev", "security_fixes_only", EOS)
    if version == "1.6":
        core = fields("Example Manufacturer", "https://maker.example.com")
    else:
        core = fields("Example Publisher", end_of_support_date=datetime.date(2026, 1, 31))
    return {LEFT_PAD: left_pad, NESTED: fields("Nested Supplier"), CORE: core,
            PLAIN: fields("Acme Corp")}  # a javascript: supplier URL is not kept


def compressed(data):
    return base64.b64encode(zlib.compress(data)).decode("ascii")


class SbomParseTest(DojoTestCase):

    def test_cyclonedx_1_4_1_5_1_6_json_and_xml(self):
        for version in ("1.4", "1.5", "1.6"):
            for extension in ("json", "xml"):
                name = f"cyclonedx_{version.replace('.', '_')}.{extension}"
                with self.subTest(fixture=name):
                    # The metadata component (the SBOM's own subject) and a component with nothing to record are left out.
                    self.assertEqual(cyclonedx_expected(version), parsed(fixture(name), CYCLONEDX, name))

    def test_spdx_2_3_json_and_tag_value(self):
        expected = {LEFT_PAD: fields("Left Pad Org", author="Jane Dev", end_of_support_date=EOS),
                    ("generic", "", "plain-lib", "0.1", "", ""): fields(author="Acme Corp")}
        for name in ("spdx_2_3.json", "spdx_2_3.spdx"):
            with self.subTest(fixture=name):
                self.assertEqual(expected, parsed(fixture(name), SPDX, name))

    def test_malformed_nested_oversized_and_xxe_reports_are_refused(self):
        cases = (
            ("malformed json", b'{"bomFormat": "CycloneDX", "components": [', CYCLONEDX, "bom.json"),
            ("nested json", b'{"components": ' + b"[" * 100_000 + b"]" * 100_000 + b"}", CYCLONEDX, "bom.json"),
            ("malformed xml", b"<bom><components>", CYCLONEDX, "bom.xml"),
            ("xxe", fixture("cyclonedx_xxe.xml"), CYCLONEDX, "bom.xml"),
            ("not an sbom", b'["a", "list"]', SPDX, "doc.json"),
            ("oversized", fixture("cyclonedx_1_6.json"), CYCLONEDX, "bom.json"),
        )
        for label, data, scan_type, name in cases:
            cap = 1000 if label == "oversized" else sbom.MAX_SBOM_BYTES
            with self.subTest(case=label), patch.object(sbom, "MAX_SBOM_BYTES", cap), \
                    self.assertRaises(sbom.SbomError):
                sbom.parse(data, scan_type, name)

    def test_component_count_is_capped(self):
        with patch.object(sbom, "MAX_SBOM_COMPONENTS", 2):
            self.assertEqual({LEFT_PAD, NESTED},
                             set(parsed(fixture("cyclonedx_1_6.json"), CYCLONEDX, "cyclonedx_1_6.json")))


class SbomWorld(DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.create(username="sbom-admin", is_superuser=True, is_staff=True)
        cls.owner = Dojo_User.objects.create(username="sbom-owner")
        cls.outsider = Dojo_User.objects.create(username="sbom-outsider")
        cls.org = Product_Type.objects.create(name="SBOM Org")
        cls.other_org = Product_Type.objects.create(name="SBOM Other Org")
        cls.asset = Product.objects.create(name="SBOM Device", prod_type=cls.org, description="d")
        cls.other = Product.objects.create(name="SBOM Other Asset", prod_type=cls.other_org, description="o")
        cls.asset.authorized_users.add(cls.owner)
        cls.environment, _ = Development_Environment.objects.get_or_create(name="Development")
        cls.unit_type, _ = Test_Type.objects.get_or_create(name="SBOM Unit Scan")

    def engagement(self, product=None):
        return Engagement.objects.create(name="SBOM import", product=product or self.asset,
                                         target_start=timezone.now(), target_end=timezone.now())

    def unit_test(self, product=None):
        return Test.objects.create(engagement=self.engagement(product), test_type=self.unit_type,
                                   target_start=timezone.now(), target_end=timezone.now())

    def record(self, name, scan_type=CYCLONEDX, *, user=None, product=None, test=None):
        """What the task records for fixture ``name`` (the task run directly, as the dispatch would)."""
        product = product or self.asset
        test = test or self.unit_test(product)
        user_id = self.admin.id if user is None else (user.id if user else None)
        return tasks.capture_sbom_support(product.id, test.id, user_id, scan_type, name, compressed(fixture(name)))

    @staticmethod
    def stored(organization):
        return {record.identity: {key: getattr(record, key) for key in fields()}
                for record in Dependency.objects.filter(organization=organization)}


class SbomImportHookTest(SbomWorld):

    def run_import(self, importer_class, name, scan_type, **options):
        """A real import or reimport; the attack surface hook's dispatches are collected, checked and run."""
        with patch("dojo.pro.attack_surface.signals.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True), (FIXTURES / name).open("rb") as scan:
            test = importer_class(scan_type=scan_type, user=self.admin, lead=self.admin, environment=self.environment,
                                  minimum_severity="Info", active=True, verified=True, scan_date=None,
                                  close_old_findings=False, **options).process_scan(scan)[0]
        calls = [call for call in dispatch.call_args_list if call.args[0] is tasks.capture_sbom_support]
        for call in calls:
            self.assertEqual({}, call.kwargs)
            call.args[0](*call.args[1:])
        return test, calls

    def test_cyclonedx_import_dispatches_on_commit_and_the_task_records_the_metadata(self):
        test, calls = self.run_import(DefaultImporter, "cyclonedx_1_6.json", CYCLONEDX, engagement=self.engagement())
        self.assertEqual(1, len(calls))
        _task, product_id, test_id, user_id, scan_type, name, payload = calls[0].args
        self.assertEqual((self.asset.id, test.id, self.admin.id, CYCLONEDX, "cyclonedx_1_6.json"),
                         (product_id, test_id, user_id, scan_type, name))
        self.assertEqual(fixture("cyclonedx_1_6.json"), zlib.decompress(base64.b64decode(payload)))
        self.assertEqual(cyclonedx_expected("1.6"), self.stored(self.org))
        record = Dependency.objects.get(organization=self.org, name="left-pad")
        self.assertEqual((["author", "end_of_support_date", "supplier_name", "supplier_url", "support_level"], test.id,
                          None), (sorted(record.sbom_fields), record.sbom_test_id, record.support_updated_by_id))
        self.assertIsNotNone(record.sbom_recorded_at)
        self.assertEqual({self.asset.id}, set(DependencyAsset.objects.filter(dependency__organization=self.org)
                                              .values_list("product_id", flat=True)))
        self.assertFalse(Dependency.objects.filter(organization=self.other_org).exists())

    def test_spdx_tag_value_import_records_through_the_task(self):
        _test, calls = self.run_import(DefaultImporter, "spdx_2_3.spdx", SPDX, engagement=self.engagement())
        self.assertEqual(1, len(calls))
        self.assertEqual({LEFT_PAD: fields("Left Pad Org", author="Jane Dev", end_of_support_date=EOS),
                          ("generic", "", "plain-lib", "0.1", "", ""): fields(author="Acme Corp")}, self.stored(self.org))

    def test_reimport_of_the_same_sbom_writes_nothing(self):
        test, _calls = self.run_import(DefaultImporter, "cyclonedx_1_5.xml", CYCLONEDX, engagement=self.engagement())
        before = list(Dependency.objects.filter(organization=self.org).order_by("id")
                      .values_list("id", "updated", "sbom_recorded_at"))
        ties = DependencyAsset.objects.count()
        _test, calls = self.run_import(DefaultReImporter, "cyclonedx_1_5.xml", CYCLONEDX, test=test)
        self.assertEqual(1, len(calls))
        self.assertEqual(before, list(Dependency.objects.filter(organization=self.org).order_by("id")
                                      .values_list("id", "updated", "sbom_recorded_at")))
        self.assertEqual(ties, DependencyAsset.objects.count())

    def test_other_scan_types_and_oversized_reports_dispatch_nothing(self):
        with patch.object(hooks, "MAX_SCAN_REPORT_BYTES", 100):
            _test, calls = self.run_import(DefaultImporter, "cyclonedx_1_6.json", CYCLONEDX,
                                           engagement=self.engagement())
        self.assertEqual([], calls)
        with patch("dojo.pro.attack_surface.signals.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True), \
                (get_unit_tests_scans_path("trivy") / "scheme_2_many_vulns.json").open(encoding="utf-8") as scan:
            DefaultImporter(scan_type="Trivy Scan", user=self.admin, lead=self.admin, environment=self.environment,
                            minimum_severity="Info", active=True, verified=True, scan_date=None,
                            close_old_findings=False, engagement=self.engagement()).process_scan(scan)
        self.assertEqual([], [c for c in dispatch.call_args_list if c.args[0] is tasks.capture_sbom_support])
        self.assertFalse(Dependency.objects.filter(organization=self.org).exists())

    def test_the_task_ties_the_tests_findings_that_name_the_component(self):
        test = self.unit_test()
        finding = Finding(test=test, title="left-pad issue", severity="High", reporter=self.admin, active=True,
                          component_name="left-pad", component_version="1.3.0", description="d")
        finding.save_no_options()
        elsewhere = Finding(test=self.unit_test(self.other), title="left-pad elsewhere", severity="High",
                            reporter=self.admin, component_name="left-pad", component_version="1.3.0", description="d")
        elsewhere.save_no_options()
        self.record("cyclonedx_1_4.json", test=test)
        record = Dependency.objects.get(organization=self.org, name="left-pad")
        self.assertEqual([finding.id], list(DependencyFinding.objects.filter(dependency=record)
                                            .values_list("finding_id", flat=True)))

    def test_malformed_reports_and_read_only_mode_record_nothing(self):
        test = self.unit_test()
        tasks.capture_sbom_support(self.asset.id, test.id, self.admin.id, CYCLONEDX, "bom.xml",
                                   compressed(fixture("cyclonedx_xxe.xml")))
        tasks.capture_sbom_support(self.asset.id, test.id, self.admin.id, CYCLONEDX, "bom.json", "not base64 !")
        self.assertFalse(Dependency.objects.exists())
        set_read_only_mode(enabled=True)
        self.record("cyclonedx_1_6.json")
        self.assertFalse(Dependency.objects.exists())


class SbomPrecedenceTest(SbomWorld):

    def test_manual_values_win_and_an_sbom_fills_only_empty_or_sbom_fields(self):
        manual = Dependency.objects.create(organization=self.org, purl_type="npm", name="left-pad", version="1.3.0",
                                           supplier_name="Manual Supplier Inc", support_level="unsupported",
                                           support_updated_at=timezone.now(), support_updated_by=self.owner)
        self.record("cyclonedx_1_6.json")
        manual.refresh_from_db()
        self.assertEqual(fields("Manual Supplier Inc", "https://left-pad.example.com", "Jane Dev, Joe Dev",
                                "unsupported", EOS), {key: getattr(manual, key) for key in fields()})
        self.assertEqual(["author", "end_of_support_date", "supplier_url"], sorted(manual.sbom_fields))
        # A later SBOM updates its own values; a hand-set field stays manual.
        Dependency.objects.filter(pk=manual.pk).update(end_of_support_date=datetime.date(2020, 1, 1))
        self.record("cyclonedx_1_6.json")
        manual.refresh_from_db()
        self.assertEqual((EOS, "Manual Supplier Inc"), (manual.end_of_support_date, manual.supplier_name))
        # Setting a field by hand makes it manual: the next SBOM leaves it alone.
        key = queries.row_key(self.org.id, manual.identity)
        result = services.set_support_metadata(self.admin, [key], {"end_of_support_date": datetime.date(2030, 1, 1)})
        self.assertEqual(1, result.updated)
        manual.refresh_from_db()
        self.assertEqual(["author", "supplier_url"], sorted(manual.sbom_fields))
        self.record("cyclonedx_1_6.json")
        manual.refresh_from_db()
        self.assertEqual(datetime.date(2030, 1, 1), manual.end_of_support_date)

    def test_editing_a_dependency_makes_the_changed_fields_manual(self):
        self.record("cyclonedx_1_6.json")
        record = Dependency.objects.get(organization=self.org, name="left-pad")
        services.update_dependency(self.admin, record, identity=record.identity, products=[], findings=[], tags=[],
                                   support={"supplier_name": "Edited Supplier", "supplier_url": record.supplier_url,
                                            "support_level": record.support_level,
                                            "end_of_support_date": record.end_of_support_date})
        record.refresh_from_db()
        self.assertEqual(["author", "end_of_support_date", "supplier_url", "support_level"], sorted(record.sbom_fields))
        self.record("cyclonedx_1_6.json")
        record.refresh_from_db()
        self.assertEqual("Edited Supplier", record.supplier_name)


class SbomScopingTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SbomWorld):

    def test_only_an_importer_who_may_view_the_asset_records(self):
        self.record("cyclonedx_1_6.json", user=self.outsider)
        self.record("cyclonedx_1_6.json", user=False)  # the import event had no user
        self.assertFalse(Dependency.objects.exists())
        self.record("cyclonedx_1_6.json", user=self.owner)
        self.assertEqual(4, Dependency.objects.filter(organization=self.org).count())

    def test_dependencies_list_marks_the_source_for_viewers_only(self):
        self.record("cyclonedx_1_6.json")
        manual = Dependency.objects.get(organization=self.org, name="core")
        services.set_support_metadata(self.admin, [queries.row_key(self.org.id, manual.identity)],
                                      {"support_level": "actively_maintained"})
        self.client.force_login(self.owner)
        response = self.client.get(reverse("pro_dependencies"), {"page_size": 100})
        self.assertEqual(200, response.status_code)
        rows = {row["p_name"]: row for row in response.context["rows"]}
        self.assertEqual({"author", "end_of_support_date", "supplier_name", "supplier_url", "support_level"},
                         set(rows["left-pad"]["sbom_fields"]))
        self.assertEqual("Jane Dev, Joe Dev", rows["left-pad"]["author"])
        self.assertEqual({"supplier_name": "sbom", "support_level": "manual"},
                         {key: rows["core"]["sources"][key] for key in ("supplier_name", "support_level")})
        self.assertContains(response, 'data-pro-dep-source="sbom"')
        self.assertContains(response, 'data-pro-dep-source="manual"')
        self.client.force_login(self.outsider)
        response = self.client.get(reverse("pro_dependencies"), {"page_size": 100})
        self.assertEqual([], [row for row in response.context["rows"] if row["p_org"] == self.org.id])

    def test_task_query_count_does_not_grow_with_components(self):
        def components(count):
            return [{"identity": ("npm", "", f"pkg-{n}", "1.0", "", ""), **fields(f"Supplier {n}")}
                    for n in range(count)]

        test = self.unit_test()
        with CaptureQueriesContext(connection) as small:
            services.record_sbom_support(self.asset.id, test.id, self.admin.id, components(3))
        Dependency.objects.all().delete()
        with CaptureQueriesContext(connection) as large:
            services.record_sbom_support(self.asset.id, test.id, self.admin.id, components(40))
        self.assertEqual(40, Dependency.objects.filter(organization=self.org).count())
        self.assertEqual(len(small.captured_queries), len(large.captured_queries))
        self.assertLessEqual(len(large.captured_queries), 12)


class SbomExportTest(SbomWorld):

    def test_fda_inventory_and_cyclonedx_export_carry_the_fields_and_their_source(self):
        self.record("cyclonedx_1_6.json")
        record = Dependency.objects.get(organization=self.org, name="left-pad")
        services.set_support_metadata(self.admin, [queries.row_key(self.org.id, record.identity)],
                                      {"support_level": "end_of_life"})
        data = fda.inventory(self.owner, self.asset)
        row = next(row for row in data["components"] if row["purl"] == "pkg:npm/left-pad@1.3.0")
        self.assertEqual(("Jane Dev, Joe Dev", "sbom", "manual"),
                         (row["author"], row["metadata_source"]["supplier_name"], row["metadata_source"]["support_level"]))
        document = fda.sbom(self.asset, RegulatoryProfile(product=self.asset), data, timezone.now())
        component = next(c for c in document["components"] if c["purl"] == "pkg:npm/left-pad@1.3.0")
        self.assertEqual({"name": "Left Pad Org", "url": ["https://left-pad.example.com"]}, component["supplier"])
        self.assertEqual([{"name": "Jane Dev, Joe Dev"}], component["authors"])
        properties = {p["name"]: p["value"] for p in component["properties"]}
        self.assertEqual("end_of_life", properties["defectdojo:support_level"])
        self.assertEqual("2027-06-30", properties["defectdojo:end_of_support"])
        self.assertEqual("author=sbom,end_of_support_date=sbom,supplier_name=sbom,supplier_url=sbom,support_level=manual",
                         properties["defectdojo:metadata_source"])
        # A DefectDojo export imports back with the same support fields.
        exported = parsed(fda.sbom_bytes(document), CYCLONEDX, "export.cdx.json")
        self.assertEqual(fields("Left Pad Org", "https://left-pad.example.com", "Jane Dev, Joe Dev", "end_of_life", EOS),
                         exported[LEFT_PAD])


class SbomRbacOnTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world("sbomrbac")

    def capture(self, user):
        return tasks.capture_sbom_support(self.a1.id, self.tests[self.a1.pk].id, user.id, CYCLONEDX,
                                          "cyclonedx_1_6.json", compressed(fixture("cyclonedx_1_6.json")))

    def test_only_users_who_may_view_the_asset_record(self):
        self.capture(self.outsider)
        self.capture(self.staff)
        self.assertFalse(Dependency.objects.exists())
        self.capture(self.direct["API_Importer"])
        self.assertEqual(4, Dependency.objects.filter(organization=self.pt1).count())
        self.assertFalse(Dependency.objects.exclude(organization=self.pt1).exists())
        self.client.force_login(self.outsider)
        response = self.client.get(reverse("pro_dependencies"), {"page_size": 100})
        self.assertEqual([], [row for row in response.context["rows"] if row["p_org"] == self.pt1.id])
