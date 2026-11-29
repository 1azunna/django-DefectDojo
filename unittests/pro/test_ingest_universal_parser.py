"""
Universal Parser (connectors-import.md "Universal Parser", P9 9.2).

User-defined mappings from CSV, JSON or XML report fields to finding fields, stored in pro_ingest side tables. A
definition is previewed against a sample (writes nothing) and imported through the OSS importer facade with the
parser passed in (importer_class / reimporter_class), so deduplication, Test_Import history and the Pro post-import
hooks run. Owner decision 2026-11-29: these scan types import only through the Pro Universal Parser page and its Pro
API; they are not registered with the OSS parser factory, the OSS import pages or /api/v2/import-scan/.
"""
import json
import re
from importlib import import_module
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.models import Development_Environment, Engagement, Finding, Product, Test, Test_Import, Test_Type
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

# Searched, not anchored: inside a request pghistory prefixes each write with "SELECT set_config(...);"
WRITE_SQL = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)", re.IGNORECASE)

CSV_REPORT = (
    b"title,severity,description,risk,cwe,uid,cves,host\r\n"
    b"SQL injection,HIGH,Unsanitised id parameter,Data theft,CWE-89,u-1,CVE-2024-0001 CVE-2024-0002,https://a.example/x\r\n"
    b"Weak TLS,medium,TLS 1.0 enabled,Downgrade,326,u-2,,https://b.example\r\n"
    b"Odd one,Urgent!!,Unknown severity,None,,u-3,,\r\n"
)

JSON_REPORT = json.dumps({
    "meta": {"tool": "acme", "tags": ["a", "b", "c"]},
    "results": {"findings": [
        {"name": "Open redirect", "level": "low", "detail": {"text": "next= is unchecked", "refs": ["r1", "r2"]},
         "id": "j-1", "tags": ["web", "redirect"], "line": "42", "path": "app/views.py"},
        {"name": "XSS", "level": "Critical", "detail": {"text": "reflected q", "refs": []}, "id": "j-2",
         "tags": ["web"], "line": 7, "path": "app/search.py"},
    ]},
}).encode()

XML_REPORT = b"""<?xml version="1.0" encoding="UTF-8"?>
<report tool="acme">
  <issues>
    <issue id="x-1" severity="High"><title>Hardcoded secret</title><summary>Key in source</summary></issue>
    <issue id="x-2" severity="info"><title>Debug enabled</title><summary>DEBUG=True</summary></issue>
    <issue id="x-3" severity="LOW"><title>Verbose errors</title><summary>Stack traces shown</summary></issue>
  </issues>
</report>
"""

CSV_MAPPINGS = [
    {"defectdojo_field": "title", "query_path": "title", "scan_file_field": "title"},
    {"defectdojo_field": "severity", "query_path": "severity", "scan_file_field": "severity"},
    {"defectdojo_field": "description", "query_path": "description", "scan_file_field": "description"},
    {"defectdojo_field": "impact", "query_path": "risk", "scan_file_field": "risk"},
]

JSON_MAPPINGS = [
    {"defectdojo_field": "title", "query_path": "name", "scan_file_field": "name"},
    {"defectdojo_field": "severity", "query_path": "level", "scan_file_field": "level"},
    {"defectdojo_field": "description", "query_path": "detail.text", "scan_file_field": "text"},
    {"defectdojo_field": "references", "query_path": "detail.refs[]", "scan_file_field": "refs"},
    {"defectdojo_field": "unsaved_tags", "query_path": "tags[]", "scan_file_field": "tags"},
    {"defectdojo_field": "line", "query_path": "line", "scan_file_field": "line"},
    {"defectdojo_field": "file_path", "query_path": "path", "scan_file_field": "path"},
]

XML_MAPPINGS = [
    {"defectdojo_field": "title", "query_path": "title", "scan_file_field": "title"},
    {"defectdojo_field": "severity", "query_path": "@severity", "scan_file_field": "severity"},
    {"defectdojo_field": "description", "query_path": "summary", "scan_file_field": "summary"},
    {"defectdojo_field": "unique_id_from_tool", "query_path": "@id", "scan_file_field": "id"},
]


def assert_denied(test, response):
    """OSS renders PermissionDenied with the 403 page and status 400 (dojo.views.custom_unauthorized_view)."""
    test.assertIn(response.status_code, (400, 403))


def parsing():
    # Imported per test so that each test reports its own failure while the module does not exist yet
    return import_module("dojo.pro.ingest.parsing")


def services():
    return import_module("dojo.pro.ingest.services")


def models():
    return import_module("dojo.pro.ingest.models")


def spec(file_type="CSV", mappings=None, records_path="", label="Acme", **flags):
    return parsing().ParserSpec.build(label=label, file_type=file_type, records_path=records_path,
                                      mappings=mappings if mappings is not None else CSV_MAPPINGS, **flags)


def parse(data, file_type="CSV", mappings=None, records_path=""):
    return parsing().MappedParser(spec(file_type, mappings, records_path)).parse_bytes(data)


def upload(data, name="report.csv"):
    return SimpleUploadedFile(name, data, content_type="application/octet-stream")


def counts():
    return (Finding.objects.count(), Test.objects.count(), Test_Type.objects.count(),
            models().UniversalParser.objects.count(), models().UniversalParserRevision.objects.count())


class UniversalParserParsingTest(DojoTestCase):

    """The mapping engine: inspection, mapping rules, data-only paths and the safety caps."""

    def test_inspect_json_finds_the_findings_array(self):
        result = parsing().inspect(JSON_REPORT, "JSON")
        self.assertEqual("results.findings", result["records_path"])
        self.assertEqual(2, result["records"])
        fields = {field["path"]: field for field in result["fields"]}
        self.assertEqual({"name", "level", "detail.text", "detail.refs[]", "id", "tags[]", "line", "path"},
                         set(fields))
        self.assertEqual(["Open redirect", "XSS"], fields["name"]["samples"])
        self.assertEqual("string_list", fields["tags[]"]["type"])
        self.assertNotIn("meta.tool", fields, "fields come from the finding objects only")

    def test_inspect_xml_finds_the_repeated_elements(self):
        result = parsing().inspect(XML_REPORT, "XML")
        self.assertEqual("issues.issue[]", result["records_path"])
        self.assertEqual(3, result["records"])
        self.assertEqual({"@id", "@severity", "title", "summary"}, {field["path"] for field in result["fields"]})

    def test_inspect_rejects_a_sample_over_2_mb(self):
        with self.assertRaisesMessage(parsing().IngestFileError, "The sample file is larger than 2 MB."):
            parsing().inspect(b"a,b\r\n" + b"x" * (2 * 1024 * 1024), "CSV")

    def test_csv_mapping_produces_findings(self):
        findings = parse(CSV_REPORT)
        self.assertEqual(["SQL injection", "Weak TLS", "Odd one"], [f.title for f in findings])
        self.assertEqual("Unsanitised id parameter", findings[0].description)
        self.assertEqual("Data theft", findings[0].impact)

    def test_json_mapping_walks_paths_and_lists(self):
        findings = parse(JSON_REPORT, "JSON", JSON_MAPPINGS, "results.findings")
        first, second = findings
        self.assertEqual(("Open redirect", "Low"), (first.title, first.severity))
        self.assertEqual("next= is unchecked", first.description)
        self.assertEqual("- r1\n- r2", first.references)
        self.assertEqual(["web", "redirect"], first.unsaved_tags)
        self.assertEqual((42, "app/views.py"), (first.line, first.file_path))
        self.assertEqual(("XSS", "Critical", 7), (second.title, second.severity, second.line))

    def test_xml_mapping_reads_attributes_and_text(self):
        findings = parse(XML_REPORT, "XML", XML_MAPPINGS, "issues.issue[]")
        self.assertEqual([("Hardcoded secret", "High", "x-1"), ("Debug enabled", "Info", "x-2"),
                          ("Verbose errors", "Low", "x-3")],
                         [(f.title, f.severity, f.unique_id_from_tool) for f in findings])
        self.assertEqual("Key in source", findings[0].description)

    def test_severity_is_normalised_and_unknown_becomes_info(self):
        self.assertEqual(["High", "Medium", "Info"], [f.severity for f in parse(CSV_REPORT)])

    def test_multi_field_values_are_headed_by_input_field(self):
        mappings = [*CSV_MAPPINGS[:2],
                    {"defectdojo_field": "description", "query_path": "description", "scan_file_field": "description"},
                    {"defectdojo_field": "description", "query_path": "host", "scan_file_field": "host"}]
        finding = parse(CSV_REPORT, mappings=mappings)[0]
        self.assertEqual("### description\n\nUnsanitised id parameter\n\n### host\n\nhttps://a.example/x",
                         finding.description)

    def test_typed_fields_are_converted(self):
        mappings = [*CSV_MAPPINGS,
                    {"defectdojo_field": "cwe", "query_path": "cwe", "scan_file_field": "cwe"},
                    {"defectdojo_field": "unique_id_from_tool", "query_path": "uid", "scan_file_field": "uid"},
                    {"defectdojo_field": "unsaved_vulnerability_ids", "query_path": "cves", "scan_file_field": "cves"},
                    {"defectdojo_field": "unsaved_endpoints", "query_path": "host", "scan_file_field": "host"}]
        with override_settings(V3_FEATURE_LOCATIONS=False):
            first, second, third = parse(CSV_REPORT, mappings=mappings)
        self.assertEqual((89, 326, 0), (first.cwe, second.cwe, third.cwe), "an empty CWE keeps the OSS default 0")
        self.assertEqual("u-1", first.unique_id_from_tool)
        self.assertEqual(["CVE-2024-0001", "CVE-2024-0002"], first.unsaved_vulnerability_ids)
        self.assertEqual(["a.example"], [endpoint.host for endpoint in first.unsaved_endpoints])
        self.assertEqual([], third.unsaved_endpoints)
        flagged = parsing().MappedParser(spec(static_tool=True)).parse_bytes(CSV_REPORT)[0]
        self.assertEqual((True, False), (flagged.static_finding, flagged.dynamic_finding))

    def test_required_fields_are_enforced(self):
        for missing in ("title", "severity", "description"):
            with self.subTest(missing=missing):
                mappings = [m for m in CSV_MAPPINGS if m["defectdojo_field"] != missing]
                with self.assertRaises(parsing().DefinitionError) as caught:
                    spec(mappings=mappings)
                self.assertIn(missing, caught.exception.errors)

    def test_definition_validation_refuses_bad_fields_and_paths(self):
        cases = {
            "unknown field": [*CSV_MAPPINGS, {"defectdojo_field": "reporter", "query_path": "x", "scan_file_field": "x"}],
            "unavailable field": [*CSV_MAPPINGS, {"defectdojo_field": "unsaved_exposure", "query_path": "x",
                                                  "scan_file_field": "x"}],
            "two inputs on a single field": [*CSV_MAPPINGS, {"defectdojo_field": "title", "query_path": "risk",
                                                            "scan_file_field": "risk"}],
            "empty path": [*CSV_MAPPINGS, {"defectdojo_field": "impact", "query_path": " ", "scan_file_field": "x"}],
            "path too deep": [*CSV_MAPPINGS, {"defectdojo_field": "mitigation", "query_path": ".".join(["a"] * 40),
                                              "scan_file_field": "x"}],
        }
        for name, mappings in cases.items():
            with self.subTest(name), self.assertRaises(parsing().DefinitionError):
                spec("JSON", mappings)
        with self.assertRaises(parsing().DefinitionError):
            spec(file_type="YAML")
        for label in ("", "x" * 101, "bad/label", "<script>"):
            with self.subTest(label=label), self.assertRaises(parsing().DefinitionError):
                spec(label=label)

    def test_mapping_paths_are_data_only(self):
        report = json.dumps([{"__import__('os')": "literal key", "{{7*7}}": "x", "title": "{{7*7}}",
                              "severity": "${jndi:ldap://x}", "description": "__class__"}]).encode()
        mappings = [{"defectdojo_field": "title", "query_path": "title", "scan_file_field": "title"},
                    {"defectdojo_field": "severity", "query_path": "severity", "scan_file_field": "severity"},
                    {"defectdojo_field": "description", "query_path": "__import__('os')",
                     "scan_file_field": "k"},
                    {"defectdojo_field": "impact", "query_path": "description.__class__", "scan_file_field": "c"}]
        finding = parse(report, "JSON", mappings)[0]
        self.assertEqual(("{{7*7}}", "Info"), (finding.title, finding.severity))
        self.assertEqual("literal key", finding.description)
        self.assertEqual("", finding.impact, "a path never reaches attributes of a value")

    def test_xml_external_entity_is_refused(self):
        xxe = (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
               b"<r><issue><title>&x;</title></issue></r>")
        with self.assertRaises(parsing().IngestFileError):
            parse(xxe, "XML", XML_MAPPINGS, "issue[]")
        with self.assertRaises(parsing().IngestFileError):
            parsing().inspect(xxe, "XML")

    def test_xml_billion_laughs_is_refused(self):
        bomb = (b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "lol"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
                b'<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]><r><issue><title>&c;</title></issue></r>')
        with self.assertRaises(parsing().IngestFileError):
            parse(bomb, "XML", XML_MAPPINGS, "issue[]")

    def test_deep_xml_is_refused(self):
        deep = b"<r>" + b"<a>" * 200 + b"x" + b"</a>" * 200 + b"</r>"
        with self.assertRaisesMessage(parsing().IngestFileError, "nested"):
            parsing().inspect(deep, "XML")

    def test_deep_json_is_refused(self):
        deep = b"[" * 5000 + b"]" * 5000
        with self.assertRaisesMessage(parsing().IngestFileError, "nested"):
            parse(deep, "JSON", JSON_MAPPINGS)
        with self.assertRaisesMessage(parsing().IngestFileError, "nested"):
            parsing().inspect(deep, "JSON")
        # brackets inside strings do not count
        shallow = json.dumps([{"name": "[" * 500, "level": "low", "detail": {"text": "{" * 500}}]).encode()
        self.assertEqual("[" * 500, parse(shallow, "JSON", JSON_MAPPINGS[:3])[0].title)

    def test_huge_csv_is_refused(self):
        rows = b"title,severity,description,risk\r\n" + b"t,High,d,r\r\n" * 6
        with patch("dojo.pro.ingest.parsing.MAX_RECORDS", 5), \
                self.assertRaisesMessage(parsing().IngestFileError, "more than 5 findings"):
            parse(rows)
        self.assertEqual(6, len(parse(rows)))
        wide = (",".join(f"c{i}" for i in range(2000)) + "\r\n").encode()
        with self.assertRaisesMessage(parsing().IngestFileError, "columns"):
            parsing().inspect(wide, "CSV")
        huge_field = b"title,severity,description,risk\r\n" + b"t,High," + b"d" * 300_000 + b",r\r\n"
        with self.assertRaises(parsing().IngestFileError):
            parse(huge_field)

    def test_invalid_encoding_and_syntax_are_refused(self):
        for data, file_type in ((b"\xff\xfe\x00bad", "CSV"), (b"{not json", "JSON"), (b"<r><unclosed></r>", "XML")):
            with self.subTest(file_type=file_type), self.assertRaises(parsing().IngestFileError):
                parse(data, file_type, {"CSV": CSV_MAPPINGS, "JSON": JSON_MAPPINGS, "XML": XML_MAPPINGS}[file_type])

    def test_output_is_bounded(self):
        report = json.dumps([{"name": "T" * 2000, "level": "high", "detail": {"text": "D" * 500_000}}]).encode()
        finding = parse(report, "JSON", JSON_MAPPINGS[:3])[0]
        self.assertEqual(511, len(finding.title))
        self.assertLessEqual(len(finding.description), parsing().MAX_TEXT_CHARS)


class UniversalParserWorld(ProWorldMixin):
    @classmethod
    def build_parsers(cls):
        cls.build_world()
        Development_Environment.objects.get_or_create(name="Development")
        cls.parser = services().create_parser(label="Acme CSV", file_type="CSV", records_path="",
                                              flags={"static_tool": True}, mappings=CSV_MAPPINGS, user=cls.admin)
        cls.uid_parser = services().create_parser(
            label="Acme XML", file_type="XML", records_path="issues.issue[]", flags={}, mappings=XML_MAPPINGS,
            user=cls.admin)


class UniversalParserServicesTest(UniversalParserWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_parsers()

    def import_csv(self, data=CSV_REPORT, **kwargs):
        target = {"engagement": self.test_a.engagement} if "test" not in kwargs else {}
        return services().import_file(self.parser, user=kwargs.pop("user", self.admin), scan_file=upload(data),
                                      **target, **kwargs)

    def test_create_registers_test_type_and_revision(self):
        parser = self.parser
        self.assertEqual("Universal Parser - Acme CSV", parser.scan_type)
        self.assertEqual(parser.scan_type, parser.test_type.name)
        self.assertTrue(parser.test_type.static_tool)
        self.assertFalse(parser.test_type.dynamic_tool)
        self.assertEqual([m["query_path"] for m in CSV_MAPPINGS],
                         list(parser.mappings.order_by("position").values_list("query_path", flat=True)))
        revision = parser.revisions.get()
        self.assertEqual((1, False), (revision.number, revision.identity_change))
        self.assertEqual(CSV_MAPPINGS, revision.mappings)
        self.assertEqual(self.admin, revision.saved_by)
        with self.assertRaises(parsing().DefinitionError):
            services().create_parser(label="Acme CSV", file_type="CSV", records_path="", flags={},
                                     mappings=CSV_MAPPINGS, user=self.admin)
        self.assertEqual(parser, services().parser_for_scan_type("Universal Parser - Acme CSV"))

    def test_import_through_the_parser_dedupes_on_reimport(self):
        result = self.import_csv()
        test = result.test
        self.assertEqual("Universal Parser - Acme CSV", test.test_type.name)
        self.assertEqual(3, result.new)
        self.assertEqual(["High", "Info", "Medium"], sorted(Finding.objects.filter(test=test).values_list(
            "severity", flat=True)))
        self.assertTrue(Finding.objects.filter(test=test, static_finding=True).count() == 3)
        self.assertTrue(Test_Import.objects.filter(test=test, type=Test_Import.IMPORT_TYPE).exists())
        again = services().import_file(self.parser, user=self.admin, scan_file=upload(CSV_REPORT), test=test)
        self.assertEqual((0, 0, 3), (again.new, again.closed, again.untouched))
        self.assertEqual(3, Finding.objects.filter(test=test).count())

    def test_reimport_closes_missing_findings_and_is_idempotent(self):
        test = self.import_csv().test
        fewer = b"\r\n".join(CSV_REPORT.split(b"\r\n")[:2]) + b"\r\n"  # header and the first row
        result = services().import_file(self.parser, user=self.admin, scan_file=upload(fewer), test=test)
        self.assertEqual((0, 2), (result.new, result.closed))
        self.assertEqual(["SQL Injection"], list(Finding.objects.filter(test=test, active=True).values_list(
            "title", flat=True)))  # the OSS importer title-cases titles
        result = services().import_file(self.parser, user=self.admin, scan_file=upload(fewer), test=test)
        self.assertEqual((0, 0, 1), (result.new, result.closed, result.untouched))
        self.assertEqual(3, Finding.objects.filter(test=test).count())

    def test_reimport_matches_on_unique_id_from_tool(self):
        engagement = self.test_a.engagement
        test = services().import_file(self.uid_parser, user=self.admin, scan_file=upload(XML_REPORT, "r.xml"),
                                      engagement=engagement).test
        renamed = XML_REPORT.replace(b"Hardcoded secret", b"Hardcoded API key").replace(b"Key in source", b"In git")
        result = services().import_file(self.uid_parser, user=self.admin, scan_file=upload(renamed, "r.xml"),
                                        test=test)
        self.assertEqual((0, 0), (result.new, result.closed))
        self.assertEqual(3, Finding.objects.filter(test=test).count())
        self.assertEqual(1, Finding.objects.filter(test=test, unique_id_from_tool="x-1").count())

    def test_import_needs_the_import_permission_on_the_target(self):
        before = counts()
        with self.assertRaises(services().ImportDeniedError):
            services().import_file(self.parser, user=self.reader, scan_file=upload(CSV_REPORT),
                                   engagement=self.test_b.engagement)
        self.assertEqual(before, counts())
        result = services().import_file(self.parser, user=self.reader, scan_file=upload(CSV_REPORT),
                                        engagement=self.test_a.engagement)
        self.assertEqual(3, result.new)
        with self.assertRaises(services().ImportDeniedError):
            services().import_file(self.parser, user=self.outsider, scan_file=upload(CSV_REPORT), test=result.test)

    def test_reimport_refuses_a_test_of_another_scan_type(self):
        before = counts()
        with self.assertRaises(services().IngestError):
            services().import_file(self.parser, user=self.admin, scan_file=upload(CSV_REPORT), test=self.test_a)
        self.assertEqual(before, counts())

    def test_a_broken_file_leaves_no_test_behind(self):
        before = counts()
        raised = None
        try:
            self.import_csv(b"title,severity\r\n\xff\xfe broken")
        except Exception as exc:  # the type is asserted below, after the database
            raised = exc
        self.assertEqual(before, counts())
        self.assertIsInstance(raised, parsing().IngestFileError)

    def test_deactivated_parser_hides_scan_type(self):
        test = self.import_csv().test
        services().set_active(self.parser, active=False)
        self.parser.refresh_from_db()
        self.assertFalse(self.parser.test_type.active)
        self.assertNotIn(self.parser, services().importable_parsers())
        self.assertIsNone(services().parser_for_scan_type(self.parser.scan_type))
        with self.assertRaises(services().IngestError):
            services().import_file(self.parser, user=self.admin, scan_file=upload(CSV_REPORT), test=test)
        self.assertEqual(3, Finding.objects.filter(test=test).count(), "existing tests keep their findings")
        services().set_active(self.parser, active=True)
        self.assertIn(self.parser, services().importable_parsers())

    def test_identity_edit_requires_acknowledgment(self):
        presentation = [*CSV_MAPPINGS, {"defectdojo_field": "mitigation", "query_path": "risk",
                                        "scan_file_field": "risk"}]
        revision = services().update_mappings(self.parser, presentation, user=self.admin)
        self.assertEqual((2, False, ["mitigation"]),
                         (revision.number, revision.identity_change, revision.changed_fields))
        self.assertEqual(0, self.parser.identity_generation)
        identity = [m if m["defectdojo_field"] != "title" else {**m, "query_path": "risk", "scan_file_field": "risk"}
                    for m in presentation]
        with self.assertRaises(services().IdentityChangeError):
            services().update_mappings(self.parser, identity, user=self.admin)
        self.parser.refresh_from_db()
        self.assertEqual(2, self.parser.revisions.count())
        self.assertEqual("title", self.parser.mappings.get(defectdojo_field="title").query_path)
        revision = services().update_mappings(self.parser, identity, user=self.admin, acknowledge_identity_change=True)
        self.parser.refresh_from_db()
        self.assertEqual((3, True, ["title"]), (revision.number, revision.identity_change, revision.changed_fields))
        self.assertEqual(1, self.parser.identity_generation)
        self.assertEqual("risk", self.parser.mappings.get(defectdojo_field="title").query_path)

    def test_impact_counts_only_authorized_findings(self):
        self.import_csv()
        services().import_file(self.parser, user=self.admin, scan_file=upload(CSV_REPORT),
                               engagement=self.test_b.engagement)
        identity = [{**m, "query_path": "risk"} if m["defectdojo_field"] == "title" else m for m in CSV_MAPPINGS]
        self.assertEqual({"classification": "identity", "changed_fields": ["title"], "existing_findings": 6},
                         services().impact(self.parser, identity, self.admin))
        self.assertEqual(3, services().impact(self.parser, identity, self.reader)["existing_findings"])
        self.assertEqual(0, services().impact(self.parser, identity, self.outsider)["existing_findings"])
        self.assertEqual("presentation", services().impact(self.parser, [
            *CSV_MAPPINGS[:3], {**CSV_MAPPINGS[3], "defectdojo_field": "mitigation"}], self.admin)["classification"])

    def test_not_registered_with_the_oss_parser_factory(self):
        factory = import_module("dojo.tools.factory")
        self.assertNotIn(self.parser.scan_type, factory.PARSERS)
        self.assertNotIn(self.parser.scan_type, dict(factory.get_choices_sorted()))


class UniversalParserViewsTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, UniversalParserWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_parsers()

    def get_routes(self):
        return [reverse("pro_universal_parsers"), reverse("pro_universal_parser_new"),
                reverse("pro_universal_parser", args=[self.parser.id]),
                reverse("pro_universal_parser_import", args=[self.parser.id])]

    def post_routes(self):
        return [reverse("pro_universal_parser_new"), reverse("pro_universal_parser", args=[self.parser.id]),
                reverse("pro_universal_parser_inspect"), reverse("pro_universal_parser_preview"),
                reverse("pro_universal_parser_impact", args=[self.parser.id]),
                reverse("pro_universal_parser_toggle", args=[self.parser.id]),
                reverse("pro_universal_parser_import", args=[self.parser.id])]

    def preview(self, data=CSV_REPORT, mappings=None, file_type="CSV", records_path=""):
        return self.client.post(reverse("pro_universal_parser_preview"), {
            "file": upload(data), "file_type": file_type, "records_path": records_path,
            "mappings": json.dumps(mappings if mappings is not None else CSV_MAPPINGS)})

    def test_superuser_opens_every_page(self):
        self.client.force_login(self.admin)
        for url in self.get_routes():
            with self.subTest(url=url):
                self.assertEqual(200, self.client.get(url).status_code)

    def test_non_configuration_user_is_denied(self):
        self.client.force_login(self.reader)  # authorized on asset A, not staff, no pro_ingest permission
        before = counts()
        for url in self.get_routes():
            with self.subTest(url=url):
                assert_denied(self, self.client.get(url))
        for url in self.post_routes():
            with self.subTest(url=url):
                assert_denied(self, self.client.post(url, {"file": upload(CSV_REPORT)}))
        self.assertEqual(before, counts())
        self.parser.refresh_from_db()
        self.assertTrue(self.parser.active)

    def test_view_permission_opens_the_list_but_not_the_editor(self):
        self.reader.user_permissions.add(Permission.objects.get(codename="view_universalparser"))
        self.client.force_login(self.reader)
        self.assertEqual(200, self.client.get(reverse("pro_universal_parsers")).status_code)
        assert_denied(self, self.client.get(reverse("pro_universal_parser_new")))
        assert_denied(self, self.client.post(reverse("pro_universal_parser_toggle", args=[self.parser.id])))

    def test_inspect_csv_lists_headers_without_writes(self):
        self.client.force_login(self.admin)
        before = counts()
        with CaptureQueriesContext(connection) as queries:
            response = self.client.post(reverse("pro_universal_parser_inspect"),
                                        {"file": upload(CSV_REPORT), "file_type": "CSV"})
        self.assertEqual(200, response.status_code)
        body = response.json()
        self.assertEqual(["title", "severity", "description", "risk", "cwe", "uid", "cves", "host"],
                         [field["path"] for field in body["fields"]])
        self.assertEqual(["SQL injection", "Weak TLS", "Odd one"], body["fields"][0]["samples"])
        self.assertEqual(3, body["records"])
        self.assertEqual([], [q["sql"] for q in queries.captured_queries if WRITE_SQL.search(q["sql"])])
        self.assertEqual(before, counts())

    def test_preview_shows_first_25_and_writes_nothing(self):
        self.client.force_login(self.admin)
        rows = "".join(f"Finding {i},Low,d{i},r\r\n" for i in range(30))
        data = f"title,severity,description,risk\r\n{rows}".encode()
        before = counts()
        with CaptureQueriesContext(connection) as queries:
            response = self.preview(data)
        self.assertEqual(200, response.status_code)
        body = response.json()
        self.assertEqual((30, 25), (body["total"], body["shown"]))
        self.assertEqual([f"Finding {i}" for i in range(25)], [f["title"] for f in body["findings"]])
        self.assertEqual({"title": "Finding 0", "severity": "Low", "description": "d0", "impact": "r"},
                         {k: body["findings"][0]["fields"][k] for k in ("title", "severity", "description", "impact")})
        self.assertEqual([], [q["sql"] for q in queries.captured_queries if WRITE_SQL.search(q["sql"])])
        self.assertEqual(before, counts())

    def test_preview_reports_definition_and_file_errors(self):
        self.client.force_login(self.admin)
        response = self.preview(mappings=CSV_MAPPINGS[1:])
        self.assertEqual(400, response.status_code)
        self.assertIn("title", response.json()["errors"])
        response = self.preview(b"<!DOCTYPE r [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><r/>", XML_MAPPINGS, "XML")
        self.assertEqual(400, response.status_code)
        self.assertNotIn("root:", response.content.decode())

    def test_create_through_the_wizard(self):
        self.client.force_login(self.admin)
        payload = {"label": "Wizard JSON", "file_type": "JSON", "records_path": "results.findings",
                   "static_tool": False, "dynamic_tool": True, "soc": True, "mappings": JSON_MAPPINGS}
        response = self.client.post(reverse("pro_universal_parser_new"), json.dumps(payload),
                                    content_type="application/json")
        self.assertEqual(201, response.status_code, response.content)
        parser = models().UniversalParser.objects.get(label="Wizard JSON")
        self.assertEqual(reverse("pro_universal_parser", args=[parser.id]), response.json()["url"])
        self.assertEqual((True, True, False), (parser.soc, parser.test_type.dynamic_tool, parser.test_type.static_tool))
        self.assertEqual(Finding.objects.count(), counts()[0], "submitting the wizard imports nothing")
        response = self.client.post(reverse("pro_universal_parser_new"), json.dumps({**payload, "label": "Wizard Empty", "mappings": []}),
                                    content_type="application/json")
        self.assertEqual(400, response.status_code)
        self.assertIn("title", response.json()["errors"])
        self.assertFalse(models().UniversalParser.objects.filter(label="Wizard Empty").exists())

    def test_edit_needs_acknowledgment_for_identity_changes(self):
        self.client.force_login(self.admin)
        url = reverse("pro_universal_parser", args=[self.parser.id])
        identity = [{**m, "query_path": "risk"} if m["defectdojo_field"] == "title" else m for m in CSV_MAPPINGS]
        response = self.client.post(url, json.dumps({"mappings": identity}), content_type="application/json")
        self.assertEqual(409, response.status_code)
        self.assertIn("Findings imported before this change will not match on reimport.", response.json()["error"])
        response = self.client.post(url, json.dumps({"mappings": identity, "acknowledge_identity_change": True}),
                                    content_type="application/json")
        self.assertEqual(200, response.status_code)
        response = self.client.post(reverse("pro_universal_parser_impact", args=[self.parser.id]),
                                    json.dumps({"mappings": CSV_MAPPINGS}), content_type="application/json")
        self.assertEqual("identity", response.json()["classification"])
        page = self.client.get(url)
        self.assertContains(page, "Revision 2")

    def test_toggle_deactivates_and_reactivates(self):
        self.client.force_login(self.admin)
        url = reverse("pro_universal_parser_toggle", args=[self.parser.id])
        self.assertEqual(302, self.client.post(url).status_code)
        self.parser.refresh_from_db()
        self.assertEqual((False, False), (self.parser.active, self.parser.test_type.active))
        self.client.post(url)
        self.parser.refresh_from_db()
        self.assertTrue(self.parser.active)
        self.assertEqual(405, self.client.get(url).status_code)

    def test_import_page_imports_into_an_engagement_and_reimports_into_a_test(self):
        self.client.force_login(self.admin)
        url = reverse("pro_universal_parser_import", args=[self.parser.id])
        response = self.client.post(url, {"file": upload(CSV_REPORT), "engagement": self.test_a.engagement.id,
                                          "minimum_severity": "Info"})
        test = Test.objects.get(engagement=self.test_a.engagement, test_type=self.parser.test_type)
        self.assertRedirects(response, reverse("view_test", args=[test.id]), fetch_redirect_response=False)
        self.assertEqual(3, Finding.objects.filter(test=test).count())
        response = self.client.post(url, {"file": upload(CSV_REPORT), "test": test.id, "minimum_severity": "Info"})
        self.assertRedirects(response, reverse("view_test", args=[test.id]), fetch_redirect_response=False)
        self.assertEqual(3, Finding.objects.filter(test=test).count())

    def test_import_page_refuses_a_target_without_import_permission(self):
        self.reader.user_permissions.add(Permission.objects.get(codename="view_universalparser"))
        self.client.force_login(self.reader)
        before = counts()
        response = self.client.post(reverse("pro_universal_parser_import", args=[self.parser.id]),
                                    {"file": upload(CSV_REPORT), "engagement": self.test_b.engagement.id,
                                     "minimum_severity": "Info"})
        self.assertEqual(200, response.status_code)
        self.assertTrue(response.context["form"].errors)
        self.assertEqual(before, counts())

    def test_unavailable_fields_render_disabled_with_their_reason(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_universal_parser_new"))
        fields = response.context["supported_fields"]
        unavailable = {name for name, field in fields.items() if not field["available"]}
        self.assertEqual({"unsaved_fix_available_date", "unsaved_exposure"}, unavailable)
        for name in unavailable:
            self.assertEqual("OSS findings have no field for this value.", fields[name]["reason"])
        self.assertContains(response, "OSS findings have no field for this value.")

    def test_get_pages_have_no_writes(self):
        self.client.force_login(self.admin)
        before = counts()
        for url in self.get_routes():
            with CaptureQueriesContext(connection) as queries:
                self.client.get(url)
            self.assertEqual([], [q["sql"] for q in queries.captured_queries if WRITE_SQL.search(q["sql"])], url)
        self.assertEqual(before, counts())

    def test_list_searches_and_sorts(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_universal_parsers"), {"q": "xml"})
        self.assertEqual([self.uid_parser.id], [p.id for p in response.context["page"].object_list])
        response = self.client.get(reverse("pro_universal_parsers"), {"o": "-label"})
        self.assertEqual(["Acme XML", "Acme CSV"], [p.label for p in response.context["page"].object_list])

    def test_list_query_count_is_bounded(self):
        self.client.force_login(self.admin)
        url = reverse("pro_universal_parsers")
        self.client.get(url)  # warm per-process caches
        with CaptureQueriesContext(connection) as queries:
            self.assertEqual(200, self.client.get(url).status_code)
        before = len(queries)
        for index in range(12):
            services().create_parser(label=f"More {index}", file_type="CSV", records_path="", flags={},
                                     mappings=CSV_MAPPINGS, user=self.admin)
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(url)
        self.assertEqual(10, len(response.context["page"].object_list))
        self.assertEqual(before, len(queries), [q["sql"] for q in queries.captured_queries])

    def test_not_available_through_oss_import_scan(self):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Token " + Token.objects.create(user=self.admin).key)
        before = counts()
        response = client.post(reverse("importscan-list"), {
            "scan_type": self.parser.scan_type, "engagement": self.test_a.engagement.id, "file": upload(CSV_REPORT),
            "minimum_severity": "Info"}, format="multipart")
        self.assertEqual(400, response.status_code, response.content)
        self.assertIn("scan_type", response.json())
        self.assertEqual(before, counts())


class UniversalParserApiTest(UniversalParserWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_parsers()

    def api(self, user):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Token " + Token.objects.get_or_create(user=user)[0].key)
        return client

    def test_list_create_preview_and_import(self):
        client = self.api(self.admin)
        listing = client.get(reverse("pro_universal_parsers_api-list"))
        self.assertEqual(200, listing.status_code)
        row = next(r for r in listing.json()["results"] if r["label"] == "Acme CSV")
        self.assertEqual({"id", "label", "active", "file_type", "scan_type", "test_type_id", "records_path",
                          "static_tool", "dynamic_tool", "soc", "created_at", "mappings"}, set(row))
        self.assertEqual(CSV_MAPPINGS, row["mappings"])
        fields = client.get(reverse("pro_universal_parsers_api-supported-fields")).json()
        self.assertEqual("Title", fields["title"]["label"])
        self.assertTrue(fields["title"]["required"])
        created = client.post(reverse("pro_universal_parsers_api-list"), {
            "label": "Api JSON", "file_type": "JSON", "records_path": "results.findings",
            "mappings": JSON_MAPPINGS}, format="json")
        self.assertEqual(201, created.status_code, created.content)
        before = counts()
        preview = client.post(reverse("pro_universal_parsers_api-preview"), {
            "file": upload(JSON_REPORT, "r.json"), "file_type": "JSON", "records_path": "results.findings",
            "mappings": json.dumps(JSON_MAPPINGS)}, format="multipart")
        self.assertEqual((200, 2), (preview.status_code, preview.json()["total"]))
        self.assertEqual(before, counts())
        imported = client.post(reverse("pro_universal_parsers_api-import-scan", args=[created.json()["id"]]), {
            "file": upload(JSON_REPORT, "r.json"), "engagement": self.test_a.engagement.id}, format="multipart")
        self.assertEqual(201, imported.status_code, imported.content)
        self.assertEqual(2, imported.json()["new"])
        reimported = client.post(reverse("pro_universal_parsers_api-import-scan", args=[created.json()["id"]]), {
            "file": upload(JSON_REPORT, "r.json"), "test": imported.json()["test_id"]}, format="multipart")
        self.assertEqual((0, 2), (reimported.json()["new"], reimported.json()["untouched"]))

    def test_api_permissions(self):
        before = counts()
        reader = self.api(self.reader)
        self.assertEqual(403, reader.get(reverse("pro_universal_parsers_api-list")).status_code)
        self.assertEqual(403, reader.post(reverse("pro_universal_parsers_api-list"), {
            "label": "Nope", "file_type": "CSV", "mappings": CSV_MAPPINGS}, format="json").status_code)
        self.reader.user_permissions.add(Permission.objects.get(codename="view_universalparser"))
        self.assertEqual(200, reader.get(reverse("pro_universal_parsers_api-list")).status_code)
        self.assertEqual(403, reader.post(reverse("pro_universal_parsers_api-list"), {
            "label": "Nope", "file_type": "CSV", "mappings": CSV_MAPPINGS}, format="json").status_code)
        denied = reader.post(reverse("pro_universal_parsers_api-import-scan", args=[self.parser.id]), {
            "file": upload(CSV_REPORT), "engagement": self.test_b.engagement.id}, format="multipart")
        self.assertEqual(403, denied.status_code)
        self.assertEqual(before, counts())


@override_settings(PRO_RBAC_ENABLED=True)
class UniversalParserRbacTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    """With RBAC on: the configuration permission comes from Django permissions, the import from the target's role."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world("uprbac")
        Development_Environment.objects.get_or_create(name="Development")
        cls.parser = services().create_parser(label="Rbac CSV", file_type="CSV", records_path="", flags={},
                                              mappings=CSV_MAPPINGS, user=cls.admin)
        view = Permission.objects.get(codename="view_universalparser")
        for user in (cls.direct["Reader"], cls.direct["Writer"]):
            user.user_permissions.add(view)

    def test_rbac_import_needs_the_import_role_on_the_target(self):
        engagement = self.engagements[self.a1.pk]
        url = reverse("pro_universal_parser_import", args=[self.parser.id])
        self.client.force_login(self.direct["Reader"])
        before = Finding.objects.count()
        response = self.client.post(url, {"file": upload(CSV_REPORT), "engagement": engagement.id,
                                          "minimum_severity": "Info"})
        self.assertEqual(200, response.status_code)
        self.assertEqual(before, Finding.objects.count())
        with self.assertRaises(services().ImportDeniedError):
            services().import_file(self.parser, user=self.direct["Reader"], scan_file=upload(CSV_REPORT),
                                   engagement=engagement)
        self.client.force_login(self.direct["Writer"])
        response = self.client.post(url, {"file": upload(CSV_REPORT), "engagement": engagement.id,
                                          "minimum_severity": "Info"})
        self.assertEqual(302, response.status_code)
        self.assertEqual(before + 3, Finding.objects.count())
        with self.assertRaises(services().ImportDeniedError):
            services().import_file(self.parser, user=self.direct["Writer"], scan_file=upload(CSV_REPORT),
                                   engagement=self.engagements[self.b1.pk])

    def test_rbac_configuration_permission_gates_the_pages(self):
        self.client.force_login(self.outsider)
        assert_denied(self, self.client.get(reverse("pro_universal_parsers")))
        self.client.force_login(self.direct["Owner"])  # an asset Owner holds no configuration permission
        assert_denied(self, self.client.get(reverse("pro_universal_parsers")))
        self.client.force_login(self.direct["Writer"])
        self.assertEqual(200, self.client.get(reverse("pro_universal_parsers")).status_code)
        assert_denied(self, self.client.get(reverse("pro_universal_parser_new")))


class UniversalParserNavTest(UniversalParserWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_parsers()

    def test_nav_item_follows_the_view_permission(self):
        shell = import_module("dojo.pro.shell.services")
        leaves = {node["key"]: node for _s, node in shell.iter_leaves(shell.build_nav(user=self.admin))}
        self.assertEqual(reverse("pro_universal_parsers"), leaves["import.universal_parser"]["href"])
        self.assertFalse(leaves["import.universal_parser"]["locked"])
        reader_keys = {node["key"] for _s, node in shell.iter_leaves(shell.build_nav(user=self.reader))}
        self.assertNotIn("import.universal_parser", reader_keys)
        self.reader.user_permissions.add(Permission.objects.get(codename="view_universalparser"))
        self.reader = type(self.reader).objects.get(pk=self.reader.pk)  # drop the permission cache
        reader_keys = {node["key"] for _s, node in shell.iter_leaves(shell.build_nav(user=self.reader))}
        self.assertIn("import.universal_parser", reader_keys)


class UniversalParserAssetGuardTest(UniversalParserWorld, DojoTestCase):

    """No Universal Parser write touches an OSS table beyond what an import creates."""

    @classmethod
    def setUpTestData(cls):
        cls.build_parsers()

    def test_definition_writes_touch_only_pro_ingest_and_test_type(self):
        with CaptureQueriesContext(connection) as queries:
            parser = services().create_parser(label="Guard", file_type="CSV", records_path="", flags={},
                                              mappings=CSV_MAPPINGS, user=self.admin)
            services().update_mappings(parser, [*CSV_MAPPINGS, {"defectdojo_field": "mitigation",
                                                                "query_path": "risk", "scan_file_field": "risk"}],
                                       user=self.admin)
            services().set_active(parser, active=False)
        tables = set()
        for query in queries.captured_queries:
            match = re.search(r'(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+"(\w+)"', query["sql"], re.IGNORECASE)
            if match:
                tables.add(match.group(1))
        self.assertTrue(tables)
        self.assertEqual(set(), {t for t in tables if not t.startswith("pro_ingest_")} - {"dojo_test_type"},
                         tables)
        self.assertFalse(Product.objects.filter(name="Guard").exists())
        self.assertFalse(Engagement.objects.filter(name="Guard").exists())
