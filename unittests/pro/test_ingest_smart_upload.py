"""
Smart Upload and Unassigned Findings (connectors-import.md "Smart Upload and Unassigned Findings", P9 9.1).

One infrastructure scan holds findings for many hosts. Each finding is routed by the host it was found on (the
location's host: the FQDN the parser chose, else the IP) to every asset with an explicit host assignment, and imported
there through the OSS importer facade (engagement "Smart Upload", one test per scan type). The uploader's import
permission is re-checked per target; refused, archived and unmatched findings are kept as pro_ingest.UnassignedFinding
rows (never OSS Finding rows) until someone assigns or disregards them, or the nightly purge removes them after 30 days
(owner decision 2026-11-29). Existing asset endpoints and locations are not assignments (conservative choice; owner
question).
"""
import csv
import io
import re
from datetime import timedelta
from importlib import import_module
from time import monotonic
from unittest.mock import patch

from celery.schedules import crontab
from django.conf import settings
from django.contrib.auth.models import AnonymousUser, Permission
from django.core.files.base import ContentFile
from django.core.files.storage import default_storage
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Development_Environment, Dojo_User, Engagement, Finding, Product, Test, Test_Import
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.tools.nmap.parser import NmapParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_prioritization_fixtures import ProWorldMixin
from unittests.pro.test_read_only_mcp import set_read_only_mode

WRITE_SQL = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)", re.IGNORECASE)

NMAP_MULTIPLE = (get_unit_tests_scans_path("nmap") / "nmap_multiple_port.xml").read_bytes()  # 13, one host
TENABLE_CSV = (get_unit_tests_scans_path("tenable") / "nessus" / "nessus_many_vuln.csv").read_bytes()  # 2 + 2
NMAP_HOST = "mocha2005.mochahost.com"


def smart():
    # Imported per test so that each test reports its own failure while the module does not exist yet
    return import_module("dojo.pro.ingest.smart_upload")


def tasks():
    return import_module("dojo.pro.ingest.tasks")


def models():
    return import_module("dojo.pro.ingest.models")


def upload_file(data, name):
    return SimpleUploadedFile(name, data, content_type="application/octet-stream")


def tenable_rows(*ips):
    """The Tenable sample CSV keeping only the rows of these IP addresses (parsed and rewritten, quoting intact)."""
    reader = csv.reader(io.StringIO(TENABLE_CSV.decode()))
    header = next(reader)
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(header)
    for row in reader:
        if row and row[header.index("IP Address")] in ips:
            writer.writerow(row)
    return out.getvalue().encode()


def nmap_xml(*hosts, banner=False):
    """A minimal Nmap -oX report: each host is (ip, ptr name or None, [open tcp ports]); banner names the host."""
    parts = ['<?xml version="1.0"?><nmaprun scanner="nmap" start="1396104416">']
    for ip, ptr, ports in hosts:
        names = f'<hostname name="{ptr}" type="PTR"/>' if ptr else ""
        product = f' product="Banner-{ip}"' if banner else ""
        port_xml = "".join(f'<port protocol="tcp" portid="{port}"><state state="open"/><service name="svc"{product}/>'
                           f'</port>' for port in ports)
        parts.append(f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><hostnames>{names}'
                     f"</hostnames><ports>{port_xml}</ports></host>")
    parts.append("</nmaprun>")
    return "".join(parts).encode()


def grant(user, *codenames):
    user.user_permissions.add(*Permission.objects.filter(content_type__app_label="pro_ingest", codename__in=codenames))
    return type(user).objects.get(pk=user.pk)  # drops the permission cache


def assert_denied(test, response):
    """OSS renders PermissionDenied with the 403 page and status 400 (dojo.views.custom_unauthorized_view)."""
    test.assertIn(response.status_code, (400, 403))


def smart_findings(product, scan_type=None):
    queryset = Finding.objects.filter(test__engagement__product=product, test__engagement__name="Smart Upload")
    if scan_type:
        queryset = queryset.filter(test__scan_type=scan_type)
    return queryset


class SmartUploadWorld(ProWorldMixin):
    @classmethod
    def build_smart(cls):
        cls.build_world()
        Development_Environment.objects.get_or_create(name="Development")
        # Holds the two configuration permissions only; imports into asset A through authorized_users
        cls.configurer = grant(Dojo_User.objects.create(username="su-configurer"), "add_smartupload",
                               "view_unassignedfinding", "change_unassignedfinding")
        cls.asset_a.authorized_users.add(cls.configurer)

    def run_upload(self, data, name, scan_type, *, user=None, run=True, **options):
        """Start an upload as ``user``, check the task is dispatched on commit only, then run the dispatched task."""
        calls = []
        with patch("dojo.pro.ingest.smart_upload.dojo_dispatch_task",
                   side_effect=lambda *args, **kwargs: calls.append((args, kwargs))), \
                self.captureOnCommitCallbacks(execute=True):
            upload = smart().start_smart_upload(user=user or self.admin, scan_file=upload_file(data, name),
                                                scan_type=scan_type, options=options)
            self.assertEqual([], calls)
        self.assertEqual(1, len(calls))
        (task, upload_id), kwargs = calls[0]
        self.assertIs(tasks().run_smart_upload, task)
        self.assertEqual((upload.id, {"force_async": True}), (upload_id, kwargs))
        if run:
            with self.captureOnCommitCallbacks(execute=True):
                task(upload_id)
            upload.refresh_from_db()
        return upload

    def assign(self, product, user=None, **filters):
        ids = list(models().UnassignedFinding.objects.filter(**filters).values_list("id", flat=True))
        with self.captureOnCommitCallbacks(execute=True):
            return smart().assign(ids, user=user or self.admin, product=product.id)

    def unassigned(self, **filters):
        return models().UnassignedFinding.objects.filter(**filters)


class SmartUploadTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SmartUploadWorld, DojoTestCase):

    """The Done-when tests of the spec, with the Nmap and Tenable sample files."""

    @classmethod
    def setUpTestData(cls):
        cls.build_smart()

    def test_first_upload_leaves_everything_unassigned(self):
        findings_before = Finding.objects.count()
        upload = self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan")
        self.assertEqual(("done", 13, 0, 13), (upload.status, upload.parsed, upload.routed, upload.unassigned))
        self.assertEqual(13, self.unassigned(upload=upload).count())
        self.assertEqual({NMAP_HOST}, set(self.unassigned().values_list("host", flat=True)))
        self.assertEqual({"Nmap Scan"}, set(self.unassigned().values_list("scan_type", flat=True)))
        self.assertEqual(findings_before, Finding.objects.count())
        self.assertFalse(Engagement.objects.filter(name="Smart Upload").exists())
        self.assertFalse(upload.scan_file)  # the stored file is deleted when the run ends

    def test_assign_to_existing_asset_imports_into_smart_upload_test(self):
        self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan")
        result = self.assign(self.asset_a)
        self.assertEqual(13, result.assigned)
        engagement = Engagement.objects.get(product=self.asset_a, name="Smart Upload")
        self.assertEqual("CI/CD", engagement.engagement_type)
        test = Test.objects.get(engagement=engagement)
        self.assertEqual(("Nmap Scan", "Nmap Scan", "Nmap Scan"), (test.title, test.scan_type, test.test_type.name))
        self.assertEqual(13, Finding.objects.filter(test=test).count())
        self.assertTrue(Test_Import.objects.filter(test=test).exists())  # the OSS importer ran
        self.assertTrue(models().HostAssignment.objects.filter(host=NMAP_HOST, product=self.asset_a).exists())
        self.assertFalse(self.unassigned().exists())
        self.assertEqual(0, smart_findings(self.asset_b).count())

    def test_later_upload_routes_known_hosts(self):
        models().HostAssignment.objects.create(host="10.1.1.1", product=self.asset_a, created_by=self.admin)
        upload = self.run_upload(TENABLE_CSV, "tenable.csv", "Tenable Scan")
        self.assertEqual(("done", 4, 2, 2), (upload.status, upload.parsed, upload.routed, upload.unassigned))
        self.assertEqual(2, smart_findings(self.asset_a, "Tenable Scan").count())
        self.assertEqual({"10.2.1.1"}, set(self.unassigned().values_list("host", flat=True)))
        self.assertEqual(0, smart_findings(self.asset_b).count())

    def test_host_with_two_assets_is_copied_to_both(self):
        for product in (self.asset_a, self.asset_b):
            models().HostAssignment.objects.create(host="10.1.1.1", product=product, created_by=self.admin)
        upload = self.run_upload(TENABLE_CSV, "tenable.csv", "Tenable Scan")
        self.assertEqual(2, smart_findings(self.asset_a).count())
        self.assertEqual(2, smart_findings(self.asset_b).count())
        self.assertEqual((4, 2), (upload.routed, upload.unassigned))

    def test_assign_to_new_asset_requires_add_product(self):
        self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan", user=self.configurer)
        ids = list(self.unassigned().values_list("id", flat=True))
        products_before = Product.objects.count()
        with self.assertRaises(smart().AssignDeniedError):
            smart().assign(ids, user=self.configurer, new_asset_name="Smart New", organization=self.prod_type.id)
        self.assertEqual(products_before, Product.objects.count())
        self.assertEqual(13, self.unassigned().count())
        self.prod_type.authorized_users.add(self.configurer)  # the OSS membership that grants Add Product
        self.configurer = grant(self.configurer, "add_hostassignment")  # recording the host rule needs it (B1)
        with self.captureOnCommitCallbacks(execute=True):
            result = smart().assign(ids, user=self.configurer, new_asset_name="Smart New",
                                    organization=self.prod_type.id)
        product = Product.objects.get(name="Smart New")
        self.assertEqual((self.prod_type, product), (product.prod_type, result.product))
        self.assertEqual(13, smart_findings(product).count())
        self.assertTrue(models().HostAssignment.objects.filter(host=NMAP_HOST, product=product).exists())
        self.assertFalse(self.unassigned().exists())

    def test_assign_refuses_asset_without_import_permission(self):
        self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan", user=self.configurer)
        ids = list(self.unassigned().values_list("id", flat=True))
        with self.assertRaises(smart().AssignDeniedError):
            smart().assign(ids, user=self.configurer, product=self.asset_b.id)
        self.assertEqual(0, smart_findings(self.asset_b).count())
        self.assertFalse(models().HostAssignment.objects.filter(product=self.asset_b).exists())
        self.assertEqual(13, self.unassigned().count())
        # Through the page: a hidden asset and an asset that does not exist get the same answer
        self.client.force_login(self.configurer)
        url = reverse("pro_unassigned_findings_assign")
        hidden = self.client.post(url, {"ids": ids, "mode": "existing", "product": self.asset_b.id}, follow=True)
        missing = self.client.post(url, {"ids": ids, "mode": "existing", "product": 987654}, follow=True)
        self.assertEqual([str(m) for m in hidden.context["messages"]], [str(m) for m in missing.context["messages"]])
        self.assertNotContains(hidden, self.asset_b.name)
        self.assertEqual(13, self.unassigned().count())

    def test_disregard_deletes_and_reupload_brings_back(self):
        self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan")
        ids = list(self.unassigned().values_list("id", flat=True))
        self.assertEqual(13, smart().disregard(ids, user=self.admin))
        self.assertFalse(self.unassigned().exists())
        self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan")
        self.assertEqual(13, self.unassigned().count())

    def test_reimport_into_existing_test_respects_close_old_option(self):
        for host in ("10.1.1.1", "10.2.1.1"):
            models().HostAssignment.objects.create(host=host, product=self.asset_a, created_by=self.admin)
        self.run_upload(TENABLE_CSV, "tenable.csv", "Tenable Scan")
        test = Test.objects.get(engagement__product=self.asset_a, engagement__name="Smart Upload")
        self.assertEqual(4, Finding.objects.filter(test=test, active=True).count())
        subset = tenable_rows("10.1.1.1")
        self.run_upload(subset, "tenable.csv", "Tenable Scan", close_old_findings=False)
        self.assertEqual(4, Finding.objects.filter(test=test, active=True).count())
        self.run_upload(subset, "tenable.csv", "Tenable Scan", close_old_findings=True)
        self.assertEqual(2, Finding.objects.filter(test=test, active=True).count())
        self.assertEqual(2, Finding.objects.filter(test=test, active=False, is_mitigated=True).count())
        self.assertEqual(1, Test.objects.filter(engagement__product=self.asset_a,
                                                engagement__name="Smart Upload").count())

    def test_unassigned_page_denied_without_configuration_permission(self):
        self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan")
        ids = list(self.unassigned().values_list("id", flat=True))
        self.client.force_login(self.reader)
        assert_denied(self, self.client.get(reverse("pro_unassigned_findings")))
        assert_denied(self, self.client.get(reverse("pro_smart_upload")))
        assert_denied(self, self.client.post(reverse("pro_unassigned_findings_assign"),
                                             {"ids": ids, "mode": "existing", "product": self.asset_a.id}))
        assert_denied(self, self.client.post(reverse("pro_unassigned_findings_disregard"), {"ids": ids}))
        self.assertEqual(13, self.unassigned().count())
        self.assertEqual(0, smart_findings(self.asset_a).count())
        self.client.force_login(self.configurer)
        self.assertEqual(200, self.client.get(reverse("pro_unassigned_findings")).status_code)
        self.assertEqual(200, self.client.get(reverse("pro_smart_upload")).status_code)

    def test_get_pages_have_no_writes(self):
        self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan")
        self.client.force_login(self.admin)
        for url in (reverse("pro_smart_upload"), reverse("pro_unassigned_findings"),
                    reverse("pro_unassigned_findings") + "?scan_type=Nmap+Scan&host=mocha&q=port&page=1"):
            with CaptureQueriesContext(connection) as queries:
                response = self.client.get(url)
            self.assertEqual(200, response.status_code)
            writes = [q["sql"] for q in queries.captured_queries if WRITE_SQL.search(q["sql"])]
            self.assertEqual([], writes, url)


class SmartUploadQueryCountTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, SmartUploadWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_smart()

    def page_queries(self):
        self.client.get(reverse("pro_unassigned_findings"))  # warm the per-process caches
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(reverse("pro_unassigned_findings"))
        self.assertEqual(200, response.status_code)
        return len(queries.captured_queries), response

    def test_unassigned_list_query_count_is_bounded(self):
        self.run_upload(nmap_xml(("10.9.0.1", None, [22])), "one.xml", "Nmap Scan", user=self.configurer)
        self.client.force_login(self.admin)
        few, response = self.page_queries()
        self.assertEqual(1, len(response.context["page"].object_list))
        hosts = [(f"10.9.1.{n}", f"h{n}.example.com", [22, 80]) for n in range(1, 16)]
        self.run_upload(nmap_xml(*hosts), "many.xml", "Nmap Scan")
        self.run_upload(TENABLE_CSV, "tenable.csv", "Tenable Scan", user=self.configurer)
        many, response = self.page_queries()
        self.assertEqual(35, len(response.context["page"].object_list))
        self.assertEqual(few, many)


class SmartUploadRoutingTest(SmartUploadWorld, DojoTestCase):

    """Routing rules, precedence and the per-target permission re-check."""

    @classmethod
    def setUpTestData(cls):
        cls.build_smart()

    def test_routing_key_is_the_location_host_normalized(self):
        models().HostAssignment.objects.create(host="web1.example.com", product=self.asset_a, created_by=self.admin)
        models().HostAssignment.objects.create(host="10.0.0.9", product=self.asset_b, created_by=self.admin)
        report = nmap_xml(("10.0.0.1", "Web1.Example.COM.", [22]), ("10.0.0.9", None, [80]),
                          ("10.0.0.2", "db.example.com", [5432]))
        upload = self.run_upload(report, "scan.xml", "Nmap Scan")
        self.assertEqual(1, smart_findings(self.asset_a).count())  # the PTR name, lower-cased, no trailing dot
        self.assertEqual(1, smart_findings(self.asset_b).count())  # no name: the IP address
        self.assertEqual(["db.example.com"], list(self.unassigned().values_list("host", flat=True)))
        self.assertEqual((2, 1), (upload.routed, upload.unassigned))

    def test_name_wins_over_address(self):
        """A host the scanner named routes by its name only: an assignment of its IP address does not match."""
        models().HostAssignment.objects.create(host="10.0.0.1", product=self.asset_a, created_by=self.admin)
        self.run_upload(nmap_xml(("10.0.0.1", "named.example.com", [22])), "scan.xml", "Nmap Scan")
        self.assertEqual(0, smart_findings(self.asset_a).count())
        self.assertEqual(["named.example.com"], list(self.unassigned().values_list("host", flat=True)))

    def test_finding_on_two_hosts_is_split_per_host(self):
        """Nmap merges one open port across hosts into one finding; each host's part goes its own way."""
        models().HostAssignment.objects.create(host="a.example.com", product=self.asset_a, created_by=self.admin)
        report = nmap_xml(("10.0.0.1", "a.example.com", [22]), ("10.0.0.2", "b.example.com", [22]))
        upload = self.run_upload(report, "scan.xml", "Nmap Scan")
        self.assertEqual((2, 1, 1), (upload.parsed, upload.routed, upload.unassigned))
        self.assertEqual(1, smart_findings(self.asset_a).count())
        self.assertEqual(["b.example.com"], list(self.unassigned().values_list("host", flat=True)))
        payload = self.unassigned().get().payload
        hosts = [loc.get("data", loc).get("host") for loc in payload["locations"] + payload["endpoints"]]
        self.assertEqual(["b.example.com"], hosts)

    def test_existing_asset_endpoints_are_not_assignments(self):
        """Owner question open: only explicit host assignments route; a host the asset already has does not."""
        self.run_upload(nmap_xml(("10.0.0.5", "known.example.com", [22])), "scan.xml", "Nmap Scan")
        self.assign(self.asset_a)
        models().HostAssignment.objects.all().delete()  # the asset now has the location, but no assignment
        upload = self.run_upload(nmap_xml(("10.0.0.5", "known.example.com", [443])), "scan.xml", "Nmap Scan")
        self.assertEqual((0, 1), (upload.routed, upload.unassigned))

    def test_unauthorized_target_becomes_unassigned_and_is_never_imported(self):
        for product in (self.asset_a, self.asset_b):  # the configurer may import into A only
            models().HostAssignment.objects.create(host="10.1.1.1", product=product, created_by=self.admin)
        upload = self.run_upload(TENABLE_CSV, "tenable.csv", "Tenable Scan", user=self.configurer)
        self.assertEqual(2, smart_findings(self.asset_a).count())
        self.assertEqual(0, smart_findings(self.asset_b).count())
        self.assertFalse(Engagement.objects.filter(product=self.asset_b, name="Smart Upload").exists())
        # Imported into A, so the copy B refused is not kept: a row would tell the uploader a hidden rule exists
        self.assertEqual({"10.1.1.1": 0, "10.2.1.1": 2},
                         {host: self.unassigned(host=host).count() for host in ("10.1.1.1", "10.2.1.1")})
        self.assertEqual((2, 2), (upload.routed, upload.unassigned))
        event = DiagnosticEvent.objects.get(operation="smart_upload")
        self.assertNotIn(self.asset_b.name, str(event.detail) + event.summary)

    def test_archived_target_is_refused_after_the_permission_check(self):
        models().HostAssignment.objects.create(host="10.1.1.1", product=self.asset_a, created_by=self.admin)
        Product.objects.filter(pk__in=(self.asset_a.pk, self.asset_b.pk)).update(archived_at=timezone.now())
        upload = self.run_upload(TENABLE_CSV, "tenable.csv", "Tenable Scan", user=self.configurer)
        self.assertEqual((0, 4), (upload.routed, upload.unassigned))
        self.assertEqual(0, smart_findings(self.asset_a).count())
        ids = list(self.unassigned().values_list("id", flat=True))
        with self.assertRaises(smart().SmartUploadError) as visible:
            smart().assign(ids, user=self.configurer, product=self.asset_a.id)
        self.assertNotIsInstance(visible.exception, smart().AssignDeniedError)  # visible, so named as archived
        with self.assertRaises(smart().SmartUploadError) as hidden:
            smart().assign(ids, user=self.configurer, product=self.asset_b.id)
        self.assertIsInstance(hidden.exception, smart().AssignDeniedError)  # hidden and archived: the hidden answer
        self.assertEqual(4, self.unassigned().count())

    def test_reupload_is_idempotent(self):
        models().HostAssignment.objects.create(host="10.1.1.1", product=self.asset_a, created_by=self.admin)
        self.run_upload(TENABLE_CSV, "tenable.csv", "Tenable Scan")
        self.run_upload(TENABLE_CSV, "tenable.csv", "Tenable Scan")
        self.assertEqual(2, smart_findings(self.asset_a).count())
        self.assertEqual(1, Test.objects.filter(engagement__product=self.asset_a,
                                                engagement__name="Smart Upload").count())
        self.assertEqual(1, Engagement.objects.filter(product=self.asset_a, name="Smart Upload").count())
        self.assertEqual(2, self.unassigned().count())  # the same unrouted findings are not stored twice

    def test_minimum_severity_applies_before_storing(self):
        upload = self.run_upload(TENABLE_CSV, "tenable.csv", "Tenable Scan", minimum_severity="High")
        severities = set(self.unassigned().values_list("severity", flat=True))
        self.assertTrue(severities <= {"Critical", "High"}, severities)
        self.assertEqual(upload.unassigned, self.unassigned().count())
        self.assertLess(upload.unassigned, 4)

    def test_upload_event_records_counts_and_dropped_extras(self):
        upload = self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan")
        event = DiagnosticEvent.objects.get(operation="smart_upload")
        self.assertEqual(("import", "success", self.admin.id), (event.source, event.status, event.actor_id))
        self.assertEqual({"upload_id": upload.id, "scan_type": "Nmap Scan", "parsed": 13, "routed": 0,
                          "unassigned": 13}, {key: event.detail[key] for key in
                                              ("upload_id", "scan_type", "parsed", "routed", "unassigned")})
        self.assertIsInstance(event.detail["dropped"], list)

    def test_universal_parser_scan_type_is_accepted(self):
        ingest = import_module("dojo.pro.ingest.services")
        parser = ingest.create_parser(label="Hosts CSV", file_type="CSV", records_path="", flags={}, user=self.admin,
                                      mappings=[
                                          {"defectdojo_field": "title", "query_path": "title", "scan_file_field": "title"},
                                          {"defectdojo_field": "severity", "query_path": "sev", "scan_file_field": "sev"},
                                          {"defectdojo_field": "description", "query_path": "title",
                                           "scan_file_field": "title"},
                                          {"defectdojo_field": "unsaved_endpoints", "query_path": "host",
                                           "scan_file_field": "host"},
                                      ])
        models().HostAssignment.objects.create(host="up.example.com", product=self.asset_a, created_by=self.admin)
        report = b"title,sev,host\r\nOne,High,https://up.example.com/a\r\nTwo,Low,https://other.example.com\r\n"
        upload = self.run_upload(report, "hosts.csv", parser.scan_type)
        self.assertEqual(("done", 1, 1), (upload.status, upload.routed, upload.unassigned))
        test = Test.objects.get(engagement__product=self.asset_a, engagement__name="Smart Upload")
        self.assertEqual(parser.test_type_id, test.test_type_id)
        ingest.set_active(parser, active=False)
        with self.assertRaises(smart().SmartUploadError):
            smart().start_smart_upload(user=self.admin, scan_file=upload_file(report, "hosts.csv"),
                                       scan_type=parser.scan_type, options={})


class SmartUploadSafetyTest(SmartUploadWorld, DojoTestCase):

    """Upload caps, the dispatch, the task's own re-checks and failures."""

    @classmethod
    def setUpTestData(cls):
        cls.build_smart()

    def refused(self, data, name, scan_type, user=None):
        uploads_before = models().SmartUpload.objects.count()
        with patch("dojo.pro.ingest.smart_upload.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True), self.assertRaises(smart().SmartUploadError) as raised:
            smart().start_smart_upload(user=user or self.admin, scan_file=upload_file(data, name),
                                       scan_type=scan_type, options={})
        dispatch.assert_not_called()
        self.assertEqual(uploads_before, models().SmartUpload.objects.count())
        return raised.exception

    @override_settings(SCAN_FILE_MAX_SIZE=1)
    def test_upload_caps_and_refusals(self):
        self.refused(b"<nmaprun>" + b" " * (1024 * 1024) + b"</nmaprun>", "big.xml", "Nmap Scan")
        self.refused(b"<nmaprun>\x00</nmaprun>", "nul.xml", "Nmap Scan")
        self.refused(NMAP_MULTIPLE, "nmap.xml", "ZAP Scan")  # an OSS type outside Smart Upload's list
        self.refused(NMAP_MULTIPLE, "nmap.xml", "Universal Parser - Missing")
        self.refused(b"", "empty.xml", "Nmap Scan")
        self.assertIsInstance(self.refused(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan", user=self.reader),
                              smart().SmartUploadDeniedError)

    def test_finding_cap_fails_the_upload(self):
        with patch.object(smart(), "MAX_UPLOAD_FINDINGS", 12):
            upload = self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan")
        self.assertEqual("failed", upload.status)
        self.assertFalse(self.unassigned().exists())

    def test_parse_failure_fails_the_upload_and_deletes_the_file(self):
        upload = self.run_upload(b"<nmaprun><host>", "broken.xml", "Nmap Scan", run=False)
        stored = upload.scan_file.name
        self.assertTrue(default_storage.exists(stored))
        with self.captureOnCommitCallbacks(execute=True):
            tasks().run_smart_upload(upload.id)
        upload.refresh_from_db()
        self.assertEqual("failed", upload.status)
        self.assertEqual("The scan file could not be read as Nmap Scan.", upload.error)
        self.assertFalse(default_storage.exists(stored))
        self.assertEqual("failed", DiagnosticEvent.objects.get(operation="smart_upload").status)

    def test_task_runs_an_upload_once(self):
        models().HostAssignment.objects.create(host="10.1.1.1", product=self.asset_a, created_by=self.admin)
        upload = self.run_upload(TENABLE_CSV, "tenable.csv", "Tenable Scan")
        with self.captureOnCommitCallbacks(execute=True):
            tasks().run_smart_upload(upload.id)  # a re-delivered task
        upload.refresh_from_db()
        self.assertEqual(("done", 2, 2), (upload.status, upload.routed, upload.unassigned))
        self.assertEqual(1, Test_Import.objects.filter(test__engagement__product=self.asset_a).count())
        self.assertEqual(2, self.unassigned().count())

    def test_task_rechecks_the_uploader(self):
        upload = self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan", user=self.configurer, run=False)
        self.configurer.user_permissions.clear()
        with self.captureOnCommitCallbacks(execute=True):
            tasks().run_smart_upload(upload.id)
        upload.refresh_from_db()
        self.assertEqual("failed", upload.status)
        self.assertFalse(self.unassigned().exists())

    def test_task_skips_in_read_only_mode(self):
        upload = self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan", run=False)
        set_read_only_mode(enabled=True)
        self.addCleanup(set_read_only_mode, enabled=False)
        self.assertIsNone(tasks().run_smart_upload(upload.id))
        upload.refresh_from_db()
        self.assertEqual("queued", upload.status)
        self.assertFalse(self.unassigned().exists())


class SmartUploadPurgeTest(PinnedRulesListenerMixin, SmartUploadWorld, DojoTestCase):

    """Owner decision 2026-11-29: unassigned findings are kept 30 days, then purged nightly."""

    @classmethod
    def setUpTestData(cls):
        cls.build_smart()

    def aged(self, rows, age):
        models().UnassignedFinding.objects.filter(id__in=[r.id for r in rows]).update(created=timezone.now() - age)

    def test_purge_removes_rows_older_than_30_days_only(self):
        self.run_upload(TENABLE_CSV, "tenable.csv", "Tenable Scan")
        old, recent, fresh, fresher = list(self.unassigned().order_by("id"))
        self.aged([old], timedelta(days=30, minutes=1))
        self.aged([recent], timedelta(days=29, hours=23, minutes=59))
        self.aged([fresh], timedelta(days=1))
        self.assertEqual(1, tasks().purge_unassigned_findings())
        self.assertEqual({recent.id, fresh.id, fresher.id}, set(self.unassigned().values_list("id", flat=True)))
        self.assertEqual(0, tasks().purge_unassigned_findings())  # idempotent

    def test_purge_works_in_bounded_batches(self):
        self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan")
        self.aged(list(self.unassigned()), timedelta(days=31))
        with patch.object(tasks(), "PURGE_BATCH", 5), CaptureQueriesContext(connection) as queries:
            self.assertEqual(13, tasks().purge_unassigned_findings())
        deletes = [q["sql"] for q in queries.captured_queries
                   if q["sql"].startswith('DELETE FROM "pro_ingest_unassignedfinding"')]
        self.assertEqual(3, len(deletes))
        self.assertFalse(self.unassigned().exists())

    def test_purge_removes_finished_uploads_without_rows(self):
        upload = self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan")
        self.aged(list(self.unassigned()), timedelta(days=31))
        models().SmartUpload.objects.filter(pk=upload.pk).update(created=timezone.now() - timedelta(days=31))
        keep = self.run_upload(TENABLE_CSV, "tenable.csv", "Tenable Scan")
        tasks().purge_unassigned_findings()
        self.assertEqual([keep.id], list(models().SmartUpload.objects.values_list("id", flat=True)))

    def test_purge_skips_in_read_only_mode(self):
        self.run_upload(NMAP_MULTIPLE, "nmap.xml", "Nmap Scan")
        self.aged(list(self.unassigned()), timedelta(days=31))
        set_read_only_mode(enabled=True)
        self.addCleanup(set_read_only_mode, enabled=False)
        self.assertIsNone(tasks().purge_unassigned_findings())
        self.assertEqual(13, self.unassigned().count())
        # ProTask's own record (OSS DojoAsyncTask also skips beat tasks, silently)
        self.assertTrue(DiagnosticEvent.objects.filter(operation=tasks().purge_unassigned_findings.name,
                                                       status="skipped").exists())

    def test_purge_is_scheduled_nightly_in_the_pro_block(self):
        entry = settings.CELERY_BEAT_SCHEDULE["pro-ingest-purge-unassigned"]
        self.assertEqual("dojo.pro.ingest.tasks.purge_unassigned_findings", entry["task"])
        self.assertEqual(entry["task"], tasks().purge_unassigned_findings.name)
        self.assertIsInstance(entry["schedule"], crontab)
        self.assertEqual((1, 1, 7), (len(entry["schedule"].hour), len(entry["schedule"].minute),
                                     len(entry["schedule"].day_of_week)))  # once a day, every day
        self.assertEqual(30, smart().UNASSIGNED_RETENTION_DAYS)


class SmartUploadViewsTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, SmartUploadWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_smart()

    def test_upload_page_queues_and_redirects(self):
        self.client.force_login(self.configurer)
        page = self.client.get(reverse("pro_smart_upload"))
        self.assertContains(page, "Smart Upload for Infrastructure Scans")
        self.assertContains(page, "Tenable Scan - CSV, XML, or .nessus")
        calls = []
        with patch("dojo.pro.ingest.smart_upload.dojo_dispatch_task",
                   side_effect=lambda *args, **kwargs: calls.append((args, kwargs))), \
                self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("pro_smart_upload"), {
                "file": upload_file(TENABLE_CSV, "tenable.csv"), "scan_type": "Tenable Scan",
                "minimum_severity": "Info", "tags": "edge, dmz", "active": "on", "verified": "on",
                "version": "1.2"}, follow=True)
        self.assertEqual(200, response.status_code)
        self.assertIn("Smart Import Started: New unassigned findings are being imported.",
                      [str(m) for m in response.context["messages"]])
        upload = models().SmartUpload.objects.get()
        self.assertEqual(("Tenable Scan", "tenable.csv", self.configurer), (upload.scan_type, upload.file_name,
                                                                            upload.uploaded_by))
        self.assertEqual((["edge", "dmz"], "1.2", True, False), (upload.options["tags"], upload.options["version"],
                                                                 upload.options["active"],
                                                                 upload.options["close_old_findings"]))
        self.assertEqual(1, len(calls))

    def test_list_shows_rows_and_scoped_asset_choices(self):
        self.run_upload(TENABLE_CSV, "tenable.csv", "Tenable Scan", user=self.configurer)
        self.client.force_login(self.configurer)
        response = self.client.get(reverse("pro_unassigned_findings"))
        self.assertEqual(4, len(response.context["page"].object_list))
        self.assertContains(response, "10.2.1.1")
        self.assertContains(response, "tenable.csv")
        self.assertContains(response, self.asset_a.name)  # importable: offered in Assign to Existing Asset
        self.assertNotContains(response, self.asset_b.name)  # hidden: never named
        filtered = self.client.get(reverse("pro_unassigned_findings"), {"host": "10.2.1.1"})
        self.assertEqual({"10.2.1.1"}, {row.host for row in filtered.context["page"].object_list})
        empty = self.client.get(reverse("pro_unassigned_findings"), {"scan_type": "Nmap Scan"})
        self.assertContains(empty, "No unassigned findings.")

    def test_assign_and_disregard_through_the_page(self):
        self.run_upload(TENABLE_CSV, "tenable.csv", "Tenable Scan", user=self.configurer)
        self.client.force_login(self.configurer)
        first = list(self.unassigned(host="10.1.1.1").values_list("id", flat=True))
        response = self.client.post(reverse("pro_unassigned_findings_assign"),
                                    {"ids": first, "mode": "existing", "product": self.asset_a.id}, follow=True)
        self.assertEqual(200, response.status_code)
        self.assertEqual(2, smart_findings(self.asset_a).count())
        rest = list(self.unassigned().values_list("id", flat=True))
        # Disregarding needs the delete permission as well
        assert_denied(self, self.client.post(reverse("pro_unassigned_findings_disregard"), {"ids": rest}))
        self.assertEqual(2, self.unassigned().count())
        self.configurer = grant(self.configurer, "delete_unassignedfinding")
        self.client.force_login(self.configurer)
        self.client.post(reverse("pro_unassigned_findings_disregard"), {"ids": rest})
        self.assertFalse(self.unassigned().exists())

    def test_get_only_on_post_routes(self):
        self.client.force_login(self.admin)
        self.assertEqual(405, self.client.get(reverse("pro_unassigned_findings_assign")).status_code)
        self.assertEqual(405, self.client.get(reverse("pro_unassigned_findings_disregard")).status_code)

    def test_nav_items_follow_the_view_permissions(self):
        shell = import_module("dojo.pro.shell.services")

        def leaves(user):
            return {node["key"]: node for _s, node in shell.iter_leaves(shell.build_nav(user=user))}

        admin = leaves(self.admin)
        self.assertEqual(reverse("pro_smart_upload"), admin["import.smart_upload"]["href"])
        self.assertFalse(admin["import.smart_upload"]["locked"])
        self.assertEqual(reverse("pro_unassigned_findings"), admin["import.unassigned"]["href"])
        keys = list(admin)
        self.assertEqual(keys.index("import.smart_upload") + 1, keys.index("import.unassigned"))
        self.assertNotIn("import.smart_upload", leaves(self.reader))
        self.assertNotIn("import.unassigned", leaves(self.reader))
        only_view = grant(Dojo_User.objects.create(username="su-viewer"), "view_unassignedfinding")
        self.assertEqual(({"import.unassigned"}), {"import.unassigned", "import.smart_upload"} & set(leaves(only_view)))


@override_settings(PRO_RBAC_ENABLED=True)
class SmartUploadRbacTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    """With RBAC on: the pages need the Django permissions, assigning needs the import role on the target asset."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world("surbac")
        Development_Environment.objects.get_or_create(name="Development")
        for user in (cls.direct["Reader"], cls.direct["Writer"], cls.direct["API_Importer"], cls.direct["Maintainer"],
                     cls.pt_writer, cls.global_group_maintainer):
            grant(user, "view_unassignedfinding", "change_unassignedfinding", "add_smartupload")

    def upload_as(self, user, data=TENABLE_CSV):
        with patch("dojo.pro.ingest.smart_upload.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            upload = smart().start_smart_upload(user=user, scan_file=upload_file(data, "t.csv"),
                                                scan_type="Tenable Scan", options={})
        task, upload_id = dispatch.call_args.args
        with self.captureOnCommitCallbacks(execute=True):
            task(upload_id)
        return list(models().UnassignedFinding.objects.filter(upload=upload).values_list("id", flat=True))

    def setUp(self):
        super().setUp()
        self.ids = self.upload_as(self.direct["Writer"])  # the Writer's own rows

    def test_rbac_pages_need_the_configuration_permission(self):
        for user in (self.outsider, self.direct["Owner"]):  # an asset Owner holds no configuration permission
            self.client.force_login(user)
            assert_denied(self, self.client.get(reverse("pro_unassigned_findings")))
            assert_denied(self, self.client.get(reverse("pro_smart_upload")))
        self.client.force_login(self.direct["Reader"])
        response = self.client.get(reverse("pro_unassigned_findings"))
        self.assertEqual(200, response.status_code)
        self.assertNotContains(response, self.b1.name)
        self.assertEqual([], list(response.context["page"].object_list))  # the Writer's rows are not the Reader's

    def test_rbac_assign_needs_the_import_role_on_the_target(self):
        with self.assertRaises(smart().SmartUploadError) as raised:  # another user's rows: as if missing
            smart().assign(self.ids, user=self.direct["Reader"], product=self.a1.id)
        self.assertNotIsInstance(raised.exception, smart().AssignDeniedError)
        reader_ids = self.upload_as(self.direct["Reader"], tenable_rows("10.1.1.1"))
        with self.assertRaises(smart().AssignDeniedError):
            smart().assign(reader_ids, user=self.direct["Reader"], product=self.a1.id)
        with self.assertRaises(smart().AssignDeniedError):
            smart().assign(self.ids, user=self.direct["Writer"], product=self.b1.id)
        self.assertEqual(0, smart_findings(self.a1).count() + smart_findings(self.b1).count())
        with self.captureOnCommitCallbacks(execute=True):
            result = smart().assign(self.ids, user=self.direct["Writer"], product=self.a1.id)
        self.assertEqual(4, result.assigned)
        self.assertEqual(4, smart_findings(self.a1).count())

    def test_rbac_new_asset_needs_add_product_on_the_organization(self):
        """An organization Writer may import into its assets but not add one, so it cannot assign to a new asset."""
        ids = self.upload_as(self.pt_writer)
        with self.assertRaises(smart().AssignDeniedError):
            smart().assign(ids, user=self.pt_writer, new_asset_name="Rbac New", organization=self.pt1.id)
        self.assertFalse(Product.objects.filter(name="Rbac New").exists())
        maintainer = self.global_group_maintainer
        ids = self.upload_as(maintainer)
        with self.captureOnCommitCallbacks(execute=True):
            result = smart().assign(ids, user=maintainer, new_asset_name="Rbac New", organization=self.pt1.id)
        self.assertEqual((4, self.pt1), (smart_findings(result.product).count(), result.product.prod_type))

    def test_rbac_writer_and_api_importer_cannot_bind_hosts(self):
        """B1: a host rule needs Product_Edit on the asset (Maintainer and up) and pro_ingest.add_hostassignment."""
        for name in ("Writer", "API_Importer"):
            user = grant(self.direct[name], "add_hostassignment")
            ids = self.ids if name == "Writer" else self.upload_as(user)
            with self.captureOnCommitCallbacks(execute=True):
                result = smart().assign(ids, user=user, product=self.a1.id)
            self.assertEqual((4, 0, 2), (result.assigned, result.rules_created, result.rules_refused), name)
        self.assertFalse(models().HostAssignment.objects.exists())
        maintainer = grant(self.direct["Maintainer"], "add_hostassignment")
        ids = self.upload_as(maintainer)
        with self.captureOnCommitCallbacks(execute=True):
            result = smart().assign(ids, user=maintainer, product=self.a1.id)
        self.assertEqual((2, 0), (result.rules_created, result.rules_refused))
        self.assertEqual({"10.1.1.1", "10.2.1.1"},
                         set(models().HostAssignment.objects.filter(product=self.a1).values_list("host", flat=True)))

    def test_rbac_route_rechecks_the_uploader_role(self):
        models().HostAssignment.objects.create(host="10.1.1.1", product=self.b1, created_by=self.admin)
        models().HostAssignment.objects.create(host="10.2.1.1", product=self.a1, created_by=self.admin)
        models().UnassignedFinding.objects.all().delete()
        with patch("dojo.pro.ingest.smart_upload.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            smart().start_smart_upload(user=self.direct["Writer"], scan_file=upload_file(TENABLE_CSV, "t.csv"),
                                       scan_type="Tenable Scan", options={})
        task, upload_id = dispatch.call_args.args
        with self.captureOnCommitCallbacks(execute=True):
            task(upload_id)
        self.assertEqual(2, smart_findings(self.a1).count())
        self.assertEqual(0, smart_findings(self.b1).count())
        self.assertEqual({"10.1.1.1"}, set(models().UnassignedFinding.objects.values_list("host", flat=True)))


class SmartUploadHostRuleTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, SmartUploadWorld, DojoTestCase):

    """B1: host rules decide where other people's scans go, so creating one needs more than import permission."""

    @classmethod
    def setUpTestData(cls):
        cls.build_smart()

    def test_binding_needs_the_rule_permission_and_edit_on_the_asset(self):
        self.run_upload(tenable_rows("10.1.1.1"), "t.csv", "Tenable Scan", user=self.configurer)
        result = self.assign(self.asset_a, user=self.configurer)
        self.assertEqual((2, 0, 1), (result.assigned, result.rules_created, result.rules_refused))
        self.assertEqual(2, smart_findings(self.asset_a).count())  # imported once, no rule
        self.assertFalse(models().HostAssignment.objects.exists())
        configurer = grant(self.configurer, "add_hostassignment")
        self.run_upload(tenable_rows("10.1.1.1"), "t.csv", "Tenable Scan", user=configurer)
        result = self.assign(self.asset_a, user=configurer)
        self.assertEqual((1, 0), (result.rules_created, result.rules_refused))
        self.assertTrue(models().HostAssignment.objects.filter(host="10.1.1.1", product=self.asset_a).exists())

    def test_hostile_binding_never_captures_another_uploaders_scan(self):
        # Without the rule permission: the findings go into A once, the host stays unbound
        self.run_upload(tenable_rows("10.2.1.1"), "t.csv", "Tenable Scan", user=self.configurer)
        self.assign(self.asset_a, user=self.configurer)
        captured = smart_findings(self.asset_a).count()
        self.run_upload(tenable_rows("10.2.1.1"), "admin.csv", "Tenable Scan")  # the admin's later scan
        self.assertEqual(captured, smart_findings(self.asset_a).count())
        self.assertEqual(2, self.unassigned(upload__uploaded_by=self.admin).count())
        # With it, a host already bound to an asset the user cannot edit is not bound a second time
        models().HostAssignment.objects.create(host="10.1.1.1", product=self.asset_b, created_by=self.admin)
        configurer = grant(self.configurer, "add_hostassignment")
        self.run_upload(tenable_rows("10.1.1.1"), "t.csv", "Tenable Scan", user=configurer)
        result = self.assign(self.asset_a, user=configurer, upload__uploaded_by=configurer)
        self.assertEqual((0, 1), (result.rules_created, result.rules_refused))
        self.assertEqual([self.asset_b.id], list(models().HostAssignment.objects.filter(host="10.1.1.1").values_list(
            "product_id", flat=True)))
        before_a = smart_findings(self.asset_a).count()
        self.run_upload(tenable_rows("10.1.1.1"), "admin2.csv", "Tenable Scan")
        self.assertEqual(before_a, smart_findings(self.asset_a).count())
        self.assertEqual(2, smart_findings(self.asset_b).count())

    def test_rules_page_lists_and_removes_only_editable_rules(self):
        own = models().HostAssignment.objects.create(host="own.example.com", product=self.asset_a,
                                                      created_by=self.admin)
        other = models().HostAssignment.objects.create(host="other.example.com", product=self.asset_b,
                                                        created_by=self.admin)
        self.client.force_login(self.configurer)
        page = self.client.get(reverse("pro_host_assignments"))
        self.assertEqual(200, page.status_code)
        self.assertContains(page, "own.example.com")
        self.assertNotContains(page, "other.example.com")
        self.assertNotContains(page, self.asset_b.name)
        hidden = self.client.post(reverse("pro_host_assignment_remove", args=[other.id]), follow=True)
        missing = self.client.post(reverse("pro_host_assignment_remove", args=[987654]), follow=True)
        self.assertEqual([str(m) for m in hidden.context["messages"]], [str(m) for m in missing.context["messages"]])
        self.assertTrue(models().HostAssignment.objects.filter(pk=other.pk).exists())
        self.client.post(reverse("pro_host_assignment_remove", args=[own.id]))
        self.assertFalse(models().HostAssignment.objects.filter(pk=own.pk).exists())
        self.assertEqual(405, self.client.get(reverse("pro_host_assignment_remove", args=[other.id])).status_code)

    def test_rules_are_audited_and_read_only_in_admin(self):
        from django.contrib import admin as django_admin  # noqa: PLC0415 -- the admin site registry
        from django.test import RequestFactory  # noqa: PLC0415 -- a request for the admin's permission hooks

        rule = models().HostAssignment.objects.create(host="audit.example.com", product=self.asset_a,
                                                       created_by=self.admin)
        rule.delete()
        events = models().HostAssignment.pgh_event_model.objects.filter(host="audit.example.com")
        self.assertEqual({"insert", "delete"}, {e.pgh_label for e in events})
        model_admin = django_admin.site._registry[models().HostAssignment]
        request = RequestFactory().get("/")
        request.user = self.admin
        self.assertEqual((False, False, False), (model_admin.has_add_permission(request),
                                                 model_admin.has_change_permission(request),
                                                 model_admin.has_delete_permission(request)))


class SmartUploadScopeTest(SmartUploadWorld, DojoTestCase):

    """B2 and B3: unassigned rows belong to their uploader; superusers triage everyone's."""

    @classmethod
    def setUpTestData(cls):
        cls.build_smart()

    def test_rows_are_scoped_to_the_uploader(self):
        self.run_upload(NMAP_MULTIPLE, "admin.xml", "Nmap Scan")
        self.run_upload(tenable_rows("10.1.1.1"), "mine.csv", "Tenable Scan", user=self.configurer)
        admin_ids = list(self.unassigned(upload__uploaded_by=self.admin).values_list("id", flat=True))
        self.client.force_login(self.configurer)
        page = self.client.get(reverse("pro_unassigned_findings"))
        self.assertEqual({"10.1.1.1"}, {row.host for row in page.context["page"].object_list})
        self.assertEqual(["Tenable Scan"], page.context["scan_types"])
        self.assertNotContains(page, "admin.xml")
        with self.assertRaises(smart().SmartUploadError) as tampered:
            smart().assign(admin_ids, user=self.configurer, product=self.asset_a.id)
        with self.assertRaises(smart().SmartUploadError) as missing:
            smart().assign([987654], user=self.configurer, product=self.asset_a.id)
        self.assertEqual(str(missing.exception), str(tampered.exception))
        configurer = grant(self.configurer, "delete_unassignedfinding")
        self.assertEqual(0, smart().disregard(admin_ids, user=configurer))
        self.assertEqual(13, self.unassigned(upload__uploaded_by=self.admin).count())
        self.assertEqual(0, smart_findings(self.asset_a).count())
        self.client.force_login(self.admin)
        self.assertEqual(15, len(self.client.get(reverse("pro_unassigned_findings")).context["page"].object_list))

    def test_assign_needs_the_write_permission(self):
        viewer = grant(Dojo_User.objects.create(username="su-view-only"), "add_smartupload", "view_unassignedfinding")
        self.asset_a.authorized_users.add(viewer)
        self.run_upload(tenable_rows("10.1.1.1"), "t.csv", "Tenable Scan", user=viewer)
        ids = list(self.unassigned().values_list("id", flat=True))
        with self.assertRaises(smart().SmartUploadDeniedError):
            smart().assign(ids, user=viewer, product=self.asset_a.id)
        self.client.force_login(viewer)
        assert_denied(self, self.client.post(reverse("pro_unassigned_findings_assign"),
                                             {"ids": ids, "mode": "existing", "product": self.asset_a.id}))
        self.assertEqual(2, self.unassigned().count())

    def test_fingerprint_is_per_uploader(self):
        first = self.run_upload(tenable_rows("10.2.1.1"), "admin.csv", "Tenable Scan", close_old_findings=True)
        mine = self.run_upload(tenable_rows("10.2.1.1"), "mine.csv", "Tenable Scan", user=self.configurer)
        self.assertEqual({first.id: 2, mine.id: 2}, {upload.id: self.unassigned(upload=upload).count()
                                                     for upload in (first, mine)})
        row = self.unassigned(upload=first).first()
        self.assertTrue(row.upload.options["close_old_findings"])


class SmartUploadSplitTest(SmartUploadWorld, DojoTestCase):

    """B4: a copy for one host carries no other host's text; splitting cannot amplify without limit."""

    @classmethod
    def setUpTestData(cls):
        cls.build_smart()

    def test_split_copy_holds_only_its_own_host_text(self):
        models().HostAssignment.objects.create(host="a.example.com", product=self.asset_a, created_by=self.admin)
        report = nmap_xml(("10.0.0.1", "a.example.com", [22]), ("10.0.0.2", "b.example.com", [22]), banner=True)
        self.run_upload(report, "scan.xml", "Nmap Scan")
        imported = smart_findings(self.asset_a).get()
        self.assertIn("10.0.0.1", imported.description)
        for foreign in ("10.0.0.2", "b.example.com", "Banner-10.0.0.2"):
            self.assertNotIn(foreign, imported.description)
        stored = self.unassigned().get()
        self.assertEqual("b.example.com", stored.host)
        text = str(stored.payload["fields"])
        self.assertIn("Banner-10.0.0.2", text)
        for foreign in ("10.0.0.1", "a.example.com", "Banner-10.0.0.1"):
            self.assertNotIn(foreign, text)

    def test_unsplittable_multi_host_finding_stays_whole_and_unassigned(self):
        """Tenable appends every host's plugin output to one description: it is never copied to an asset."""
        rows = list(csv.reader(io.StringIO(tenable_rows("10.1.1.1").decode())))
        header, first = [*rows[0], "Plugin Output"], [*rows[1], "output-of-10.1.1.1"]
        second = list(first)  # the same plugin on another host: the parser merges it into the first finding
        second[header.index("IP Address")] = "10.9.9.9"
        second[header.index("Plugin Output")] = "secret-of-10.9.9.9"
        out = io.StringIO()
        csv.writer(out, lineterminator="\n").writerows([header, first, second])
        models().HostAssignment.objects.create(host="10.1.1.1", product=self.asset_a, created_by=self.admin)
        upload = self.run_upload(out.getvalue().encode(), "merged.csv", "Tenable Scan")
        self.assertFalse(Finding.objects.filter(description__contains="secret-of-10.9.9.9").exists())
        merged = self.unassigned(payload__fields__description__icontains="secret-of-10.9.9.9").get()
        self.assertEqual("", merged.host)
        self.assertEqual(1, DiagnosticEvent.objects.get(operation="smart_upload").detail["unsplit"])
        self.assertEqual("done", upload.status)

    def test_split_amplification_stops_at_the_finding_cap(self):
        report = nmap_xml(*[(f"10.8.0.{n}", None, [22]) for n in range(1, 31)])  # one merged finding, 30 hosts
        with patch.object(smart(), "MAX_UPLOAD_FINDINGS", 10):
            upload = self.run_upload(report, "wide.xml", "Nmap Scan")
        self.assertEqual("failed", upload.status)
        self.assertIn("more than 10 findings", upload.error)
        self.assertFalse(self.unassigned().exists())

    def test_payload_budget_stops_the_upload(self):
        report = nmap_xml(*[(f"10.7.0.{n}", None, [22]) for n in range(1, 31)])
        with patch.object(smart(), "MAX_UPLOAD_PAYLOAD_BYTES", 20_000):
            upload = self.run_upload(report, "wide.xml", "Nmap Scan")
        self.assertEqual("failed", upload.status)
        self.assertIn("too large", upload.error)
        self.assertFalse(self.unassigned().exists())


class SmartUploadHostNormalisationTest(SmartUploadWorld, DojoTestCase):

    """B5: one spelling per host."""

    @classmethod
    def setUpTestData(cls):
        cls.build_smart()

    def test_hosts_are_canonical(self):
        normalize = smart().normalize_host
        self.assertEqual("2001:db8::1", normalize("[2001:DB8:0:0::1]"))
        self.assertEqual("2001:db8::1", normalize("2001:db8:0000::1"))
        self.assertEqual("10.0.0.1", normalize("10.0.0.1"))
        self.assertEqual("web.example.com", normalize("WEB.Example.COM."))
        self.assertEqual("xn--bcher-kva.example", normalize("Bücher.Example"))
        self.assertEqual(normalize("xn--bcher-kva.example"), normalize("BÜCHER.example."))
        for bad in ("bad host", "a\x01b", "tab\there", "", "   "):
            self.assertEqual("", normalize(bad), repr(bad))
        location = smart()._location_host
        self.assertEqual("2001:db8::1", location({"type": "url", "data": {"url": "http://2001:db8::1/x"}}))
        self.assertEqual("2001:db8::1", location({"type": "url", "data": {"url": "https://[2001:db8::1]:8443/x"}}))
        self.assertEqual("xn--bcher-kva.example", location({"type": "url", "data": {"url": "//user@Bücher.example/"}}))

    def test_routing_matches_across_spellings(self):
        ingest = import_module("dojo.pro.ingest.services")
        parser = ingest.create_parser(label="Spelling CSV", file_type="CSV", records_path="", flags={}, user=self.admin,
                                      mappings=[
                                          {"defectdojo_field": "title", "query_path": "title", "scan_file_field": "title"},
                                          {"defectdojo_field": "severity", "query_path": "sev", "scan_file_field": "sev"},
                                          {"defectdojo_field": "description", "query_path": "title",
                                           "scan_file_field": "title"},
                                          {"defectdojo_field": "unsaved_endpoints", "query_path": "host",
                                           "scan_file_field": "host"},
                                      ])
        models().HostAssignment.objects.create(host="2001:db8::1", product=self.asset_a, created_by=self.admin)
        models().HostAssignment.objects.create(host="xn--bcher-kva.example", product=self.asset_b,
                                               created_by=self.admin)
        report = "title,sev,host\r\nSix,High,https://[2001:DB8:0::1]/\r\nIdn,Low,https://BÜCHER.example/\r\n".encode()
        upload = self.run_upload(report, "hosts.csv", parser.scan_type)
        self.assertEqual((2, 0), (upload.routed, upload.unassigned))
        self.assertEqual((1, 1), (smart_findings(self.asset_a).count(), smart_findings(self.asset_b).count()))


class SmartUploadLockTest(PinnedRulesListenerMixin, SmartUploadWorld, DojoTestCase):

    """B6: the asset row is locked before its Smart Upload engagement and test are found or made; assign locks rows."""

    @classmethod
    def setUpTestData(cls):
        cls.build_smart()

    @staticmethod
    def first(queries, *needles):
        for index, query in enumerate(queries):
            if all(needle in query["sql"] for needle in needles):
                return index
        return None

    def test_route_locks_the_asset_before_the_engagement_lookup(self):
        self.run_upload(tenable_rows("10.1.1.1"), "t.csv", "Tenable Scan")
        ids = list(self.unassigned().values_list("id", flat=True))
        with CaptureQueriesContext(connection) as queries, self.captureOnCommitCallbacks(execute=True):
            smart().assign(ids, user=self.admin, product=self.asset_a.id)
        lock = self.first(queries.captured_queries, 'FROM "dojo_product"', "FOR UPDATE")
        engagement = self.first(queries.captured_queries, 'FROM "dojo_engagement"')
        self.assertIsNotNone(lock)
        self.assertLess(lock, engagement)

    def test_assign_locks_the_rows_and_imports_once(self):
        self.run_upload(tenable_rows("10.1.1.1"), "t.csv", "Tenable Scan")
        ids = list(self.unassigned().values_list("id", flat=True))
        with CaptureQueriesContext(connection) as queries, self.captureOnCommitCallbacks(execute=True):
            smart().assign(ids, user=self.admin, product=self.asset_a.id)
        rows = self.first(queries.captured_queries, 'FROM "pro_ingest_unassignedfinding"', "FOR UPDATE")
        insert = self.first(queries.captured_queries, 'INSERT INTO "dojo_test"')
        self.assertIsNotNone(rows)
        self.assertLess(rows, insert)
        with self.assertRaises(smart().SmartUploadError):
            smart().assign(ids, user=self.admin, product=self.asset_a.id)
        self.assertEqual(0, smart().disregard(ids, user=self.admin))
        self.assertEqual(2, smart_findings(self.asset_a).count())


class SmartUploadInputTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, SmartUploadWorld, DojoTestCase):

    """Non-blocking review items: clean refusals for out-of-range ids and NUL, the get_tests guard, stale uploads."""

    @classmethod
    def setUpTestData(cls):
        cls.build_smart()

    def refused(self, call, expected=None):
        """``call`` must refuse with a SmartUploadError (or ``expected``); a database error is a failure, not a pass."""
        expected = expected or smart().SmartUploadError
        try:
            call()
        except expected:
            return
        except Exception as exc:
            self.fail(f"not a clean refusal: {exc!r}")
        self.fail("not refused")

    def answered(self, call):
        try:
            return call()
        except Exception as exc:
            self.fail(f"the page failed: {exc!r}")

    def test_out_of_range_ids_and_nul_are_refused_cleanly(self):
        self.run_upload(tenable_rows("10.1.1.1"), "t.csv", "Tenable Scan")
        ids = list(self.unassigned().values_list("id", flat=True))
        huge = str(2 ** 63)
        self.refused(lambda: smart().assign([huge], user=self.admin, product=self.asset_a.id))
        self.refused(lambda: smart().assign(ids, user=self.admin, product=huge), smart().AssignDeniedError)
        self.refused(lambda: smart().assign(ids, user=self.admin, new_asset_name="X", organization=huge),
                     smart().AssignDeniedError)
        self.refused(lambda: smart().assign(ids, user=self.admin, new_asset_name="nul\x00name",
                                            organization=self.prod_type.id))
        self.refused(lambda: smart().start_smart_upload(
            user=self.admin, scan_file=upload_file(NMAP_MULTIPLE, "n.xml"), scan_type="Nmap Scan",
            options={"version": "1\x00", "tags": ["a\x00"]}))
        self.client.force_login(self.admin)
        for params in ({"q": "\x00"}, {"host": "a\x00"}, {"scan_type": "\x00"}, {"page": huge}):
            response = self.answered(lambda params=params: self.client.get(reverse("pro_unassigned_findings"), params))
            self.assertEqual(200, response.status_code)
        response = self.answered(lambda: self.client.post(reverse("pro_unassigned_findings_assign"),
                                                          {"ids": [huge, "x"], "mode": "existing", "product": huge}))
        self.assertEqual(302, response.status_code)
        response = self.answered(lambda: self.client.post(reverse("pro_unassigned_findings_assign"), {
            "ids": ids, "mode": "new", "name": "a\x00", "organization": self.prod_type.id}))
        self.assertEqual(302, response.status_code)
        self.assertEqual(2, self.unassigned().count())
        self.assertEqual(2, Product.objects.count())

    def test_nul_in_parsed_values_is_removed(self):
        line = ('{"template-id":"t1","info":{"name":"Bad\\u0000name","severity":"high"},"type":"http",'
                '"host":"n.example.com","matched-at":"https://n.example.com/","matcher-name":"m"}\n')
        upload = self.run_upload(line.encode(), "n.jsonl", "Nuclei Scan")
        self.assertEqual("done", upload.status, upload.error)
        self.assertEqual("Badname", self.unassigned().get().title)

    def test_parser_with_get_tests_is_refused(self):
        with patch.object(NmapParser, "get_tests", create=True, new=lambda *_args: []), \
                self.assertRaises(smart().SmartUploadError):
            smart().start_smart_upload(user=self.admin, scan_file=upload_file(NMAP_MULTIPLE, "n.xml"),
                                       scan_type="Nmap Scan", options={})
        self.assertFalse(models().SmartUpload.objects.exists())

    def test_purge_fails_stale_uploads_and_deletes_their_files(self):
        stuck = self.run_upload(NMAP_MULTIPLE, "stuck.xml", "Nmap Scan", run=False)
        fresh = self.run_upload(NMAP_MULTIPLE, "fresh.xml", "Nmap Scan", run=False)
        models().SmartUpload.objects.filter(pk=stuck.pk).update(status="running",
                                                                created=timezone.now() - timedelta(hours=7))
        stored = stuck.scan_file.name
        tasks().purge_unassigned_findings()
        stuck.refresh_from_db()
        fresh.refresh_from_db()
        self.assertEqual("failed", stuck.status)
        self.assertFalse(default_storage.exists(stored))
        self.assertFalse(stuck.scan_file)
        self.assertEqual("queued", fresh.status)
        self.assertTrue(default_storage.exists(fresh.scan_file.name))


def wide_nmap_payload(count):
    """The payload of one Nmap open-port finding merged across ``count`` hosts (one "### Host" block per location)."""
    hosts = [f"h{n}.example.com" for n in range(count)]
    return {
        "fields": {"title": "Open port: 22/tcp", "severity": "Info",
                   "description": "".join(f"### Host\n\n**IP Address:** 10.{n // 65536}.{n // 256 % 256}.{n % 256}\n"
                                          f"**PTR:** {host}\n\n**Port/Protocol:** 22/tcp\n" for n, host in
                                          enumerate(hosts))},
        "tags": [], "vulnerability_ids": [], "cwes": [], "endpoints": [],
        "locations": [{"type": "url", "data": {"host": host, "port": 22, "protocol": "tcp"}} for host in hosts],
    }


class SmartUploadSplitCostTest(DojoTestCase):

    """Third review: splitting is linear in the locations, and budgets stop it before copies are built."""

    def counted_items(self):
        built = []
        real = smart().Item

        def counting(*args, **kwargs):
            built.append(1)
            return real(*args, **kwargs)

        return built, patch.object(smart(), "Item", side_effect=counting)

    def test_split_is_linear_in_the_number_of_hosts(self):
        payload = wide_nmap_payload(20_000)
        started = monotonic()
        items, unsplit, size = smart().split_by_host(payload, "Nmap Scan")
        elapsed = monotonic() - started
        self.assertEqual((20_000, False), (len(items), unsplit))
        self.assertEqual("h19999.example.com", items[-1].host)
        self.assertEqual(["h19999.example.com"], [loc["data"]["host"] for loc in items[-1].payload["locations"]])
        self.assertGreater(size, 0)
        self.assertLess(elapsed, 5.0)

    def test_finding_budget_aborts_before_copies_are_built(self):
        payload = wide_nmap_payload(1_000)
        built, spy = self.counted_items()
        with spy, patch.object(smart(), "MAX_UPLOAD_FINDINGS", 5), self.assertRaises(smart().SmartUploadError) as raised:
            smart().split_by_host(payload, "Nmap Scan", max_items=5)
        self.assertIn("more than 5 findings", str(raised.exception))
        self.assertLessEqual(len(built), 5)

    def test_payload_budget_aborts_while_copies_are_built(self):
        payload = wide_nmap_payload(1_000)
        one = smart().split_by_host(wide_nmap_payload(1), "Nmap Scan")[2]
        built, spy = self.counted_items()
        with spy, self.assertRaises(smart().SmartUploadError) as raised:
            smart().split_by_host(payload, "Nmap Scan", max_bytes=one * 3)
        self.assertIn("too large", str(raised.exception))
        self.assertLessEqual(len(built), 4)

    def test_parse_passes_the_remaining_budget(self):
        """The second finding of a file gets what the first left: 3 hosts after 3 items exceed a cap of 5."""
        report = nmap_xml(("10.6.0.1", None, [22, 80, 443]), ("10.6.0.2", None, [8080]), ("10.6.0.3", None, [8080]),
                          ("10.6.0.4", None, [8080]))
        upload = smart().SmartUpload(scan_type="Nmap Scan", file_name="b.xml", options={})
        upload.scan_file.save("budget.scan", ContentFile(report), save=False)
        self.addCleanup(upload.scan_file.delete, save=False)
        built, spy = self.counted_items()
        with spy, patch.object(smart(), "MAX_UPLOAD_FINDINGS", 5), self.assertRaises(smart().SmartUploadError):
            smart()._parse(upload, set(), {"unsplit": 0})
        self.assertLessEqual(len(built), 5)


class SmartUploadVisibilityTest(DojoTestCase):

    def test_a_user_without_a_primary_key_sees_no_rows(self):
        """Rows whose uploader was deleted (uploaded_by NULL) are nobody's but a superuser's."""
        user = Dojo_User.objects.create(username="su-gone")
        upload = models().SmartUpload.objects.create(uploaded_by=user, scan_type="Nmap Scan", file_name="g.xml")
        models().UnassignedFinding.objects.create(upload=upload, scan_type="Nmap Scan", host="g.example.com",
                                                  title="t", severity="Info", fingerprint="f" * 64)
        user.delete()
        self.assertEqual(0, smart().visible_unassigned(AnonymousUser()).count())
        self.assertEqual(0, smart().visible_unassigned(None).count())
