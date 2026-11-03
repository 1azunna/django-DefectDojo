"""
Tests for the Google Cloud connectors: Google Cloud SCC, Google Artifact Analysis and Google Cloud.

The API responses are doc-derived (hand-built from Google's public API references), not recorded; see
unittests/scans/pro/google/README.md. The service account key is an RSA key generated here. HTTP is faked only at
requests.Session.request, as a table of expected requests, so the token exchange runs for real.
"""
from __future__ import annotations

import functools
import json
import logging
from contextlib import contextmanager
from datetime import time, timedelta
from pathlib import Path
from unittest.mock import patch

import jwt
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.core.exceptions import ValidationError
from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding, Product
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import OperationStatus, OperationType, RecordKind, RecordState
from dojo.pro.connectors.fetchers.google import SccFetcher, validate_service_account_key
from dojo.pro.connectors.models import UpstreamRecord
from dojo.pro.connectors.registry import catalog, get_spec
from dojo.pro.connectors.ui.forms import SecretTextarea, UpstreamConnectorForm
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_connectors_upstream import SSRF_CHECK, ConnectorWorldMixin

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "scans" / "pro" / "google"
TOKEN_URI = "https://oauth2.googleapis.com/token"
FOREIGN_TOKEN_URI = "https://token.example.com/token"
ACCESS_TOKEN = "mock-google-access-token"
CLIENT_EMAIL = "mock-reader@example-admin.iam.gserviceaccount.com"
KEY_ID = "mock-key-id-0001"
SCC = "https://securitycenter.googleapis.com"
CA = "https://containeranalysis.googleapis.com"
CRM = "https://cloudresourcemanager.googleapis.com"
ORG = "organizations/000000000001"
SCC_LIST = f"{SCC}/v2/{ORG}/sources/-/locations/global/findings"
OCCURRENCES = f"{CA}/v1/projects/example-app/occurrences"
P_SHARED, P_APP, P_PAY = (f"//cloudresourcemanager.googleapis.com/projects/{n}"
                          for n in ("000000001001", "000000001002", "000000001004"))
BASE_FILTER = 'state="ACTIVE" AND mute!="MUTED"'
FINDING = f"{ORG}/sources/000000000002/locations/global/findings/"


@functools.cache
def private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def private_pem() -> str:
    return private_key().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()).decode()


def key_body() -> str:
    """A line from the middle of the PEM: what would show if any part of the key were logged."""
    return private_pem().splitlines()[5]


def service_account_key(**overrides) -> str:
    key = {"type": "service_account", "project_id": "example-admin", "private_key_id": KEY_ID,
           "private_key": private_pem(), "client_email": CLIENT_EMAIL, "client_id": "000000000000000000001",
           "auth_uri": "https://accounts.google.com/o/oauth2/auth", "token_uri": TOKEN_URI,
           "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs"}
    key.update(overrides)
    return json.dumps({k: v for k, v in key.items() if v is not None})


def load(name):
    with (FIXTURES_DIR / name).open(encoding="utf-8") as f:
        return json.load(f)


def json_response(data, status=200):
    response = requests.Response()
    response.status_code = status
    response.headers["Content-Type"] = "application/json; charset=UTF-8"
    response._content = json.dumps(data).encode("utf-8")
    return response


def _params(params) -> dict:
    return {k: [str(x) for x in v] if isinstance(v, (list, tuple)) else [str(v)] for k, v in (params or {}).items()}


class GoogleFake:

    """
    A table of expected requests, each answered once in order of match.

    Every request is checked for method, URL, query parameters, auth header, body and allow_redirects=False. The
    token request must carry no Authorization header and a jwt-bearer grant whose assertion verifies with the test
    key's public half; every API request must carry the access token. A request not in the table is appended to
    ``unexpected`` (and answered 599) rather than raising, because the runner swallows exceptions.
    """

    def __init__(self, expected):
        self.expected = list(expected)
        self.made = []
        self.unexpected = []
        self.assertions = []

    def _assertion_ok(self, data) -> bool:
        if not isinstance(data, dict) or set(data) != {"grant_type", "assertion"}:
            return False
        if data["grant_type"] != "urn:ietf:params:oauth:grant-type:jwt-bearer":
            return False
        try:
            claims = jwt.decode(data["assertion"], private_key().public_key(), algorithms=["RS256"],
                                audience=TOKEN_URI)
        except jwt.PyJWTError:
            return False
        self.assertions.append((jwt.get_unverified_header(data["assertion"]), claims, data["assertion"]))
        return True

    def __call__(self, session, method, url, **kwargs):
        headers = kwargs.get("headers") or {}
        call = {"method": method.upper(), "url": url, "params": _params(kwargs.get("params")),
                "auth": headers.get("Authorization"), "data": kwargs.get("data"), "json": kwargs.get("json"),
                "allow_redirects": kwargs.get("allow_redirects")}
        made = {i for i, _c in self.made}
        for idx, entry in enumerate(self.expected):
            if idx in made or (entry["method"], entry["url"], _params(entry.get("params"))) != (
                    call["method"], call["url"], call["params"]):
                continue
            if call["json"] is not None or call["allow_redirects"] is not False:
                continue
            if entry.get("token"):
                if call["auth"] is not None or not self._assertion_ok(call["data"]):
                    continue
            elif call["auth"] != f"Bearer {ACCESS_TOKEN}" or call["data"] is not None:
                continue
            self.made.append((idx, call))
            return json_response(entry["response"], entry.get("status", 200))
        self.unexpected.append(call)
        return json_response({"error": "unexpected request"}, 599)

    def assert_complete(self, test):
        test.assertEqual(self.unexpected, [])
        test.assertEqual(sorted(i for i, _c in self.made), list(range(len(self.expected))))


def token(response="token.json", status=200):
    return {"method": "POST", "url": TOKEN_URI, "token": True, "response": load(response), "status": status}


def get(url, params=None, response="crm_empty.json", status=200):
    return {"method": "GET", "url": url, "params": params,
            "response": load(response) if isinstance(response, str) else response, "status": status}


@contextmanager
def captured_logs():
    """Every log record of every logger, at DEBUG, formatted with its traceback."""
    records: list[str] = []

    class Collect(logging.Handler):
        def emit(self, record):
            records.append(self.format(record))

    handler = Collect(level=logging.DEBUG)
    handler.setFormatter(logging.Formatter("%(name)s %(message)s"))
    loggers = [logging.getLogger()] + [logger for logger in logging.Logger.manager.loggerDict.values()
                                       if isinstance(logger, logging.Logger)]
    levels = [(logger, logger.level, logger.disabled) for logger in loggers]
    for logger in loggers:
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        logger.disabled = False
    try:
        yield records
    finally:
        for logger, level, disabled in levels:
            logger.removeHandler(handler)
            logger.setLevel(level)
            logger.disabled = disabled


class GoogleConnectorsTest(ConnectorWorldMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        patcher = patch(SSRF_CHECK)
        patcher.start()
        self.addCleanup(patcher.stop)

    # helpers

    def make(self, key, *, label=None, minimum_severity="Info", **options):
        spec = get_spec(key)
        data = {"label": label or spec.display_name, "location": spec.location_default,
                "secret": service_account_key(), "minimum_severity": minimum_severity, "enabled": True,
                "sync_interval_hours": 24, "sync_time": time(0, 15), "discovery_interval_hours": 24,
                "discovery_time": time(0, 0), "auto_map": False, **options}
        return services.save_connector(spec, data, user=self.admin)

    def make_scc(self, **options):
        return self.make("google-scc", parent=ORG, **options)

    def run_operation(self, connector, operation, fake):
        with patch.object(requests.Session, "request", autospec=True, side_effect=fake):
            op = services.request_operation(connector, operation, user=self.admin)
            op = services.execute_operation(op.id)
        fake.assert_complete(self)
        return op

    def scc_listing(self, page1="scc_findings_page1.json", page2="scc_findings_page2.json", scc_filter=BASE_FILTER):
        params = {"filter": scc_filter, "pageSize": 1000}
        table = [token(), get(SCC_LIST, params, page1)]
        if page2 is not None:
            table.append(get(SCC_LIST, {**params, "pageToken": "mock-scc-page-2"}, page2))
        return table

    def org_walk(self):
        return [
            token(),
            get(f"{CRM}/v3/{ORG}", None, "crm_organization.json"),
            get(f"{CRM}/v3/folders", {"parent": ORG, "pageSize": 1000}, "crm_folders_org.json"),
            get(f"{CRM}/v3/projects", {"parent": ORG, "pageSize": 1000}, "crm_projects_org.json"),
            get(f"{CRM}/v3/folders", {"parent": "folders/000000000100", "pageSize": 1000},
                "crm_folders_engineering.json"),
            get(f"{CRM}/v3/projects", {"parent": "folders/000000000100", "pageSize": 1000},
                "crm_projects_engineering_page1.json"),
            get(f"{CRM}/v3/projects", {"parent": "folders/000000000100", "pageSize": 1000,
                                       "pageToken": "mock-crm-page-2"}, "crm_projects_engineering_page2.json"),
            get(f"{CRM}/v3/folders", {"parent": "folders/000000000110", "pageSize": 1000}),
            get(f"{CRM}/v3/projects", {"parent": "folders/000000000110", "pageSize": 1000},
                "crm_projects_payments.json"),
        ]

    def search(self, response="crm_projects_search.json"):
        return [token(), get(f"{CRM}/v3/projects:search", {"query": "state:ACTIVE", "pageSize": 500}, response)]

    def occurrences(self, page1="artifact_occurrences_page1.json", status=200):
        params = {"filter": 'kind="VULNERABILITY"', "pageSize": 1000}
        table = [token(), get(OCCURRENCES, params, page1, status)]
        if status == 200:
            table.append(get(OCCURRENCES, {**params, "pageToken": "mock-occ-page-2"}, "artifact_occurrences_page2.json"))
        return table

    def asset(self, name):
        return Product.objects.create(name=name, prod_type=self.prod_type, description=name)

    def map_new(self, connector, vendor_id, product):
        return services.map_record(connector.records.get(vendor_id=vendor_id), product=product)

    def add_project(self, connector, vendor_id, name, product, kind=RecordKind.PROJECT):
        record = UpstreamRecord.objects.create(connector=connector, vendor_id=vendor_id, vendor_name=name, kind=kind)
        return services.map_record(record, product=product)

    def unique_ids(self, product, *, active=True):
        return set(Finding.objects.filter(test__engagement__product=product, active=active)
                   .values_list("unique_id_from_tool", flat=True))

    # shared: key and authentication

    def test_key_validator_refuses_non_service_account_and_foreign_token_uri(self):
        refused = {
            "not JSON": "{not json",
            "a list": json.dumps([1]),
            "a user credential": service_account_key(type="authorized_user"),
            "no private key": service_account_key(private_key=None),
            "no client email": service_account_key(client_email=None),
            "no key id": service_account_key(private_key_id=None),
            "a foreign token URI": service_account_key(token_uri=FOREIGN_TOKEN_URI),
            "no token URI": service_account_key(token_uri=None),
            "a bad PEM": service_account_key(private_key="-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
            "an oversized key": service_account_key(padding="x" * 16384),
        }
        for case, value in refused.items():
            with self.subTest(case), self.assertRaises(ValidationError) as caught:
                validate_service_account_key(value)
            self.assertNotIn(key_body(), " ".join(caught.exception.messages))
        validate_service_account_key(service_account_key())

        # Through the form: a real key is longer than the default 900-character secret, and is accepted
        def form(secret):
            data = {"secret": secret, "location": SCC, "label": "SCC", "minimum_severity": "Info", "enabled": "on",
                    "parent": ORG, "asset_grouping": "project", "organization_placement": "default",
                    "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                    "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                    "sync_ampm": "AM"}
            return UpstreamConnectorForm(data, spec=get_spec("google-scc"), user=self.admin)

        self.assertGreater(len(service_account_key()), 900)
        valid = form(service_account_key())
        self.assertTrue(valid.is_valid(), valid.errors)
        foreign = form(service_account_key(token_uri=FOREIGN_TOKEN_URI))
        self.assertFalse(foreign.is_valid())
        self.assertIn("token_uri", " ".join(foreign.errors["secret"]))
        # The refused key is never echoed back into the textarea
        self.assertNotIn(key_body(), str(foreign["secret"]))
        self.assertNotIn(key_body(), json.dumps(foreign.errors))

    def test_assertion_is_signed_and_key_never_logged(self):
        connector = self.make("google-cloud", parent=ORG, auto_map=True, auto_map_organization=self.prod_type)
        # Eight API requests, one token request
        fake = GoogleFake(self.org_walk())
        with captured_logs() as logs:
            op = self.run_operation(connector, OperationType.DISCOVER, fake)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        # One token for the whole run, from an RS256 assertion that verifies with the key's public half
        self.assertEqual(len(fake.assertions), 1)
        header, claims, assertion = fake.assertions[0]
        self.assertEqual((header.get("alg"), header.get("kid")), ("RS256", KEY_ID))
        self.assertEqual(claims["iss"], CLIENT_EMAIL)
        self.assertEqual(claims["scope"], "https://www.googleapis.com/auth/cloud-platform")
        self.assertEqual(claims["aud"], TOKEN_URI)
        self.assertEqual(claims["exp"] - claims["iat"], 3600)

        # Refused key: the run fails with Google's reason, and nothing logs the key, the assertion or the token
        connector = self.make("google-cloud", label="Refused")
        refused = GoogleFake([token("token_invalid_grant.json", 400)])
        with captured_logs() as failure_logs:
            failed = self.run_operation(connector, OperationType.DISCOVER, refused)
        self.assertEqual(failed.status, OperationStatus.FAILED)
        self.assertEqual(failed.errors, ["Google refused the service account key."])
        self.assertTrue(any("Google refused the service account key." in line for line in failure_logs))
        refused_assertion = refused.assertions[0][2]
        for text in [*logs, *failure_logs, json.dumps(op.errors), json.dumps(failed.errors)]:
            for secret in (key_body(), ACCESS_TOKEN, assertion, refused_assertion):
                self.assertNotIn(secret, text)

    # Google Cloud SCC

    def test_scc_one_listing_is_partitioned_by_project(self):
        connector = self.make_scc()
        app, pay, outside = self.asset("example-app"), self.asset("example-payments"), self.asset("SCC outside")
        self.add_project(connector, P_APP, "example-app", app)
        self.add_project(connector, P_PAY, "example-payments", pay)
        self.add_project(connector, "outside-projects", "SCC (outside projects)", outside, kind=RecordKind.TENANT)

        # One token and one two-page listing serve all three records
        op = self.run_operation(connector, OperationType.SYNC, GoogleFake(self.scc_listing()))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.records_processed, 3)
        self.assertEqual(self.unique_ids(app), {FINDING + "mockfinding0001", FINDING + "mockfinding0003"})
        self.assertEqual(self.unique_ids(pay), {FINDING + "mockfinding0002"})
        self.assertEqual(self.unique_ids(outside), {FINDING + "mockfinding0004"})
        # The unmapped project's finding is imported nowhere
        self.assertFalse(Finding.objects.filter(unique_id_from_tool=FINDING + "mockfinding0005").exists())
        finding = Finding.objects.get(unique_id_from_tool=FINDING + "mockfinding0002")
        self.assertEqual((finding.title, finding.severity), ("OS_VULNERABILITY - Mock-Vm-1", "Critical"))

    def test_scc_outside_project_findings_get_tenant_record(self):
        connector = self.make_scc(label="Org SCC")
        op = self.run_operation(connector, OperationType.DISCOVER, GoogleFake(self.scc_listing()))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.summary["visible"], 4)
        records = {r.vendor_id: r for r in connector.records.all()}
        self.assertEqual(set(records), {P_APP, P_PAY, P_SHARED, "outside-projects"})
        tenant = records["outside-projects"]
        self.assertEqual((tenant.kind, tenant.vendor_name), (RecordKind.TENANT, "Org SCC (outside projects)"))
        self.assertEqual(tenant.attributes, {"SCOPE": "outside-projects", "ORGANIZATION": ORG})
        app = records[P_APP]
        self.assertEqual((app.kind, app.vendor_name, app.state), (RecordKind.PROJECT, "example-app", RecordState.NEW))
        self.assertEqual(app.attributes, {"PROJECT_RESOURCE": P_APP, "PROJECT_ID": "example-app",
                                          "FOLDER_NAMES": "Engineering", "ORGANIZATION": ORG, "SCOPE": "project"})
        self.assertEqual(records[P_PAY].attributes["FOLDER_NAMES"], "Payments,Engineering")

        # Mapped, the tenant record imports only the finding that has no project
        outside = self.asset("Org SCC outside")
        services.map_record(tenant, product=outside)
        op = self.run_operation(connector, OperationType.SYNC, GoogleFake(self.scc_listing()))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.unique_ids(outside), {FINDING + "mockfinding0004"})
        self.assertEqual(Finding.objects.filter(test__engagement__product=outside).get().title,
                         "MFA_NOT_ENFORCED - example.com")

    def test_scc_filter_excludes_inactive_and_muted(self):
        connector = self.make_scc(minimum_severity="High")
        ctx = services.fetch_context(connector, get_spec("google-scc"))
        expected = {
            "Critical": BASE_FILTER + ' AND (severity="CRITICAL")',
            "High": BASE_FILTER + ' AND (severity="CRITICAL" OR severity="HIGH")',
            "Medium": BASE_FILTER + ' AND (severity="CRITICAL" OR severity="HIGH" OR severity="MEDIUM")',
            "Low": BASE_FILTER + ' AND (severity="CRITICAL" OR severity="HIGH" OR severity="MEDIUM" OR '
                                 'severity="LOW")',
            "Info": BASE_FILTER,
        }
        for level, scc_filter in expected.items():
            with self.subTest(level):
                fetcher = SccFetcher(ctx.__class__(**{**ctx.__dict__, "minimum_severity": level}))
                self.assertEqual(fetcher.scc_filter(), scc_filter)

        app = self.asset("example-app")
        self.add_project(connector, P_APP, "example-app", app)
        page1 = load("scc_findings_page1.json")
        del page1["nextPageToken"]
        op = self.run_operation(connector, OperationType.SYNC,
                                GoogleFake(self.scc_listing(page1, None, expected["High"])))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.unique_ids(app), {FINDING + "mockfinding0001"})

        # Muted or deactivated in SCC, the finding drops out of the filtered listing and is mitigated
        op = self.run_operation(connector, OperationType.SYNC,
                                GoogleFake(self.scc_listing({"readTime": "2026-11-02T10:00:00Z"}, None,
                                                            expected["High"])))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.findings_closed, 1)
        finding = Finding.objects.get(unique_id_from_tool=FINDING + "mockfinding0001")
        self.assertFalse(finding.active)
        self.assertTrue(finding.is_mitigated)

    def test_scc_record_missing_only_after_14_days(self):
        connector = self.make_scc()
        self.run_operation(connector, OperationType.DISCOVER, GoogleFake(self.scc_listing()))
        record = self.map_new(connector, P_SHARED, self.asset("example-shared"))
        page2 = load("scc_findings_page2.json")
        page2["listFindingsResults"] = [r for r in page2["listFindingsResults"]
                                        if r["resource"]["gcpMetadata"].get("project") != P_SHARED]

        UpstreamRecord.objects.filter(pk=record.pk).update(last_seen=timezone.now() - timedelta(days=13))
        op = self.run_operation(connector, OperationType.DISCOVER,
                                GoogleFake(self.scc_listing(page2=page2)))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(UpstreamRecord.objects.get(pk=record.pk).state, RecordState.GOOD)

        UpstreamRecord.objects.filter(pk=record.pk).update(last_seen=timezone.now() - timedelta(days=15))
        self.run_operation(connector, OperationType.DISCOVER, GoogleFake(self.scc_listing(page2=page2)))
        self.assertEqual(UpstreamRecord.objects.get(pk=record.pk).state, RecordState.MISSING)
        self.assertTrue(Product.objects.filter(name="example-shared").exists())

    def test_scc_organization_placement_per_project_and_folder(self):
        by_folder = self.make_scc(label="By Folder", organization_placement="per_folder", auto_map=True,
                                  auto_map_organization=self.prod_type)
        op = self.run_operation(by_folder, OperationType.DISCOVER, GoogleFake(self.scc_listing()))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        placed = dict(Product.objects.filter(name__in=["example-app", "example-payments", "example-shared",
                                                        "By Folder (outside projects)"])
                      .values_list("name", "prod_type__name"))
        # The nearest folder; a project directly under the organization is its own; the tenant keeps the default
        self.assertEqual(placed, {"example-app": "Engineering", "example-payments": "Payments",
                                  "example-shared": "example-shared", "By Folder (outside projects)": "Pro PT"})

        Product.objects.filter(name__in=placed).delete()
        by_project = self.make_scc(label="By Project", organization_placement="per_project", auto_map=True,
                                   auto_map_organization=self.prod_type)
        self.run_operation(by_project, OperationType.DISCOVER, GoogleFake(self.scc_listing()))
        placed = dict(Product.objects.filter(name__in=["example-app", "example-payments", "example-shared"])
                      .values_list("name", "prod_type__name"))
        self.assertEqual(placed, {"example-app": "example-app", "example-payments": "example-payments",
                                  "example-shared": "example-shared"})

        Product.objects.filter(name__in=placed).delete()
        default = self.make_scc(label="Default", auto_map=True, auto_map_organization=self.prod_type)
        self.run_operation(default, OperationType.DISCOVER, GoogleFake(self.scc_listing()))
        self.assertEqual(Product.objects.get(name="example-app").prod_type, self.prod_type)

    # Google Artifact Analysis

    def artifact_connector(self, **options):
        connector = self.make("gcp-artifact-analysis", parent="projects/example-app", **options)
        op = self.run_operation(connector, OperationType.DISCOVER, GoogleFake(
            [token(), get(f"{CRM}/v3/projects/example-app", None, "crm_project_example_app.json")]))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        return connector

    def test_artifact_occurrences_import_through_oss_parser(self):
        connector = self.artifact_connector()
        record = connector.records.get()
        self.assertEqual((record.vendor_id, record.vendor_name, record.kind),
                         ("example-app", "example-app", RecordKind.PROJECT))
        self.assertEqual(record.attributes, {"PROJECT_ID": "example-app", "PROJECT_NUMBER": "000000001002",
                                             "PROJECT_NAME": "Example App"})
        app = self.asset("example-app")
        services.map_record(record, product=app)

        op = self.run_operation(connector, OperationType.SYNC, GoogleFake(self.occurrences()))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        findings = {f.vulnerability_ids[0]: f for f in Finding.objects.filter(test__engagement__product=app)}
        self.assertEqual(set(findings), {"CVE-2099-10001", "CVE-2099-10002", "CVE-2099-10004"})
        critical = findings["CVE-2099-10001"]
        # Grouped under effectiveSeverity (CRITICAL), not the base severity (HIGH)
        self.assertEqual(critical.severity, "Critical")
        self.assertEqual(critical.component_name,
                         "affectedCPEUri: cpe:/o:debian:debian_linux:12 affectedPackage: openssl")
        self.assertEqual(critical.component_version, "3.0.11-1")
        self.assertEqual(critical.cvssv3_score, 9.8)
        self.assertIn("resourceUri: https://us-docker.pkg.dev/example-app/images/api@sha256:", critical.description)
        self.assertEqual(critical.vulnerability_ids, ["CVE-2099-10001"])
        # No effectiveSeverity: the base severity groups it
        self.assertEqual((findings["CVE-2099-10002"].severity, findings["CVE-2099-10004"].severity), ("Medium", "Low"))

    def test_artifact_occurrence_without_package_issue_is_skipped(self):
        connector = self.artifact_connector()
        app = self.asset("example-app")
        services.map_record(connector.records.get(), product=app)

        op = self.run_operation(connector, OperationType.SYNC, GoogleFake(self.occurrences()))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.findings_new, 3)
        self.assertEqual(sorted(f.vulnerability_ids[0] for f in Finding.objects.filter(test__engagement__product=app)),
                         ["CVE-2099-10001", "CVE-2099-10002", "CVE-2099-10004"])

    def test_artifact_api_not_enabled_is_feature_disabled(self):
        connector = self.artifact_connector()
        app = self.asset("example-app")
        services.map_record(connector.records.get(), product=app)
        self.run_operation(connector, OperationType.SYNC, GoogleFake(self.occurrences()))
        active = Finding.objects.filter(test__engagement__product=app, active=True).count()
        self.assertEqual(active, 3)

        for error in ("error_service_disabled.json", "error_access_not_configured.json"):
            with self.subTest(error):
                op = self.run_operation(connector, OperationType.SYNC,
                                        GoogleFake(self.occurrences(error, status=403)))
                # The subtype is skipped with the reason; the run succeeds and closes nothing
                self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
                outcome = op.imports.get()
                self.assertFalse(outcome.succeeded)
                self.assertIn("The Container Analysis API is not enabled", outcome.skipped_reason)
                self.assertEqual(op.findings_closed, 0)
                self.assertEqual(Finding.objects.filter(test__engagement__product=app, active=True).count(), active)

        # Any other 403 fails the record and names the role
        op = self.run_operation(connector, OperationType.SYNC,
                                GoogleFake(self.occurrences("error_permission_denied.json", status=403)))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertIn("Container Analysis Occurrences Viewer (roles/containeranalysis.occurrences.viewer)",
                      op.errors[0])
        self.assertEqual(Finding.objects.filter(test__engagement__product=app, active=True).count(), active)

    # Google Cloud

    def test_google_cloud_walk_maps_folders_to_organizations(self):
        connector = self.make("google-cloud", parent=ORG, auto_map=True, auto_map_organization=self.prod_type)

        # The DELETE_REQUESTED folder is never walked; the Engineering projects take two pages
        op = self.run_operation(connector, OperationType.DISCOVER, GoogleFake(self.org_walk()))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.summary["visible"], 4)
        records = {r.vendor_id: r for r in connector.records.select_related("product__prod_type")}
        self.assertEqual(set(records), {f"projects/00000000100{n}" for n in (1, 2, 3, 4)})
        placed = {r.product.name: r.product.prod_type.name for r in records.values()}
        self.assertEqual(placed, {"example-shared": "example.com", "example-app": "Engineering",
                                  "example-tools": "Engineering", "example-payments": "Payments"})
        shared = records["projects/000000001001"]
        self.assertEqual((shared.kind, shared.vendor_name, shared.state), (RecordKind.ASSET, "example-shared",
                                                                          RecordState.GOOD))
        self.assertEqual(shared.attributes, {"PROJECT_ID": "example-shared", "PROJECT_NUMBER": "000000001001",
                                             "DISPLAY_NAME": "Shared Services", "PARENT": ORG, "FOLDER_NAME": "",
                                             "STATE": "ACTIVE", "LABELS": "env=prod,team=platform"})
        self.assertEqual(records["projects/000000001004"].attributes["FOLDER_NAME"], "Payments")

    def test_google_cloud_refuses_project_parent(self):
        data = {"secret": service_account_key(), "location": CRM, "label": "GC", "enabled": "on",
                "parent": "projects/example-app", "discovery_interval_hours": "24", "discovery_hour": "12",
                "discovery_minute": "0", "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12",
                "sync_minute": "15", "sync_ampm": "AM"}
        form = UpstreamConnectorForm(data, spec=get_spec("google-cloud"), user=self.admin)
        self.assertFalse(form.is_valid())
        self.assertEqual(form.errors["parent"], ["For a single project, use the Google Cloud SCC connector."])
        form = UpstreamConnectorForm({**data, "parent": ORG}, spec=get_spec("google-cloud"), user=self.admin)
        self.assertTrue(form.is_valid(), form.errors)

        # A stored project parent fails the run before any request, the token included
        connector = self.make("google-cloud", parent="projects/example-app")
        op = self.run_operation(connector, OperationType.DISCOVER, GoogleFake([]))
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, ["For a single project, use the Google Cloud SCC connector."])

    def test_unreadable_folder_fails_the_run(self):
        connector = self.make("google-cloud", parent=ORG, auto_map=True, auto_map_organization=self.prod_type)
        products = Product.objects.count()
        table = self.org_walk()[:4]
        table.append(get(f"{CRM}/v3/folders", {"parent": "folders/000000000100", "pageSize": 1000},
                         "error_permission_denied.json", 403))

        op = self.run_operation(connector, OperationType.DISCOVER, GoogleFake(table))

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(op.errors, [("Google denied access (403): the service account needs Browser (roles/browser) "
                                      "at this scope.")])
        # Complete or nothing: not even the projects already listed become records
        self.assertFalse(connector.records.exists())
        self.assertEqual(Product.objects.count(), products)

    def test_delete_requested_project_becomes_missing(self):
        connector = self.make("google-cloud", auto_map=True, auto_map_organization=self.prod_type)
        op = self.run_operation(connector, OperationType.DISCOVER, GoogleFake(self.search()))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        # Blank parent: a flat list, in the spec's default organization
        self.assertEqual(Product.objects.get(name="example-payments").prod_type.name, "Google Cloud")

        deleting = load("crm_projects_search.json")
        deleting["projects"][1]["state"] = "DELETE_REQUESTED"
        op = self.run_operation(connector, OperationType.SYNC, GoogleFake(self.search(deleting)))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        states = dict(connector.records.values_list("vendor_id", "state"))
        self.assertEqual(states, {"projects/000000001002": RecordState.GOOD,
                                  "projects/000000001004": RecordState.MISSING})
        self.assertTrue(Product.objects.filter(name="example-payments").exists())

        # Restored in Google Cloud, the record is GOOD again
        self.run_operation(connector, OperationType.SYNC, GoogleFake(self.search()))
        self.assertEqual(connector.records.get(vendor_id="projects/000000001004").state, RecordState.GOOD)

    def test_google_cloud_never_refreshes_metadata(self):
        connector = self.make("google-cloud", auto_map=True, auto_map_organization=self.prod_type)
        self.run_operation(connector, OperationType.DISCOVER, GoogleFake(self.search()))
        record = connector.records.select_related("product").get(vendor_id="projects/000000001002")
        product = record.product
        before = (product.name, product.prod_type_id, product.description, product.lifecycle_id)
        Product.objects.filter(name="example-payments").update(name="Payments (renamed in DefectDojo)")

        moved = load("crm_projects_search.json")
        moved["projects"][0].update({"displayName": "Example App v2", "parent": "folders/000000000110",
                                     "labels": {"env": "dev"}})
        op = self.run_operation(connector, OperationType.SYNC, GoogleFake(self.search(moved)))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        product.refresh_from_db()
        self.assertEqual((product.name, product.prod_type_id, product.description, product.lifecycle_id), before)
        self.assertFalse(product.tags.exists())
        self.assertTrue(Product.objects.filter(name="Payments (renamed in DefectDojo)").exists())
        record.refresh_from_db()
        self.assertEqual(record.state, RecordState.GOOD)
        # The record shows what Google reports; the asset does not follow
        self.assertEqual((record.attributes["DISPLAY_NAME"], record.attributes["LABELS"]), ("Example App v2", "env=dev"))

    def test_scc_and_google_cloud_share_the_asset_by_project_id(self):
        cloud = self.make("google-cloud", auto_map=True, auto_map_organization=self.prod_type)
        self.run_operation(cloud, OperationType.DISCOVER, GoogleFake(self.search()))
        scc = self.make_scc(auto_map=True, auto_map_organization=self.prod_type)
        op = self.run_operation(scc, OperationType.DISCOVER, GoogleFake(self.scc_listing()))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.summary["matched"], 2)
        for number, project_id in (("000000001002", "example-app"), ("000000001004", "example-payments")):
            with self.subTest(project_id):
                product = Product.objects.get(name=project_id)
                self.assertEqual(cloud.records.get(vendor_id=f"projects/{number}").product, product)
                self.assertEqual(scc.records.get(vendor_id=f"//cloudresourcemanager.googleapis.com/projects/{number}")
                                 .product, product)

    # pages

    def test_tiles_and_forms_show_the_service_account_key(self):
        self.client.force_login(self.admin)
        listing = self.client.get(reverse("pro_connectors_upstream"))
        self.assertEqual(listing.status_code, 200)
        entries = {s.key: s for s in catalog()}
        for key, ctype in (("google-scc", "findings"), ("gcp-artifact-analysis", "findings"),
                           ("google-cloud", "assets")):
            with self.subTest(key):
                self.assertTrue(entries[key].available)
                self.assertEqual(entries[key].connector_type, ctype)
                self.assertContains(listing, reverse("pro_connectors_upstream_new", kwargs={"key": key}))
                self.assertEqual(self.client.get(reverse("pro_connectors_upstream_new", kwargs={"key": key}))
                                 .status_code, 200)
                form = UpstreamConnectorForm(spec=get_spec(key), user=self.admin)
                self.assertEqual(form.fields["secret"].label, "Service Account Key")
                self.assertIsInstance(form.fields["secret"].widget, SecretTextarea)
        grouping = UpstreamConnectorForm(spec=get_spec("google-scc"), user=self.admin).fields["asset_grouping"]
        reason = "This edition has no parent assets; findings are grouped by project."
        self.assertEqual(grouping.widget.disabled_choices, {"resource_type": reason, "resource": reason})

        connector = self.make_scc()
        edit = self.client.get(reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id}))
        self.assertEqual(edit.status_code, 200)
        self.assertNotContains(edit, key_body())
