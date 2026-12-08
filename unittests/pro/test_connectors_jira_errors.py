"""
Jira push errors (connectors-import.md "Jira push errors", P9 9.5).

A failed push to Jira is recorded through the two `Pro:` lines in dojo/jira/helper.py (log_jira_alert and
log_jira_cannot_be_pushed_reason) into pro_connectors.JiraPushError, one row per target and error with an attempt
count, its message stripped of credentials and bounded; a later successful push (the OSS helper saves the
JIRA_Issue) clears the target's rows. The rows are counted per Jira instance on the Downstream Connectors Jira tile
(its Errors line, linking to Ticket Routing) and listed per Jira instance and project key on the errors page, only for
the findings, finding groups and engagements the viewer can see. Jira is faked at the HTTP transport (requests.Session.send), so the OSS helper and the jira client
run for real.
"""
import base64
import json
import re
from datetime import timedelta
from importlib import import_module
from unittest.mock import patch

import crum
import pghistory
import requests
from celery.schedules import crontab
from django.conf import settings
from django.contrib import admin as django_admin
from django.contrib.auth.models import Permission
from django.db import IntegrityError, connection, transaction
from django.db.models.signals import pre_save
from django.test import RequestFactory, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import resolve, reverse
from django.utils import timezone

from dojo.authorization.roles_permissions import Permissions
from dojo.jira import helper as jira_helper
from dojo.jira import services as jira_services
from dojo.jira.models import JIRA_Instance, JIRA_Issue, JIRA_Project
from dojo.models import (
    Alerts,
    Dojo_User,
    Engagement,
    Finding,
    Finding_Group,
    Product,
    Product_Type,
    System_Settings,
    Test,
    Test_Type,
)
from dojo.pro import hooks
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.rbac.models import Product_Member, Role, RolePermission
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld

JIRA_URL = "https://acme.example.com"
JIRA_USER = "bot@example.com"
JIRA_PASSWORD = "mock-jira-password-7f3a"  # a test placeholder, not a credential
BASIC = base64.b64encode(f"{JIRA_USER}:{JIRA_PASSWORD}".encode()).decode()
TOKEN_TEXT = "mock-abcdef1234567890"  # a test placeholder, not a credential
# Searched, not anchored: inside a request pghistory prefixes each write with "SELECT set_config(...);"
WRITE_SQL = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)", re.IGNORECASE)


def assert_denied(test, response):
    """OSS renders PermissionDenied with the 403 page and status 400/403 (dojo.views.custom_unauthorized_view)."""
    test.assertIn(response.status_code, (400, 403))


def push_error_model():
    # Looked up per test so that each test reports its own failure while the model does not exist yet
    from django.apps import apps  # noqa: PLC0415

    return apps.get_model("pro_connectors", "JiraPushError")


class FakeJiraTransport:

    """
    Answers every request the jira client sends with 401, echoing (as a misconfigured proxy might) the request's
    Authorization header, a token and the password in its body. Records each request it was sent.
    """

    def __init__(self):
        self.sent = []

    def __call__(self, request, **kwargs):
        # Patched in for requests.Session.send as a plain callable, so it is called without the session
        self.sent.append((request.method, request.url, request.headers.get("Authorization", "")))
        response = requests.Response()
        response.status_code = 401
        response.url = request.url
        response.request = request
        response.headers["Content-Type"] = "application/json"
        response._content = json.dumps({"errorMessages": [
            (f"Unauthorized; token={TOKEN_TEXT} rejected for {request.headers.get('Authorization', '')} "
             f"password {JIRA_PASSWORD}")]}).encode()
        return response


class JiraErrorsWorld:
    @classmethod
    def build_jira(cls):
        now = timezone.now()
        cls.admin = Dojo_User.objects.create(username="jerr-admin", is_superuser=True, is_staff=True)
        cls.reader = Dojo_User.objects.create(username="jerr-reader")
        cls.reader.user_permissions.add(Permission.objects.get(codename="view_jira_instance"))
        cls.page_only = Dojo_User.objects.create(username="jerr-page-only")
        cls.page_only.user_permissions.add(Permission.objects.get(codename="view_jira_instance"))
        cls.no_page = Dojo_User.objects.create(username="jerr-no-page")
        prod_type = Product_Type.objects.create(name="Jira Errors Org")
        cls.asset_a = Product.objects.create(name="Jira Errors A", prod_type=prod_type, description="a")
        cls.asset_b = Product.objects.create(name="Jira Errors B", prod_type=prod_type, description="b")
        cls.asset_a.authorized_users.add(cls.reader)
        test_type, _ = Test_Type.objects.get_or_create(name="Jira Errors Scan")
        cls.tests = {}
        for asset in (cls.asset_a, cls.asset_b):
            engagement = Engagement.objects.create(name=f"{asset.name} E", product=asset, target_start=now,
                                                   target_end=now)
            cls.tests[asset.pk] = Test.objects.create(engagement=engagement, test_type=test_type,
                                                      target_start=now, target_end=now)
        cls.instance = JIRA_Instance.objects.create(
            configuration_name="Acme Jira", url=JIRA_URL, username=JIRA_USER, password=JIRA_PASSWORD,
            default_issue_type="Bug", epic_name_id=10011, open_status_key=11, close_status_key=31,
            info_mapping_severity="Lowest", low_mapping_severity="Low", medium_mapping_severity="Medium",
            high_mapping_severity="High", critical_mapping_severity="Highest")
        cls.project_a = JIRA_Project.objects.create(jira_instance=cls.instance, project_key="SEC",
                                                    product=cls.asset_a, enabled=True)
        cls.project_b = JIRA_Project.objects.create(jira_instance=cls.instance, project_key="SEC",
                                                    product=cls.asset_b, enabled=True)

    @classmethod
    def finding(cls, asset, title, **extra):
        values = {"severity": "High", "active": True, "verified": True, "reporter": cls.admin}
        values.update(extra)
        return Finding.objects.create(title=title, test=cls.tests[asset.pk], **values)

    def enable_jira(self):
        System_Settings.objects.filter(pk=System_Settings.objects.get().pk).update(enable_jira=True)

    def push(self, finding, transport=None):
        with patch("requests.Session.send", transport or FakeJiraTransport()):
            return jira_helper.push_finding_to_jira(finding.id)

    def errors_url(self, key="SEC"):
        return reverse("pro_connectors_downstream_jira_errors", args=[self.instance.id, key])

    def row_ids(self, response):
        return [row.id for row in response.context["page"].object_list]


class JiraPushErrorRecordingTest(JiraErrorsWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_jira()

    def setUp(self):
        super().setUp()
        self.enable_jira()

    def test_failed_push_is_recorded_once(self):
        finding = self.finding(self.asset_a, "SQL injection")
        transport = FakeJiraTransport()
        first = self.push(finding, transport)
        second = self.push(finding, transport)
        self.assertFalse(first[0])
        self.assertFalse(second[0])
        # The jira client really ran: each push asked the (fake) server for its info and got 401
        self.assertEqual([("GET", f"{JIRA_URL}/rest/api/2/serverInfo")] * 2,
                         [(method, url) for method, url, _ in transport.sent])
        self.assertEqual(1, push_error_model().objects.count())
        row = push_error_model().objects.get()
        self.assertEqual(
            (finding.id, None, None, self.instance.id, self.project_a.id, "SEC", "create", "vendor", "401", 2),
            (row.finding_id, row.finding_group_id, row.engagement_id, row.jira_instance_id, row.jira_project_id,
             row.project_key, row.operation, row.error_type, row.code, row.attempts))
        self.assertTrue(row.user_message.startswith("The following jira instance could not be connected"),
                        row.user_message)
        self.assertNotIn("\n", row.user_message)
        self.assertLessEqual(len(row.user_message), 500)
        self.assertLessEqual(len(row.original_message), 4000)
        self.assertLessEqual(row.first_seen, row.timestamp)

    def test_cannot_be_pushed_reason_is_recorded_with_its_code(self):
        finding = self.finding(self.asset_a, "Inactive", active=False)
        can_push, message, code = jira_services.can_be_pushed(finding)
        self.assertEqual((False, "error_not_active_or_verified"), (can_push, code))
        # As the bulk edit view reports an ineligible finding, twice
        jira_services.log_cannot_be_pushed_reason(message, finding)
        jira_services.log_cannot_be_pushed_reason(message, finding)
        row = push_error_model().objects.get()
        self.assertEqual((finding.id, "dojo", "error_not_active_or_verified", "create", 2, "SEC", self.instance.id),
                         (row.finding_id, row.error_type, row.code, row.operation, row.attempts, row.project_key,
                          row.jira_instance_id))
        self.assertEqual(message, row.user_message)

    def test_secrets_are_never_stored(self):
        finding = self.finding(self.asset_a, "Leaky")
        self.push(finding)
        row = push_error_model().objects.get()
        stored = " ".join(str(value) for value in push_error_model().objects.values_list(
            "user_message", "original_message", "code", "project_key").get())
        for secret in (JIRA_PASSWORD, BASIC, TOKEN_TEXT):
            self.assertNotIn(secret, stored)
        self.assertIn("[redacted]", row.original_message)
        self.assertNotIn("headers =", row.original_message)

    def test_success_clears_the_error(self):
        first = self.finding(self.asset_a, "First")
        second = self.finding(self.asset_a, "Second")
        self.push(first)
        self.push(second)
        group = Finding_Group.objects.create(name="Group", test=self.tests[self.asset_a.pk], creator=self.admin)
        hooks.jira_push_failed("Failed to create jira issue with the following payload: {} - boom", group,
                               kind="push_failed")
        self.assertEqual(3, push_error_model().objects.count())
        # What the OSS helper saves after Jira created (or updated) the issue
        JIRA_Issue.objects.create(jira_project=self.project_a, jira_id="10001", jira_key="SEC-1", finding_id=first.id)
        self.assertEqual({second.id, None}, set(push_error_model().objects.values_list("finding_id", flat=True)))
        JIRA_Issue.objects.create(jira_project=self.project_a, jira_id="10002", jira_key="SEC-2",
                                  finding_group_id=group.id)
        self.assertEqual([second.id], list(push_error_model().objects.values_list("finding_id", flat=True)))

    def test_recording_failure_never_breaks_the_push(self):
        finding = self.finding(self.asset_a, "Fragile")
        with patch.object(hooks, "_jira_push_failed_handlers", []):
            alerts = Alerts.objects.count()
            baseline = self.push(finding)
            baseline_alerts = Alerts.objects.count() - alerts

        def refuse(sender, **kwargs):
            msg = "the error table is unavailable"
            raise RuntimeError(msg)

        pre_save.connect(refuse, sender=push_error_model(), dispatch_uid="test_jira_errors_refuse")
        self.addCleanup(pre_save.disconnect, sender=push_error_model(), dispatch_uid="test_jira_errors_refuse")
        alerts = Alerts.objects.count()
        try:
            result = self.push(finding)
        except RuntimeError as error:
            self.fail(f"the recording failure reached the OSS push: {error!r}")
        self.assertEqual(baseline, result)
        self.assertEqual(baseline_alerts, Alerts.objects.count() - alerts)
        self.assertFalse(push_error_model().objects.exists())
        # The caller's transaction is still usable
        self.assertTrue(Finding.objects.filter(id=finding.id).exists())

    def test_nothing_is_recorded_without_a_registered_handler(self):
        finding = self.finding(self.asset_a, "Unhandled")
        with patch.object(hooks, "_jira_push_failed_handlers", []):
            result = self.push(finding)
        self.assertFalse(result[0])
        self.assertFalse(push_error_model().objects.exists())
        self.push(finding)
        self.assertEqual(1, push_error_model().objects.count())

    def test_webhook_save_keeps_the_errors(self):
        finding = self.finding(self.asset_a, "Still failing")
        self.push(finding)
        # An inbound Jira webhook saves the JIRA_Issue (status sync, comments) without any outbound push
        for name in ("jira_web_hook", "web_hook"):
            with self.subTest(route=name), pghistory.context(url=reverse(name)):
                issue, _ = JIRA_Issue.objects.get_or_create(jira_project=self.project_a, jira_id="20001",
                                                            jira_key="SEC-20", finding_id=finding.id)
                issue.save()
        self.assertEqual(1, push_error_model().objects.filter(finding=finding).count())

    def test_reassignment_keeps_the_errors(self):
        old = self.finding(self.asset_a, "Old owner")
        new = self.finding(self.asset_a, "New owner")
        issue = JIRA_Issue.objects.create(jira_project=self.project_a, jira_id="20002", jira_key="SEC-21",
                                          finding_id=old.id)
        hooks.jira_push_failed("JiraError HTTP 400", new, kind="push_failed")
        jira_helper.reassign_jira_issue_to_finding(issue, new)
        self.assertEqual(1, push_error_model().objects.filter(finding=new).count())

    def test_rows_no_page_can_show_are_not_stored(self):
        prod_type = Product_Type.objects.get(name="Jira Errors Org")
        unconfigured = Product.objects.create(name="No Jira", prod_type=prod_type, description="c")
        engagement = Engagement.objects.create(name="E", product=unconfigured, target_start=timezone.now(),
                                               target_end=timezone.now())
        test = Test.objects.create(engagement=engagement, test_type=Test_Type.objects.get(name="Jira Errors Scan"),
                                   target_start=timezone.now(), target_end=timezone.now())
        finding = Finding.objects.create(title="No project", test=test, severity="High", reporter=self.admin)
        hooks.jira_push_failed("Object cannot be pushed to JIRA as there is no JIRA configuration", finding,
                               kind="push_failed")
        self.assertFalse(push_error_model().objects.exists())

    def test_a_concurrent_duplicate_is_merged_not_doubled(self):
        finding = self.finding(self.asset_a, "Raced")
        state = {"raced": False}

        def other_worker(execute, sql, params, many, context):
            # Another worker inserts the same error right after this worker's UPDATE found no row to bump, and
            # before this worker's INSERT (outside the INSERT's savepoint, as a committed row from elsewhere is)
            result = execute(sql, params, many, context)
            if not state["raced"] and 'UPDATE "pro_connectors_jirapusherror"' in sql:
                state["raced"] = True
                push_error_model().objects.create(
                    finding=finding, jira_instance=self.instance, jira_project=self.project_a, project_key="SEC",
                    operation="create", error_type="vendor", code="400", user_message="other worker")
            return result

        with connection.execute_wrapper(other_worker):
            hooks.jira_push_failed("JiraError HTTP 400 url: https://acme.example.com/rest/api/2/issue", finding,
                                   kind="push_failed")
        self.assertTrue(state["raced"])
        self.assertEqual(1, push_error_model().objects.count())
        row = push_error_model().objects.get()
        self.assertEqual((2, "JiraError HTTP 400 url: https://acme.example.com/rest/api/2/issue"),
                         (row.attempts, row.user_message))

    def test_duplicate_open_rows_are_refused_by_the_database(self):
        finding = self.finding(self.asset_a, "Unique")
        values = {"finding": finding, "jira_instance": self.instance, "project_key": "SEC", "operation": "create",
                  "error_type": "vendor", "code": "400"}
        push_error_model().objects.create(**values)
        with self.assertRaises(IntegrityError), transaction.atomic():
            push_error_model().objects.create(**values)

    def test_admin_lists_the_errors_read_only(self):
        model_admin = django_admin.site._registry.get(push_error_model())
        self.assertIsNotNone(model_admin)
        request = RequestFactory().get("/admin/")
        request.user = self.admin
        self.assertEqual((False, False, False), (model_admin.has_add_permission(request),
                                                 model_admin.has_change_permission(request),
                                                 model_admin.has_delete_permission(request)))

    def test_migration_merges_duplicates_and_drops_unreachable_rows(self):
        from django.apps import apps  # noqa: PLC0415

        model = push_error_model()
        migration = import_module("dojo.pro.connectors.migrations.0013_jira_push_error_unique")
        # Rows as they could exist before the constraint: drop it inside this test's transaction (rolled back after)
        constraint = next(c for c in model._meta.constraints if c.name == "pro_conn_jira_err_unique")
        with connection.schema_editor() as editor:
            editor.remove_constraint(model, constraint)
        first = self.finding(self.asset_a, "Duplicated")
        other = self.finding(self.asset_a, "Single")
        now = timezone.now()
        same = {"finding": first, "jira_instance": self.instance, "project_key": "SEC", "operation": "create",
                "error_type": "vendor", "code": "400"}
        oldest = model.objects.create(**same, attempts=2, user_message="oldest", first_seen=now - timedelta(days=3),
                                      timestamp=now - timedelta(days=2))
        newest = model.objects.create(**same, attempts=3, user_message="newest", first_seen=now - timedelta(days=1),
                                      timestamp=now)
        middle = model.objects.create(**same, attempts=1, user_message="middle", first_seen=now - timedelta(days=2),
                                      timestamp=now - timedelta(days=1))
        single = model.objects.create(finding=other, jira_instance=self.instance, project_key="SEC",
                                      operation="create", error_type="vendor", code="400", user_message="single")
        project_only = {"jira_instance": self.instance, "project_key": "SEC", "operation": "push",
                        "error_type": "vendor", "code": "503"}  # NULL targets count as equal
        model.objects.create(**project_only, user_message="p1", timestamp=now - timedelta(hours=1))
        p2 = model.objects.create(**project_only, user_message="p2", timestamp=now)
        model.objects.create(finding=other, jira_instance=None, project_key="SEC", operation="create",
                             error_type="vendor", code="401")
        model.objects.create(finding=other, jira_instance=self.instance, project_key="", operation="create",
                             error_type="vendor", code="402")
        migration.merge_duplicate_jira_push_errors(apps, None)
        self.assertEqual({newest.id, single.id, p2.id}, set(model.objects.values_list("id", flat=True)))
        newest.refresh_from_db()
        self.assertEqual((6, "newest", now - timedelta(days=3), now),
                         (newest.attempts, newest.user_message, newest.first_seen, newest.timestamp))
        self.assertEqual(2, model.objects.get(id=p2.id).attempts)
        self.assertFalse(model.objects.filter(id__in=[oldest.id, middle.id]).exists())

    def test_webhook_source_context_without_url_keeps_the_errors(self):
        finding = self.finding(self.asset_a, "Source only")
        hooks.jira_push_failed("JiraError HTTP 400", finding, kind="push_failed")
        # dojo/jira/views.py wraps webhook processing in pghistory.context(source="jira_webhook", ...)
        self.assertIsNone(crum.get_current_request())
        with pghistory.context(source="jira_webhook"):
            JIRA_Issue.objects.create(jira_project=self.project_a, jira_id="30001", jira_key="SEC-30",
                                      finding_id=finding.id)
        self.assertEqual(1, push_error_model().objects.filter(finding=finding).count())

    def test_prefixed_webhook_url_keeps_the_errors(self):
        finding = self.finding(self.asset_a, "Sub-path mount")
        hooks.jira_push_failed("JiraError HTTP 400", finding, kind="push_failed")
        # Mounted under /dojo: pghistory records request.path (with the prefix), which does not resolve
        request = RequestFactory(SCRIPT_NAME="/dojo").post(reverse("jira_web_hook"))
        self.assertEqual("/dojo" + reverse("jira_web_hook"), request.path)
        crum.set_current_request(request)
        self.addCleanup(crum.set_current_request, None)
        with pghistory.context(url=request.path):
            JIRA_Issue.objects.create(jira_project=self.project_a, jira_id="30002", jira_key="SEC-31",
                                      finding_id=finding.id)
        self.assertEqual(1, push_error_model().objects.filter(finding=finding).count())

    def test_outbound_save_in_another_context_clears(self):
        finding = self.finding(self.asset_a, "Pushed from the UI")
        hooks.jira_push_failed("JiraError HTTP 400", finding, kind="push_failed")
        with pghistory.context(source="ui", url=reverse("view_finding", args=[finding.id])):
            JIRA_Issue.objects.create(jira_project=self.project_a, jira_id="30003", jira_key="SEC-32",
                                      finding_id=finding.id)
        self.assertFalse(push_error_model().objects.filter(finding=finding).exists())


class SanitizeTest(DojoTestCase):

    """What the recorder keeps of a failure's text (jira_errors.sanitize)."""

    def sanitize(self, text, secrets=()):
        from dojo.pro.connectors import jira_errors  # noqa: PLC0415 -- the function under test

        return jira_errors.sanitize(text, secrets)

    def test_secrets_are_redacted_wherever_they_appear(self):
        cases = {
            "json token": ('{"token": "s3cr3t-json-value", "ok": 1}', "s3cr3t-json-value"),
            "json password": ('{"password":"pw-json-0001"}', "pw-json-0001"),
            "single-quoted api_key": ("{'api_key': 'ak-quoted-0002'}", "ak-quoted-0002"),
            "unquoted secret": ("client_secret=cs-plain-0003&x=1", "cs-plain-0003"),
            "apiKey camel json": ('{"apiKey": "camel-0004"}', "camel-0004"),
            "authorization header": ("Authorization: Bearer abc.def.ghi-0005", "abc.def.ghi-0005"),
            "authorization basic short": ("'Authorization': 'Basic Zm9vOmJhcg=='", "Zm9vOmJhcg=="),
            "proxy authorization": ("Proxy-Authorization: Negotiate prox-0006", "prox-0006"),
            "cookie": ("Cookie: atlassian.xsrf.token=xsrf-0007; other=1", "xsrf-0007"),
            "set-cookie": ("Set-Cookie: tenant.session.token=sess-0008; Path=/", "sess-0008"),
            "jsessionid anywhere": ("redirected to /login;JSESSIONID=jsess-0009 after", "jsess-0009"),
            "phpsessid": ("Location: /sso?PHPSESSID=php-0014", "php-0014"),
            "connect.sid": ("redirect carried connect.sid=s%3Asid-0013 back", "s%3Asid-0013"),
            "cookie quoted value": ('Cookie: session="secret-q-0015"', "secret-q-0015"),
            "set-cookie quoted value": ('Set-Cookie: atlassian.xsrf.token="xsrf-q-0016"; Path=/', "xsrf-q-0016"),
            "digest nonce": ('Authorization: Digest username="bot", nonce="nonce-0017", response="dead0018beef"',
                             "nonce-0017"),
            "digest response": ('Authorization: Digest username="bot", nonce="nonce-0017", response="dead0018beef"',
                                "dead0018beef"),
            "phpsessid quoted": ('body had PHPSESSID="php-q-0019" in it', "php-q-0019"),
            "connect.sid quoted": ("echoed connect.sid='sid-q-0020' back", "sid-q-0020"),
            "token userinfo": ("https://tok-0010@acme.example.com/rest", "tok-0010"),
            "user and password userinfo": ("https://bot:pw-0011@acme.example.com/rest", "pw-0011"),
        }
        for reason, (text, secret) in cases.items():
            with self.subTest(reason):
                clean = self.sanitize(text)
                self.assertNotIn(secret, clean)
                self.assertIn("[redacted]", clean)

    def test_userinfo_never_spans_quotes_or_angle_brackets(self):
        for text in ('["https://acme.example.com","bot@example.com"]',
                     "<https://acme.example.com><bot@example.com>",
                     "('https://acme.example.com', 'bot@example.com')"):
            with self.subTest(text):
                self.assertEqual(text, self.sanitize(text))

    @override_settings(ADDITIONAL_HEADERS={"X-Gateway-Key": "gw-header-value-0012"})
    def test_additional_headers_values_are_redacted_without_an_instance(self):
        clean = self.sanitize("proxy said: gw-header-value-0012 is not allowed")
        self.assertNotIn("gw-header-value-0012", clean)
        self.assertIn("[redacted]", clean)

    def test_nul_bytes_are_stripped_and_plain_text_is_kept(self):
        # Compared as repr: a raw NUL in a failure message would make the test runner's log look binary
        clean = self.sanitize("JiraError HTTP 400\x00 url: https://acme.example.com/rest/api/2/issue")
        self.assertEqual(repr("JiraError HTTP 400 url: https://acme.example.com/rest/api/2/issue"), repr(clean))


class JiraPushErrorPagesTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, JiraErrorsWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_jira()

    def setUp(self):
        super().setUp()
        self.enable_jira()

    def record(self, finding, message="Failed to create jira issue with the following payload: {} - JiraError "
                                      "HTTP 400 url: https://acme.example.com/rest/api/2/issue"):
        hooks.jira_push_failed(message, finding, kind="push_failed")

    def tile_errors(self, response):
        """The open push errors the viewer sees on the instance's Jira tile of the Downstream Connectors page."""
        tiles = [row for row in response.context["configured"] if row.entry.key == "jira"]
        self.assertEqual(1, len(tiles), "one Jira tile")
        lines = [line for line in tiles[0].lines if getattr(line, "key", "") == "errors"]
        self.assertEqual(1, len(lines), "no errors line on the Jira tile")
        return int(str(lines[0].text).split()[0])

    def test_errors_are_scoped_to_viewable_findings(self):
        visible = self.finding(self.asset_a, "Visible")
        hidden = self.finding(self.asset_b, "Hidden")
        self.record(visible)
        self.record(hidden)
        self.client.force_login(self.reader)
        response = self.client.get(self.errors_url())
        self.assertEqual(200, response.status_code)
        rows = push_error_model().objects
        self.assertEqual([rows.get(finding=visible).id], self.row_ids(response))
        self.assertNotContains(response, "Hidden")
        self.assertEqual(1, self.tile_errors(self.client.get(reverse("pro_connectors_downstream"))))
        self.client.force_login(self.admin)
        self.assertEqual(2, len(self.row_ids(self.client.get(self.errors_url()))))

    def test_connection_error_without_finding_is_visible(self):
        # A failure tied to the Jira project, not to any finding, finding group or engagement
        hooks.jira_push_failed("The following jira instance could not be connected: Acme Jira - JiraError HTTP 503",
                               self.project_a, kind="push_failed")
        row = push_error_model().objects.get()
        self.assertEqual((None, None, None, self.instance.id, "SEC", "503"),
                         (row.finding_id, row.finding_group_id, row.engagement_id, row.jira_instance_id,
                          row.project_key, row.code))
        # Visible to who may view the project's asset; a user who may open the page but sees no asset gets 404
        self.client.force_login(self.reader)
        self.assertEqual([row.id], self.row_ids(self.client.get(self.errors_url())))
        self.client.force_login(self.page_only)
        self.assertEqual(404, self.client.get(self.errors_url()).status_code)

    def test_other_assets_project_error_is_never_counted_or_listed(self):
        # Asset B's project shares the key SEC with asset A's: its project-level error is B's alone
        hooks.jira_push_failed("JiraError HTTP 503", self.project_b, kind="push_failed")
        visible = self.finding(self.asset_a, "Visible")
        self.record(visible)
        self.client.force_login(self.reader)
        self.assertEqual([push_error_model().objects.get(finding=visible).id],
                         self.row_ids(self.client.get(self.errors_url())))
        self.assertEqual(1, self.tile_errors(self.client.get(reverse("pro_connectors_downstream"))))
        self.client.force_login(self.admin)
        self.assertEqual(2, len(self.row_ids(self.client.get(self.errors_url()))))

    def test_tampered_or_unauthorized_key_is_404(self):
        JIRA_Project.objects.create(jira_instance=self.instance, project_key="OPS", product=self.asset_b, enabled=True)
        hooks.jira_push_failed("JiraError HTTP 503", JIRA_Project.objects.get(project_key="OPS"), kind="push_failed")
        self.client.force_login(self.reader)
        for key in ("OPS", "NOPE", "X" * 201):
            with self.subTest(key=key[:10]):
                self.assertEqual(404, self.client.get(self.errors_url(key)).status_code)
        self.assertEqual(200, self.client.get(self.errors_url()).status_code)
        self.client.force_login(self.admin)
        self.assertEqual(200, self.client.get(self.errors_url("OPS")).status_code)

    def test_project_row_without_its_project_is_superuser_only(self):
        hooks.jira_push_failed("JiraError HTTP 503", self.project_a, kind="push_failed")
        JIRA_Project.objects.filter(id=self.project_b.id).update(product=self.asset_a)  # the reader keeps a SEC project
        self.project_a.delete()
        row = push_error_model().objects.get()
        self.assertIsNone(row.jira_project_id)
        self.client.force_login(self.reader)
        self.assertEqual([], self.row_ids(self.client.get(self.errors_url())))
        self.client.force_login(self.admin)
        self.assertEqual([row.id], self.row_ids(self.client.get(self.errors_url())))

    def test_archived_targets_are_hidden(self):
        archived = self.finding(self.asset_a, "Archived")
        kept = self.finding(self.asset_a, "Kept")
        engagement = self.tests[self.asset_a.pk].engagement
        self.record(archived)
        self.record(kept)
        hooks.jira_push_failed("JiraError HTTP 400", engagement, kind="push_failed")
        rows = push_error_model().objects
        self.client.force_login(self.admin)
        Finding.objects.filter(id=archived.id).update(archived_at=timezone.now())
        self.assertEqual({rows.get(finding=kept).id, rows.get(engagement=engagement).id},
                         set(self.row_ids(self.client.get(self.errors_url()))))
        self.assertEqual(2, self.tile_errors(self.client.get(reverse("pro_connectors_downstream"))))
        # Archiving the engagement hides its own row and its findings' rows
        Engagement.objects.filter(id=engagement.id).update(archived_at=timezone.now())
        self.assertEqual([], self.row_ids(self.client.get(self.errors_url())))
        self.assertEqual(3, rows.count())

    def test_messages_are_escaped(self):
        self.record(self.finding(self.asset_a, "Hostile"), message="JiraError HTTP 400 <script>alert(1)</script>")
        self.client.force_login(self.reader)
        response = self.client.get(self.errors_url())
        self.assertNotContains(response, "<script>alert(1)</script>")
        self.assertContains(response, "&lt;script&gt;alert(1)&lt;/script&gt;")

    def test_downstream_nav_follows_the_jira_view_permission(self):
        def leaves(user):
            request = RequestFactory().get(self.errors_url())
            request.user, request.session, request.resolver_match = user, {}, resolve(self.errors_url())
            nav = shell_services.build_nav(request)
            nodes = [node for section in nav["sections"] for node in section["items"]]
            while any(node.get("children") for node in nodes):
                nodes = [child for node in nodes for child in (node.get("children") or [node])]
            return {node["key"]: node for node in nodes}

        self.assertFalse(self.reader.is_staff)
        reader_nav = leaves(self.reader)
        self.assertIn("downstream", reader_nav)  # a non-staff user holding dojo.view_jira_instance
        self.assertTrue(reader_nav["downstream"]["active"])
        self.assertNotIn("downstream", leaves(self.no_page))

    def test_total_errors_matches_the_table(self):
        for index in range(3):
            self.record(self.finding(self.asset_a, f"Visible {index}"))
        self.record(self.finding(self.asset_b, "Hidden"))
        hooks.jira_push_failed("JiraError HTTP 503", self.project_a, kind="push_failed")
        self.client.force_login(self.reader)
        table = self.client.get(self.errors_url())
        self.assertEqual(4, table.context["page"].paginator.count)
        downstream = self.client.get(reverse("pro_connectors_downstream"))
        self.assertEqual(4, self.tile_errors(downstream))
        # The tile links to Ticket Routing, whose Total Errors opens this page
        self.assertContains(downstream, f'href="{reverse("pro_connectors_downstream_jira_routing")}?instance={self.instance.id}"')

    def test_errors_page_filters_by_message_and_error_type(self):
        vendor = self.finding(self.asset_a, "Vendor")
        refused = self.finding(self.asset_a, "Refused", active=False)
        self.record(vendor)
        jira_services.log_cannot_be_pushed_reason("Findings must be active and verified", refused)
        self.client.force_login(self.reader)
        rows = push_error_model().objects
        self.assertEqual([rows.get(finding=refused).id],
                         self.row_ids(self.client.get(self.errors_url(), {"error_type": "dojo"})))
        self.assertEqual([rows.get(finding=vendor).id],
                         self.row_ids(self.client.get(self.errors_url(), {"q": "HTTP 400"})))
        self.assertEqual(2, len(self.row_ids(self.client.get(self.errors_url(), {"error_type": "nonsense"}))))

    def test_errors_page_requires_the_jira_view_permission(self):
        self.client.force_login(self.no_page)
        assert_denied(self, self.client.get(self.errors_url()))
        self.client.logout()
        response = self.client.get(self.errors_url())
        self.assertEqual(302, response.status_code)
        self.assertIn(reverse("login"), response["Location"])
        self.client.force_login(self.reader)
        self.assertEqual(405, self.client.post(self.errors_url()).status_code)

    def test_errors_page_keeps_downstream_current_in_the_rail(self):
        request = RequestFactory().get(self.errors_url())
        request.user, request.session, request.resolver_match = self.admin, {}, resolve(self.errors_url())
        nav = shell_services.build_nav(request)
        nodes = [node for section in nav["sections"] for node in section["items"]]
        while any(node.get("children") for node in nodes):
            nodes = [child for node in nodes for child in (node.get("children") or [node])]
        self.assertEqual(["downstream"], [node["key"] for node in nodes if node["active"]])

    def test_get_pages_have_no_writes(self):
        self.record(self.finding(self.asset_a, "Visible"))
        self.client.force_login(self.reader)
        for url in (self.errors_url(), reverse("pro_connectors_downstream")):
            with CaptureQueriesContext(connection) as queries:
                self.assertEqual(200, self.client.get(url).status_code, url)
            # The breadcrumbs OSS keeps in the session are the only write a page may cause
            writes = [query["sql"] for query in queries.captured_queries
                      if WRITE_SQL.search(query["sql"]) and "django_session" not in query["sql"]]
            self.assertEqual([], writes, url)

    def test_query_counts_do_not_grow_with_errors(self):
        self.record(self.finding(self.asset_a, "Seed"))
        self.client.force_login(self.reader)
        urls = (self.errors_url(), reverse("pro_connectors_downstream"))
        for url in urls:
            self.client.get(url)  # warm per-process caches
        before = {}
        for url in urls:
            with CaptureQueriesContext(connection) as queries:
                self.assertEqual(200, self.client.get(url).status_code)
            before[url] = len(queries)
        for index in range(8):
            self.record(self.finding(self.asset_a, f"More {index}"))
            self.record(self.finding(self.asset_b, f"Other {index}"))
        group = Finding_Group.objects.create(name="Group", test=self.tests[self.asset_a.pk], creator=self.admin)
        self.record(group)
        hooks.jira_push_failed("JiraError HTTP 503", self.project_a, kind="push_failed")
        for url in urls:
            with CaptureQueriesContext(connection) as queries:
                self.assertEqual(200, self.client.get(url).status_code)
            self.assertEqual(before[url], len(queries), [query["sql"] for query in queries.captured_queries])


@override_settings(PRO_RBAC_ENABLED=True)
class JiraPushErrorRbacTest(RbacShadowMixin, JiraErrorsWorld, RbacWorld, DojoTestCase):

    """With RBAC on, an asset Reader sees the errors of that asset's findings only."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world("jerrrbac")
        cls.build_jira()
        cls.viewer = cls.direct["Reader"]
        cls.viewer.user_permissions.add(Permission.objects.get(codename="view_jira_instance"))
        # Both world assets push to the same instance and project key, so only RBAC tells their errors apart
        for asset in (cls.a1, cls.b1):
            JIRA_Project.objects.create(jira_instance=cls.instance, project_key="SEC", product=asset, enabled=True)

    def test_rbac_reader_sees_only_the_errors_of_findings_it_can_view(self):
        visible = self.findings[self.a1.pk]
        hidden = self.findings[self.b1.pk]
        hooks.jira_push_failed("JiraError HTTP 400", visible, kind="push_failed")
        hooks.jira_push_failed("JiraError HTTP 400", hidden, kind="push_failed")
        self.client.force_login(self.viewer)
        response = self.client.get(self.errors_url())
        self.assertEqual(200, response.status_code)
        self.assertEqual([push_error_model().objects.get(finding=visible).id], self.row_ids(response))
        self.client.force_login(self.outsider)
        assert_denied(self, self.client.get(self.errors_url()))

    def test_engagement_rows_need_engagement_view_not_product_view(self):
        engagement = self.engagements[self.a1.pk]
        hooks.jira_push_failed("JiraError HTTP 400", engagement, kind="push_failed")
        row = push_error_model().objects.get(engagement=engagement)
        # A custom role granting Product_View on A1 but not Engagement_View
        asset_only = Role.objects.create(name="jerr Asset Viewer Only")
        RolePermission.objects.create(role=asset_only, permission=Permissions.Product_View)
        viewer = Dojo_User.objects.create(username="jerrrbac-asset-only")
        viewer.user_permissions.add(Permission.objects.get(codename="view_jira_instance"))
        Product_Member.objects.create(product=self.a1, user=viewer, role=asset_only)
        self.client.force_login(viewer)
        response = self.client.get(self.errors_url())
        self.assertEqual(200, response.status_code)  # the asset's Jira project is viewable
        self.assertEqual([], self.row_ids(response))
        self.client.force_login(self.viewer)  # the built-in Reader grants Engagement_View
        self.assertEqual([row.id], self.row_ids(self.client.get(self.errors_url())))


def connector_tasks():
    return import_module("dojo.pro.connectors.tasks")


class JiraPushErrorRetentionTest(PinnedRulesListenerMixin, JiraErrorsWorld, DojoTestCase):

    """
    Owner decision 2026-12-02: a Jira push error not seen for 30 days (its ``timestamp``, refreshed on every repeat)
    is purged by a nightly beat task, in bounded batches, idempotently, and never in read-only mode.
    """

    @classmethod
    def setUpTestData(cls):
        cls.build_jira()

    def setUp(self):
        super().setUp()
        self.enable_jira()

    def recorded(self, count):
        """``count`` rows recorded through the real hook, one per new finding, oldest id first."""
        for index in range(count):
            finding = self.finding(self.asset_a, f"Retention {index}")
            hooks.jira_push_failed(f"Failed to create jira issue {index} - JiraError HTTP 400", finding,
                                   kind="push_failed")
        rows = list(push_error_model().objects.order_by("id"))
        self.assertEqual(count, len(rows))
        return rows

    def last_seen(self, rows, age, *, first_seen_age=None):
        now = timezone.now()
        values = {"timestamp": now - age}
        if first_seen_age is not None:
            values["first_seen"] = now - first_seen_age
        push_error_model().objects.filter(id__in=[row.id for row in rows]).update(**values)

    def remaining(self):
        return set(push_error_model().objects.values_list("id", flat=True))

    @staticmethod
    def set_read_only_mode(*, enabled):
        system_settings = System_Settings.objects.get(no_cache=True)
        system_settings.read_only_mode = enabled
        system_settings.save()

    def test_purge_removes_rows_not_seen_for_30_days_only(self):
        old, edge, recent, repeated = self.recorded(4)
        self.last_seen([old], timedelta(days=30, minutes=1))
        self.last_seen([edge], timedelta(days=29, hours=23, minutes=59))
        self.last_seen([recent], timedelta(days=1))
        # First seen long ago but seen again yesterday: still failing, kept
        self.last_seen([repeated], timedelta(days=1), first_seen_age=timedelta(days=90))
        self.assertEqual(1, connector_tasks().purge_jira_push_errors())
        self.assertEqual({edge.id, recent.id, repeated.id}, self.remaining())
        self.assertEqual(0, connector_tasks().purge_jira_push_errors())  # idempotent
        self.assertEqual({edge.id, recent.id, repeated.id}, self.remaining())

    def test_a_repeat_keeps_a_row_from_the_purge(self):
        finding = self.finding(self.asset_a, "Repeats")
        hooks.jira_push_failed("Failed to create jira issue - JiraError HTTP 400", finding, kind="push_failed")
        row = push_error_model().objects.get()
        self.last_seen([row], timedelta(days=31), first_seen_age=timedelta(days=31))
        hooks.jira_push_failed("Failed to create jira issue - JiraError HTTP 400", finding, kind="push_failed")
        self.assertEqual(0, connector_tasks().purge_jira_push_errors())
        row.refresh_from_db()
        self.assertEqual(2, row.attempts)

    def test_purge_works_in_bounded_batches(self):
        rows = self.recorded(5)
        self.last_seen(rows, timedelta(days=31))
        table = push_error_model()._meta.db_table
        with patch.object(connector_tasks(), "JIRA_ERROR_PURGE_BATCH", 2), \
                CaptureQueriesContext(connection) as queries:
            self.assertEqual(5, connector_tasks().purge_jira_push_errors())
        deletes = [q["sql"] for q in queries.captured_queries if q["sql"].startswith(f'DELETE FROM "{table}"')]
        self.assertEqual(3, len(deletes), deletes)
        selects = [q["sql"] for q in queries.captured_queries
                   if q["sql"].startswith("SELECT") and f'"{table}"."timestamp" <' in q["sql"]]
        self.assertEqual(4, len(selects), selects)  # 2 + 2 + 1 rows, then the empty batch that ends the loop
        self.assertTrue(selects)
        self.assertTrue(all("LIMIT 2" in sql for sql in selects), selects)
        self.assertEqual(set(), self.remaining())

    def test_a_row_seen_again_between_select_and_delete_survives(self):
        refreshed, stale = self.recorded(2)
        self.last_seen([refreshed, stale], timedelta(days=31))
        table = push_error_model()._meta.db_table
        state = {"done": False}

        def repeat_before_delete(execute, sql, params, many, context):
            # Another worker records a repeat of ``refreshed`` after the batch was selected, before it is deleted
            if not state["done"] and sql.startswith(f'DELETE FROM "{table}"'):
                state["done"] = True
                push_error_model().objects.filter(id=refreshed.id).update(timestamp=timezone.now())
            return execute(sql, params, many, context)

        with connection.execute_wrapper(repeat_before_delete):
            self.assertEqual(1, connector_tasks().purge_jira_push_errors())
        self.assertTrue(state["done"])
        self.assertEqual({refreshed.id}, self.remaining())

    def test_purge_skips_in_read_only_mode(self):
        rows = self.recorded(2)
        self.last_seen(rows, timedelta(days=31))
        self.set_read_only_mode(enabled=True)
        self.addCleanup(self.set_read_only_mode, enabled=False)
        self.assertIsNone(connector_tasks().purge_jira_push_errors())
        self.assertEqual({row.id for row in rows}, self.remaining())
        self.assertTrue(DiagnosticEvent.objects.filter(
            operation=connector_tasks().purge_jira_push_errors.name, status="skipped").exists())

    def test_purge_is_scheduled_nightly_in_the_pro_block(self):
        from dojo.pro.read_only import ProTask  # noqa: PLC0415 -- the guard the task must use

        entry = settings.CELERY_BEAT_SCHEDULE["pro-connectors-purge-jira-errors"]
        task = connector_tasks().purge_jira_push_errors
        self.assertEqual("dojo.pro.connectors.tasks.purge_jira_push_errors", entry["task"])
        self.assertEqual(entry["task"], task.name)
        self.assertIsInstance(entry["schedule"], crontab)
        self.assertEqual(({0}, {3}), (entry["schedule"].minute, entry["schedule"].hour))
        self.assertIsInstance(task, ProTask)
