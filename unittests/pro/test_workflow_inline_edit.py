"""Inline Editing (pro_workflow): the finding page's config, the PATCH endpoint, OSS validation, concurrency and audit."""
import datetime
import json
import re
from unittest.mock import MagicMock, patch

from django.test import Client
from django.urls import reverse

from dojo.authorization import authorization
from dojo.models import SEVERITIES, Finding, FindingEvent
from dojo.pro.workflow import inline
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

CONFIG = re.compile(r'<script id="dd-inline-edit-config" type="application/json">(.*?)</script>', re.DOTALL)
REAL_USER_HAS_PERMISSION = authorization.user_has_permission


def view_only(user, obj, permission):
    """An OSS authorization answer for a user who may view the finding but not edit it."""
    return REAL_USER_HAS_PERMISSION(user, obj, permission) and permission not in {"edit", "add"}


class InlineEditTest(PinnedMfaClockMixin, ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.finding = cls.make_finding(cls.test_a, "Low", title="Inline target")
        cls.finding.tags = ["alpha"]
        cls.finding.save()
        cls.hidden = cls.make_finding(cls.test_b, "Low", title="Hidden from the reader")

    def client_for(self, user, **kwargs):
        client = Client(**kwargs)
        client.force_login(user)
        return client

    def page_config(self, client, finding=None):
        response = client.get(reverse("view_finding", args=((finding or self.finding).id,)))
        self.assertEqual(200, response.status_code)
        match = CONFIG.search(response.content.decode())
        return json.loads(match.group(1)) if match else None

    def patch(self, client, version, changes, finding=None, **extra):
        url = reverse("pro_finding_inline_edit", args=((finding or self.finding).id,))
        return client.patch(url, json.dumps({"version": version, "changes": changes}), content_type="application/json",
                            **extra)

    def test_finding_page_carries_the_editable_values_and_version_for_editors_only(self):
        reader = self.client_for(self.reader)
        config = self.page_config(reader)
        self.finding.refresh_from_db()
        self.assertEqual({
            "url": reverse("pro_finding_inline_edit", args=(self.finding.id,)),
            "version": inline.version_token(self.finding),
            "values": {"title": "Inline Target", "tags": ["alpha"], "severity": "Low",
                       "planned_remediation_date": None, "description": "d"},
            "severities": ["Critical", "High", "Medium", "Low", "Info"],
        }, config)
        with patch("dojo.authorization.authorization.user_has_permission", side_effect=view_only):
            self.assertIsNone(self.page_config(reader))

    def test_a_save_goes_through_the_oss_serializer_and_is_audited(self):
        reader = self.client_for(self.reader)
        config = self.page_config(reader)
        changes = {"title": "Renamed in place", "tags": ["alpha", "beta"], "severity": "Critical",
                   "planned_remediation_date": "2027-01-15", "description": "New description."}
        response = self.patch(reader, config["version"], changes)
        self.assertEqual(200, response.status_code, response.content)
        finding = Finding.objects.get(id=self.finding.id)
        self.assertEqual(("Renamed in Place", "Critical", "S0", datetime.date(2027, 1, 15), "New description."),
                         (finding.title, finding.severity, finding.numerical_severity,
                          finding.planned_remediation_date, finding.description))
        self.assertEqual(["alpha", "beta"], sorted(tag.name for tag in finding.tags.all()))
        self.assertEqual({"version": inline.version_token(finding), "values": inline.current_values(finding)},
                         response.json())
        self.assertTrue(finding.active)
        event = (FindingEvent.objects.filter(pgh_obj_id=finding.id, pgh_context__metadata__source="pro_inline_edit")
                 .select_related("pgh_context").get())
        self.assertEqual((self.reader.id, sorted(changes), "Renamed in Place", "Critical"),
                         (event.pgh_context.metadata["user"], event.pgh_context.metadata["fields"], event.title,
                          event.severity))

    def test_a_finding_changed_since_the_page_loaded_is_never_overwritten(self):
        reader = self.client_for(self.reader)
        stale = self.page_config(reader)["version"]
        admin = self.client_for(self.admin)
        self.assertEqual(200, self.patch(admin, self.page_config(admin)["version"], {"severity": "High"}).status_code)
        response = self.patch(reader, stale, {"title": "Reader's title"})
        self.assertEqual(409, response.status_code)
        body = response.json()
        current = Finding.objects.get(id=self.finding.id)
        self.assertEqual(("finding_changed", "pro-admin", inline.version_token(current)),
                         (body["code"], body["changed_by"], body["version"]))
        self.assertIsNotNone(body["changed_at"])
        self.assertEqual(("Inline Target", "High"), (current.title, current.severity))
        # Keep Editing: the version the user was shown saves.
        self.assertEqual(200, self.patch(reader, body["version"], {"title": "Reader's title"}).status_code)
        # A write that bypasses save() (no new `updated`) still makes the page's version stale.
        version = self.page_config(reader)["version"]
        Finding.objects.filter(id=self.finding.id).update(description="Changed by a bulk update.")
        self.assertEqual(409, self.patch(reader, version, {"title": "Again"}).status_code)
        self.assertEqual("Reader's Title", Finding.objects.get(id=self.finding.id).title)

    def test_only_the_inline_fields_are_accepted_and_oss_validation_applies(self):
        reader = self.client_for(self.reader)
        version = self.page_config(reader)["version"]
        cases = [
            ({"active": False}, {"errors": {"active": ["This field cannot be changed in place."]}}),
            ({"title": "x", "risk_accepted": True},
             {"errors": {"risk_accepted": ["This field cannot be changed in place."]}}),
            ({"title": ""}, {"errors": {"title": ["This field may not be blank."]}}),
            ({"description": ""}, {"errors": {"description": ["This field may not be blank."]}}),
            ({"severity": "Severe"},
             {"errors": {"severity": [f"Severity must be one of the following: {SEVERITIES}"]}}),
            ({}, {"error": "Send the page's version and at least one change."}),
        ]
        before = Finding.objects.filter(id=self.finding.id).values().get()
        for changes, expected in cases:
            with self.subTest(changes=changes):
                response = self.patch(reader, version, changes)
                self.assertEqual(400, response.status_code)
                self.assertEqual(expected, response.json())
        bad_date = self.patch(reader, version, {"planned_remediation_date": "15/01/2027"})
        self.assertEqual((400, ["planned_remediation_date"]), (bad_date.status_code, list(bad_date.json()["errors"])))
        self.assertEqual(before, Finding.objects.filter(id=self.finding.id).values().get())

    def test_oss_permission_checks_and_csrf(self):
        missing = self.patch(self.client_for(self.reader), "v", {"title": "x"}, finding=Finding(id=10**8))
        hidden = self.patch(self.client_for(self.reader), "v", {"title": "x"}, finding=self.hidden)
        self.assertEqual((404, 404), (missing.status_code, hidden.status_code))
        self.assertEqual(missing.json(), hidden.json())
        reader = self.client_for(self.reader)
        version = self.page_config(reader)["version"]
        with patch("dojo.authorization.api_permissions.user_has_permission", side_effect=view_only):
            refused = self.patch(reader, version, {"title": "Not allowed"})
        self.assertEqual(403, refused.status_code)
        anonymous = self.patch(Client(), version, {"title": "Anonymous"})
        self.assertIn(anonymous.status_code, {302, 401, 403})
        strict = self.client_for(self.reader, enforce_csrf_checks=True)
        strict.get(reverse("view_finding", args=(self.finding.id,)))
        self.assertEqual(403, self.patch(strict, version, {"title": "No token"}).status_code)
        self.assertEqual("Inline Target", Finding.objects.get(id=self.finding.id).title)
        token = strict.cookies["csrftoken"].value
        self.assertEqual(200, self.patch(strict, version, {"title": "With token"}, HTTP_X_CSRFTOKEN=token).status_code)

    def test_jira_push_follows_the_oss_finding_update_and_a_refused_push_saves_nothing(self):
        reader = self.client_for(self.reader)
        project = MagicMock(push_all_issues=True)
        enable_jira = patch("dojo.finding.api.views.get_system_setting",
                            side_effect=lambda name, *args: name == "enable_jira" or (args[0] if args else None))
        with enable_jira, patch("dojo.jira.services.get_project", return_value=project), \
                patch("dojo.jira.services.push", return_value=(True, "")) as push:
            response = self.patch(reader, self.page_config(reader)["version"], {"severity": "High"})
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual(1, push.call_count)
        self.assertEqual((self.finding.id, {"force_sync": True}), (push.call_args.args[0].id, push.call_args.kwargs))
        with enable_jira, patch("dojo.jira.services.get_project", return_value=project), \
                patch("dojo.jira.services.push", return_value=(False, "JIRA refused the issue.")):
            refused = self.patch(reader, response.json()["version"], {"severity": "Critical"})
        self.assertEqual((400, ["JIRA refused the issue."]), (refused.status_code, refused.json()))
        self.assertEqual("High", Finding.objects.get(id=self.finding.id).severity)

    def test_a_finding_deleted_after_the_permission_check_is_not_found(self):
        reader = self.client_for(self.reader)
        reader.raise_request_exception = False
        version = self.page_config(reader)["version"]
        finding_id = self.finding.id

        def deleted_after_check(user, obj, permission):
            allowed = REAL_USER_HAS_PERMISSION(user, obj, permission)
            Finding.objects.filter(id=finding_id).delete()
            return allowed

        with patch("dojo.authorization.api_permissions.user_has_permission", side_effect=deleted_after_check):
            response = self.patch(reader, version, {"title": "Gone meanwhile"})
        self.assertEqual(404, response.status_code)
        self.assertFalse(Finding.objects.filter(id=finding_id).exists())
