"""Downstream connectors: catalog backed by OSS Jira, notification channels and webhooks; no secrets rendered."""
from django.urls import reverse

from dojo.jira.models import JIRA_Instance, JIRA_Issue, JIRA_Project
from dojo.notifications.models import Notification_Webhooks
from dojo.system_settings.models import System_Settings
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

JIRA_TOKEN = "jira-api-token-should-never-show"
SLACK_TOKEN = "xoxb-slack-token-should-never-show"
TEAMS_URL = "https://contoso.webhook.office.com/webhookb2/secret-path-should-never-show"
HOOK_URL = "https://hooks.example.com/services/T000/B000/hook-secret-should-never-show"


class DownstreamTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def get(self, user=None):
        self.client.force_login(user or self.admin)
        return self.client.get(reverse("pro_connectors_downstream"))

    def test_empty_state_and_catalog(self):
        response = self.get()
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "No configured connectors found.")
        for name in ("Jira Connector", "Slack Connector", "Microsoft Teams Connector", "Email Connector",
                     "PagerDuty Connector", "ServiceNow SecOps Connector"):
            self.assertContains(response, name)
        self.assertContains(response, reverse("add_jira"))
        self.assertContains(response, "PagerDuty is not available in this edition.")
        self.assertNotContains(response, "Healthy")

    def test_configured_state_is_real_and_secrets_are_not_rendered(self):
        instance = JIRA_Instance.objects.create(configuration_name="Acme Jira", url="https://acme.atlassian.net",
                                                username="bot@acme.test", password=JIRA_TOKEN,
                                                default_issue_type="Bug", epic_name_id=10011, open_status_key=11,
                                                close_status_key=31, info_mapping_severity="Lowest",
                                                low_mapping_severity="Low", medium_mapping_severity="Medium",
                                                high_mapping_severity="High", critical_mapping_severity="Highest")
        project = JIRA_Project.objects.create(jira_instance=instance, project_key="SEC", product=self.asset_a,
                                              push_all_issues=True)
        finding = self.make_finding(self.test_a, "High")
        JIRA_Issue.objects.create(jira_project=project, jira_id="1", jira_key="SEC-1", finding=finding)
        System_Settings.objects.filter(pk=System_Settings.objects.get().pk).update(
            enable_slack_notifications=True, slack_token=SLACK_TOKEN, slack_channel="#security",
            enable_msteams_notifications=True, msteams_url=TEAMS_URL)
        Notification_Webhooks.objects.create(name="SIEM", url=HOOK_URL)
        response = self.get()
        content = response.content.decode()
        self.assertIn("Jira Connector - Acme Jira", content)
        self.assertIn("1 Project Configuration", content)
        self.assertIn("1 Linked Ticket", content)
        self.assertIn("Jira Integration Is Turned Off", content)  # enable_jira is off
        self.assertIn("Slack Connector - #security", content)
        self.assertIn("Token Stored", content)
        self.assertIn("contoso.webhook.office.com", content)
        self.assertIn("Webhook Connector - SIEM", content)
        self.assertIn("hooks.example.com", content)
        for secret in (JIRA_TOKEN, SLACK_TOKEN, "secret-path-should-never-show", "hook-secret-should-never-show"):
            self.assertNotIn(secret, content)
        self.assertEqual(4, len(response.context["configured"]))

    def test_non_configuration_users_are_denied(self):
        response = self.get(self.reader)
        self.assertIn(response.status_code, (400, 403))

    def test_staff_cannot_reach_superuser_only_configuration(self):
        response = self.get(self.staff)
        self.assertEqual(200, response.status_code)
        self.assertContains(response, reverse("add_jira"))
        rows = {row["entry"].key: row for _category, rows in response.context["groups"] for row in rows}
        self.assertTrue(rows["jira"]["can_configure"])
        self.assertFalse(rows["slack"]["can_configure"])
        self.assertFalse(rows["pagerduty"]["can_configure"])
        self.assertContains(response, "Superuser only")
