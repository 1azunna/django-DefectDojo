"""
Downstream connectors: Pro's catalog of the services DefectDojo pushes to, backed by what OSS really has.

Jira (``JIRA_Instance`` / ``JIRA_Project`` / ``JIRA_Issue``), the Slack, Microsoft Teams and email notification
channels (System Settings) and notification webhooks (``Notification_Webhooks``) are live: their tiles show
the real configuration and link to the OSS pages that change it. The integrators of ``downstream_registry``
(GitHub, Amazon SNS) are Pro's own: their tiles list the configured ``DownstreamConnector`` rows and link to the Pro pages.
Every other service of Pro's catalog is listed as not available in this edition. Nothing here contacts a service or
stores anything.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse

from django.db.models import Count, F, Q, Window
from django.db.models.functions import RowNumber
from django.urls import reverse
from django.utils.translation import gettext_lazy as _

from dojo.authorization.authorization import user_has_configuration_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.jira.models import JIRA_Instance, JIRA_Issue, JIRA_Project
from dojo.notifications.models import Notification_Webhooks
from dojo.pro.archived import live
from dojo.pro.connectors import jira_errors
from dojo.pro.connectors.constants import DOWNSTREAM_CHANGE_PERMISSION
from dojo.pro.connectors.downstream_registry import BY_TYPE
from dojo.pro.connectors.models import DownstreamConnector, DownstreamSettings
from dojo.product.queries import get_authorized_products
from dojo.system_settings.models import System_Settings

VIEW_PERMISSION = "dojo.view_jira_instance"
JIRA_CHANGE_PERMISSION = "dojo.change_jira_instance"
JIRA_DELETE_PERMISSION = "dojo.delete_jira_instance"
MAPPINGS_SHOWN = 25

TICKETING = _("Ticketing")
INCIDENT = _("Incident Management")
MESSAGING = _("Messaging")
CATEGORIES = (TICKETING, INCIDENT, MESSAGING)


@dataclass(frozen=True)
class Entry:
    key: str
    display_name: str
    category: object
    icon: str = "fa-solid fa-gears"
    # set for the services this edition can push to: the OSS page that configures one
    configure_url_name: str | None = None
    superuser_only: bool = False
    oss_only: bool = False
    configure_args: tuple = ()

    @property
    def available(self) -> bool:
        return self.configure_url_name is not None


CATALOG: tuple[Entry, ...] = (
    Entry("azure-devops", "Azure DevOps", TICKETING, "fa-brands fa-microsoft"),
    Entry("bitbucket", "Bitbucket", TICKETING, "fa-brands fa-bitbucket"),
    Entry("freshservice", "Freshservice", TICKETING),
    Entry("github", "GitHub", TICKETING, "fa-brands fa-github", configure_url_name="pro_connectors_downstream_new",
          configure_args=("github",)),
    Entry("gitlab", "GitLab Boards", TICKETING, "fa-brands fa-gitlab"),
    Entry("jira", "Jira", TICKETING, "fa-brands fa-jira", configure_url_name="add_jira"),
    Entry("linear", "Linear", TICKETING),
    Entry("servicenow", "Service Now", TICKETING),
    Entry("servicedesk-plus", "ServiceDesk Plus", TICKETING),
    Entry("servicenow-secops", "ServiceNow SecOps", TICKETING),
    Entry("shortcut", "Shortcut", TICKETING),
    Entry("zendesk", "Zendesk", TICKETING),
    Entry("opsgenie", "Opsgenie", INCIDENT, "fa-solid fa-bell"),
    Entry("pagerduty", "PagerDuty", INCIDENT, "fa-solid fa-bell"),
    Entry("amazon-sns", "Amazon SNS", MESSAGING, "fa-brands fa-aws", configure_url_name="pro_connectors_downstream_new",
          configure_args=("amazon-sns",)),
    Entry("email", "Email", MESSAGING, "fa-solid fa-envelope", configure_url_name="system_settings",
          superuser_only=True),
    Entry("msteams", "Microsoft Teams", MESSAGING, "fa-brands fa-microsoft", configure_url_name="system_settings",
          superuser_only=True),
    Entry("slack", "Slack", MESSAGING, "fa-brands fa-slack", configure_url_name="system_settings",
          superuser_only=True),
    Entry("webhook", "Webhook", MESSAGING, "fa-solid fa-satellite-dish",
          configure_url_name="add_notification_webhook", superuser_only=True, oss_only=True),
)
ENTRIES = {entry.key: entry for entry in CATALOG}


@dataclass
class Line:
    text: object
    icon: str = "fa-solid fa-circle-info"
    tone: str = ""  # "" | ok | warn | danger
    title: object = ""


@dataclass
class MenuItem:
    label: object
    url: str
    icon: str
    danger: bool = False


@dataclass
class Configured:
    entry: Entry
    label: str
    description: object
    lines: list[Line] = field(default_factory=list)
    menu: list[MenuItem] = field(default_factory=list)
    mappings: list[dict] = field(default_factory=list)
    mappings_total: int = 0

    @property
    def title(self):
        return f"{self.entry.display_name} Connector - {self.label}"


def host_of(url: str | None) -> str:
    """Only the host of a URL is shown: webhook and Teams URLs often carry their secret in the path."""
    try:
        return urlparse(url or "").hostname or ""
    except ValueError:
        return ""


def _plural(count, singular, plural):
    return (singular if count == 1 else plural) % {"count": count}


def _jira(settings: System_Settings, user) -> list[Configured]:
    instances = list(JIRA_Instance.objects.order_by("configuration_name", "id"))
    if not instances:
        return []
    projects = dict(JIRA_Project.objects.filter(jira_instance__in=instances).values("jira_instance_id")
                    .annotate(n=Count("id")).values_list("jira_instance_id", "n"))
    tickets = dict(JIRA_Issue.objects.filter(jira_project__jira_instance__in=instances)
                   .values("jira_project__jira_instance_id").annotate(n=Count("id"))
                   .values_list("jira_project__jira_instance_id", "n"))
    mappings: dict[int, list[dict]] = {}
    # Only the assets the viewer may see are named, and at most MAPPINGS_SHOWN rows per instance are loaded.
    visible = live(get_authorized_products(Permissions.Product_View, user)).order_by().values("id")
    shown = (JIRA_Project.objects.filter(jira_instance__in=instances)
             .filter(Q(product__in=visible) | Q(engagement__product__in=visible))
             .annotate(position=Window(RowNumber(), partition_by=[F("jira_instance_id")], order_by=F("id").asc()))
             .filter(position__lte=MAPPINGS_SHOWN))
    # Total Errors: the push errors the viewer may see, per instance and project key (Pro's mapping), in one query
    error_counts = jira_errors.counts_by_project(user, [instance.id for instance in instances])
    for project in shown.select_related("product", "engagement__product").order_by("jira_instance_id", "id"):
        rows = mappings.setdefault(project.jira_instance_id, [])
        if len(rows) >= MAPPINGS_SHOWN:
            continue
        if project.engagement_id:
            target, kind = project.engagement, _("Engagement")
            url = reverse("view_engagement", args=[project.engagement_id])
            name = f"{project.engagement.product.name} / {project.engagement.name}"
        elif project.product_id:
            target, kind = project.product, _("Asset")
            url = reverse("view_product", args=[project.product_id])
            name = project.product.name
        else:
            continue
        rows.append({"kind": kind, "name": name, "url": url, "project_key": project.project_key,
                     "push_all": project.push_all_issues, "enabled": project.enabled, "target": target,
                     "errors": error_counts.get((project.jira_instance_id, project.project_key), 0),
                     "errors_url": reverse("pro_connectors_downstream_jira_errors",
                                           args=[project.jira_instance_id, project.project_key])
                     if project.project_key else ""})
    result = []
    # The permissions the OSS edit_jira and delete_jira pages check
    can_edit = user_has_configuration_permission(user, JIRA_CHANGE_PERMISSION)
    can_delete = user_has_configuration_permission(user, JIRA_DELETE_PERMISSION)
    for instance in instances:
        n_projects, n_tickets = projects.get(instance.id, 0), tickets.get(instance.id, 0)
        lines = [
            Line(_plural(n_projects, _("%(count)s Project Configuration"), _("%(count)s Project Configurations")),
                 "fa-solid fa-diagram-project", "" if n_projects else "warn",
                 "" if n_projects else _("No asset or engagement pushes to this Jira instance yet. Configure Jira "
                                         "on an asset or an engagement to start pushing.")),
            Line(_plural(n_tickets, _("%(count)s Linked Ticket"), _("%(count)s Linked Tickets")), "fa-solid fa-ticket"),
        ]
        n_errors = sum(n for (instance_id, _key), n in error_counts.items() if instance_id == instance.id)
        if n_errors:
            lines.append(Line(_plural(n_errors, _("%(count)s Error"), _("%(count)s Errors")),
                              "fa-solid fa-triangle-exclamation", "danger",
                              _("Pushes to this Jira instance failed. Total Errors on each mapping opens them.")))
        if not settings.enable_jira:
            lines.insert(0, Line(_("Jira Integration Is Turned Off"), "fa-solid fa-triangle-exclamation", "warn",
                                 _("Enable JIRA integration in System Settings: until then nothing is pushed to "
                                   "this instance.")))
        # Ticket Routing first: Pro's "Manage Configuration" button opens the Jira mappings and assignments
        menu = [MenuItem(_("Manage Mappings and Assignments"),
                         f"{reverse('pro_connectors_downstream_jira_routing')}?instance={instance.id}",
                         "fa-solid fa-diagram-project")]
        if can_edit:
            menu.append(MenuItem(_("Edit Configuration"), reverse("edit_jira", args=[instance.id]),
                                 "fa-solid fa-pencil"))
        if can_delete:
            menu.append(MenuItem(_("Delete Configuration"), reverse("delete_jira", args=[instance.id]),
                                 "fa-solid fa-trash-can", danger=True))
        result.append(Configured(
            entry=ENTRIES["jira"], label=instance.configuration_name or host_of(instance.url) or str(instance.id),
            description=_("Pushes findings to %(host)s as Jira issues.") % {"host": host_of(instance.url)},
            lines=lines, menu=menu, mappings=mappings.get(instance.id, []), mappings_total=n_projects))
    return result


def _messaging(settings: System_Settings, user) -> list[Configured]:
    result = []
    menu = []
    if user.is_superuser:
        menu = [MenuItem(_("Edit Configuration"), reverse("system_settings"), "fa-solid fa-pencil")]
    alerts = MenuItem(_("Manage Alerts"), reverse("system_notifications"), "fa-solid fa-bell")
    if settings.enable_slack_notifications:
        lines = [Line(_("Token Stored"), "fa-solid fa-key", "ok") if settings.slack_token
                 else Line(_("No Token Set"), "fa-solid fa-triangle-exclamation", "danger",
                           _("Slack notifications are enabled but no token is set, so nothing is sent."))]
        lines.append(Line(_("Default Channel: %(channel)s") % {"channel": settings.slack_channel}
                          if settings.slack_channel else _("No Default Channel: Only Personal Notifications"),
                          "fa-solid fa-hashtag"))
        result.append(Configured(ENTRIES["slack"], settings.slack_channel or _("Workspace"),
                                 _("Sends notifications to Slack."), lines, [*menu, alerts]))
    if settings.enable_msteams_notifications:
        host = host_of(settings.msteams_url)
        lines = [Line(_("Incoming Webhook: %(host)s") % {"host": host}, "fa-solid fa-link", "ok") if host
                 else Line(_("No Incoming Webhook Set"), "fa-solid fa-triangle-exclamation", "danger",
                           _("Microsoft Teams notifications are enabled but no incoming webhook URL is set."))]
        result.append(Configured(ENTRIES["msteams"], host or _("Not Set"), _("Sends notifications to Microsoft "
                                 "Teams."), lines, [*menu, alerts]))
    if settings.enable_mail_notifications:
        lines = [Line(_("Sent From %(sender)s") % {"sender": settings.email_from}, "fa-solid fa-paper-plane")]
        if not settings.mail_notifications_to:
            lines.append(Line(_("No Global Recipient: Only Personal Notifications"), "fa-solid fa-user"))
        result.append(Configured(ENTRIES["email"], settings.email_from or _("Email"),
                                 _("Sends notifications by email."), lines, [*menu, alerts]))
    webhooks = list(Notification_Webhooks.objects.order_by("name"))
    status_lines = {
        Notification_Webhooks.Status.STATUS_ACTIVE: ("fa-solid fa-circle-check", "ok"),
        Notification_Webhooks.Status.STATUS_ACTIVE_TMP: ("fa-solid fa-triangle-exclamation", "warn"),
        Notification_Webhooks.Status.STATUS_INACTIVE_TMP: ("fa-solid fa-triangle-exclamation", "warn"),
        Notification_Webhooks.Status.STATUS_INACTIVE_PERMANENT: ("fa-solid fa-circle-xmark", "danger"),
    }
    for webhook in webhooks:
        icon, tone = status_lines.get(webhook.status, ("fa-solid fa-circle-info", ""))
        lines = [Line(webhook.get_status_display(), icon, tone, webhook.note or "")]
        if not settings.enable_webhooks_notifications:
            lines.insert(0, Line(_("Webhook Notifications Are Turned Off"), "fa-solid fa-triangle-exclamation",
                                 "warn", _("Enable Webhook notifications in System Settings: until then nothing is "
                                           "sent.")))
        hook_menu = []
        if user.is_superuser:
            hook_menu = [MenuItem(_("Edit Configuration"), reverse("edit_notification_webhook", args=[webhook.id]),
                                  "fa-solid fa-pencil")]
        result.append(Configured(ENTRIES["webhook"], webhook.name,
                                 _("Posts notifications to %(host)s.") % {"host": host_of(webhook.url)},
                                 lines, [*hook_menu, alerts]))
    return result


def _integrators(user) -> list[Configured]:
    connectors = list(DownstreamConnector.objects.filter(integration_type__in=list(BY_TYPE)).annotate(
        n_mappings=Count("mappings", distinct=True),
        n_assignments=Count("mappings__assignments", distinct=True),
        n_tickets=Count("mappings__tickets", filter=~Q(mappings__tickets__external_id=""), distinct=True),
        n_errors=Count("mappings__errors", distinct=True)).order_by("label", "id"))
    if not connectors:
        return []
    switched_on = DownstreamSettings.load().enabled
    # The same check as the edit page (pro_connectors_downstream_edit)
    can_edit = user_has_configuration_permission(user, DOWNSTREAM_CHANGE_PERMISSION)
    result = []
    for connector in connectors:
        spec = BY_TYPE[connector.integration_type]
        if spec.accepts_messages:
            result.append(_message_tile(spec, connector, switched_on=switched_on, can_edit=can_edit))
            continue
        lines = [
            Line(_plural(connector.n_mappings, _("%(count)s Issue Tracker Mapping"),
                         _("%(count)s Issue Tracker Mappings")), "fa-solid fa-diagram-project",
                 "" if connector.n_mappings else "warn"),
            Line(_plural(connector.n_assignments, _("%(count)s Assignment"), _("%(count)s Assignments")),
                 "fa-solid fa-link", "" if connector.n_assignments else "warn"),
            Line(_plural(connector.n_tickets, _("%(count)s Linked Ticket"), _("%(count)s Linked Tickets")),
                 "fa-solid fa-ticket"),
        ]
        if connector.n_errors:
            lines.append(Line(_plural(connector.n_errors, _("%(count)s Error"), _("%(count)s Errors")),
                              "fa-solid fa-triangle-exclamation", "danger"))
        if connector.uses_app:
            lines.insert(0, Line(_("GitHub App %(app)s, Installation %(installation)s") % {
                "app": connector.app_id, "installation": connector.installation_id}, "fa-solid fa-robot"))
        if not connector.has_token:
            lines.insert(0, Line(_("No Token Stored"), "fa-solid fa-triangle-exclamation", "danger"))
        if not connector.enabled:
            lines.insert(0, Line(_("Connector Disabled"), "fa-solid fa-circle-pause", "warn"))
        if not switched_on:
            lines.insert(0, Line(_("Downstream Connectors Are Turned Off"), "fa-solid fa-triangle-exclamation",
                                 "warn", _("Nothing is sent to any downstream connector until they are turned on.")))
        menu = [MenuItem(_("Manage Mappings"), reverse("pro_connectors_downstream_mappings",
                                                       args=[spec.key, connector.id]), "fa-solid fa-diagram-project")]
        if can_edit:
            menu.append(MenuItem(_("Edit Configuration"), reverse("pro_connectors_downstream_edit",
                                                                  args=[spec.key, connector.id]), "fa-solid fa-pencil"))
        result.append(Configured(
            entry=ENTRIES[spec.key], label=connector.label,
            description=_("Pushes findings to %(host)s as %(name)s issues.") % {
                "host": host_of(connector.location), "name": spec.display_name},
            lines=lines, menu=menu))
    return result


def _message_tile(spec, connector, *, switched_on, can_edit) -> Configured:
    """An Amazon SNS connector: its key and region, its last connection test; no mappings (messages need none)."""
    details = connector.vendor_details or {}
    lines = [Line(_("Access Key %(key)s") % {"key": details.get("access_key_id", "")}, "fa-solid fa-key",
                  "ok" if connector.has_token else "danger"),
             Line(_("Test Connection Region: %(region)s") % {"region": connector.location}, "fa-solid fa-globe")]
    last_test = details.get("last_test") or {}
    if last_test:
        lines.append(Line(_("Last Test Passed") if last_test.get("ok") else _("Last Test Failed"),
                          "fa-solid fa-circle-check" if last_test.get("ok") else "fa-solid fa-circle-xmark",
                          "ok" if last_test.get("ok") else "danger", last_test.get("message", "")))
    if not connector.has_token:
        lines.insert(0, Line(_("No Secret Access Key Stored"), "fa-solid fa-triangle-exclamation", "danger"))
    if not connector.enabled:
        lines.insert(0, Line(_("Connector Disabled"), "fa-solid fa-circle-pause", "warn"))
    if not switched_on:
        lines.insert(0, Line(_("Downstream Connectors Are Turned Off"), "fa-solid fa-triangle-exclamation", "warn",
                             _("Nothing is sent to any downstream connector until they are turned on.")))
    menu = [MenuItem(_("Open Connector"), reverse("pro_connectors_downstream_mappings", args=[spec.key, connector.id]),
                     "fa-solid fa-plug")]
    if can_edit:
        menu.append(MenuItem(_("Edit Configuration"), reverse("pro_connectors_downstream_edit",
                                                              args=[spec.key, connector.id]), "fa-solid fa-pencil"))
    return Configured(entry=ENTRIES[spec.key], label=connector.label,
                      description=_("Publishes Triage Engine messages to Amazon SNS topics."), lines=lines, menu=menu)


def configured_connectors(user) -> list[Configured]:
    settings = System_Settings.objects.get()
    return [*_jira(settings, user), *_integrators(user), *_messaging(settings, user)]


def catalog_groups(user) -> list[tuple[object, list[dict]]]:
    groups = []
    for category in CATEGORIES:
        rows = []
        for entry in sorted((e for e in CATALOG if e.category == category), key=lambda e: e.display_name.lower()):
            can_configure = entry.available and (user.is_superuser or not entry.superuser_only)
            rows.append({"entry": entry, "can_configure": can_configure,
                         "url": reverse(entry.configure_url_name, args=entry.configure_args) if can_configure else ""})
        groups.append((category, rows))
    return groups


def catalog_size() -> int:
    return len(CATALOG)
