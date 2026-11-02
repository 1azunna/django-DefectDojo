"""Vocabulary of diagnostic events (Pro's /api/vue/diagnostic_events/choices/ contract)."""
from django.db import models
from django.utils.translation import gettext_lazy as _


class Source(models.TextChoices):
    CONNECTOR = "connector", _("Connector")
    INTEGRATOR = "integrator", _("Downstream integrator")
    JIRA = "jira", _("Jira")
    SSO = "sso", _("SSO (OIDC/OAuth2)")
    SAML = "saml", _("SAML")
    LDAP = "ldap", _("LDAP")
    SCIM = "scim", _("SCIM provisioning")
    IMPORT = "import", _("Import / Reimport")
    RULES = "rules", _("Rules engine")
    SCHEDULING = "scheduling", _("Scheduling")
    SENSEI = "sensei", _("Sensei")
    NOTIFICATION = "notification", _("Notification")
    SYSTEM = "system", _("System")


class Status(models.TextChoices):
    RUNNING = "running", _("Running")
    SUCCESS = "success", _("Success")
    FAILED = "failed", _("Failed")
    QUEUED = "queued", _("Queued")
    TIMEOUT = "timeout", _("Timed out")
    SKIPPED = "skipped", _("Skipped")
    DRY_RUN = "dry_run", _("Dry run")


class Severity(models.TextChoices):
    INFO = "info", _("Info")
    WARNING = "warning", _("Warning")
    ERROR = "error", _("Error")
    CRITICAL = "critical", _("Critical")


class Trigger(models.TextChoices):
    UI = "ui", _("UI")
    API = "api", _("API")
    SCHEDULED = "scheduled", _("Scheduled")
    WEBHOOK = "webhook", _("Webhook")
    AUTO = "auto", _("Automatic")
    CLI = "cli", _("Command line")
    SYSTEM = "system", _("System")


FAILURE_STATUSES = (Status.FAILED, Status.TIMEOUT)
UNFINISHED_STATUSES = (Status.RUNNING, Status.QUEUED)
# A running/queued event older than this is reported as "Never Completed".
NEVER_COMPLETED_AFTER_MINUTES = 60
WINDOW_DAYS = (1, 7, 30, 90)
DEFAULT_WINDOW_DAYS = 7
RETENTION_DAYS = 90

DEFAULT_SEVERITY_FOR_STATUS = {
    Status.FAILED: Severity.ERROR,
    Status.TIMEOUT: Severity.ERROR,
    Status.SKIPPED: Severity.WARNING,
}

# Permission that lets a non-superuser read instance-wide events and technical detail.
VIEW_PERMISSION = "pro_diagnostics.view_diagnosticevent"
