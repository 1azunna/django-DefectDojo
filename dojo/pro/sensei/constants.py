from django.db import models
from django.utils.translation import gettext_lazy as _


class Provider(models.TextChoices):
    ANTHROPIC = "anthropic", _("Claude (Anthropic)")
    BEDROCK = "bedrock", _("Amazon Bedrock")
    VERTEX = "vertex", _("Google Vertex AI")


class RunKind(models.TextChoices):
    TEST_CONNECTION = "test_connection", _("Test Connection")
    FIX = "fix", _("Fix (Action)")
    ADVISOR = "advisor", _("Advisor")
    THREAT_MODEL = "threat_model", _("Threat Model")
    RULE_SUGGEST = "rule_suggest", _("Rule Suggestion")


class RunStatus(models.TextChoices):
    QUEUED = "queued", _("Queued")
    RUNNING = "running", _("Running")
    SUCCESS = "success", _("Success")
    FAILED = "failed", _("Failed")
    REFUSED = "refused", _("Refused")
    CANCELLED = "cancelled", _("Cancelled")


class RunTrigger(models.TextChoices):
    MANUAL = "manual", _("Manual")
    RULE = "rule", _("Rule")
    SCHEDULE = "schedule", _("Schedule")


FINISHED_STATUSES = frozenset({RunStatus.SUCCESS, RunStatus.FAILED, RunStatus.REFUSED, RunStatus.CANCELLED})

# The base URL each provider uses when API Base URL is blank (shown as the field placeholder)
DEFAULT_BASE_URLS = {
    Provider.ANTHROPIC: "https://api.anthropic.com",
}
# google-auth posts the service-account assertion to the key file's token_uri; only Google's endpoint is accepted
GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token"  # noqa: S105 -- a URL, not a secret
TRANSCRIPT_EXCERPT_CHARS = 2000


class ScmProvider(models.TextChoices):
    GITHUB = "github", _("GitHub")
    GITLAB = "gitlab", _("GitLab")
    BITBUCKET = "bitbucket", _("Bitbucket")
    AZURE_DEVOPS = "azure_devops", _("Azure DevOps")


UNAVAILABLE_SCM = frozenset({ScmProvider.BITBUCKET, ScmProvider.AZURE_DEVOPS})


class RepositoryStatus(models.TextChoices):
    ACTIVE = "active", _("Active")
    ERROR = "error", _("Error")
    NOT_CONFIGURED = "not_configured", _("Not Configured")


class FixOrigin(models.TextChoices):
    ACTION = "action", _("Fix (Action)")
    ROOT_CAUSE = "root_cause", _("Fix (Root Cause)")


class FixStatus(models.TextChoices):
    IN_PROGRESS = "in_progress", _("In Progress")
    AWAITING_REVIEW = "awaiting_review", _("Awaiting Review")
    PR_OPEN = "pr_open", _("PR Open")
    PR_MERGED = "pr_merged", _("PR Merged")
    PR_CLOSED = "pr_closed", _("PR Closed")
    REJECTED = "rejected", _("Rejected")
    FAILED = "failed", _("Failed")


OPEN_FIX_STATUSES = tuple(s.value for s in (FixStatus.IN_PROGRESS, FixStatus.AWAITING_REVIEW, FixStatus.PR_OPEN))


# ---------------------------------------------------------------------------
# Sensei Advisor
# ---------------------------------------------------------------------------

class AdvisorDomain(models.TextChoices):
    PRIORITIZATION = "prioritization", _("Prioritization Engine")
    CROSS_TOOL_DEDUPE = "cross_tool_dedupe", _("Cross-Tool Deduplication")
    DEDUPE_HYGIENE = "dedupe_hygiene", _("Deduplication Hygiene")


class AnalysisStatus(models.TextChoices):
    QUEUED = "queued", _("Queued")
    RUNNING = "running", _("Running")
    SUCCESS = "success", _("Success")
    FAILED = "failed", _("Failed")


class RecommendationStatus(models.TextChoices):
    PROPOSED = "proposed", _("Proposed")
    APPLIED = "applied", _("Applied")
    REVERTED = "reverted", _("Reverted")
    DISMISSED = "dismissed", _("Dismissed")
    INFORMATIONAL = "informational", _("Informational")


ADVISOR_DAILY_LIMIT = 5
ADVISOR_PERMISSION = "pro_sensei.add_advisoranalysis"
