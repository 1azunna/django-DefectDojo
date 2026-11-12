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


class ConnectionKind(models.TextChoices):
    PAT = "pat", _("Access Token")
    GITHUB_APP = "github_app", _("GitHub App")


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


# The default daily limit of Advisor analyses per instance, and the most AI Model Settings accepts
ADVISOR_DAILY_LIMIT = 5
ADVISOR_DAILY_LIMIT_MAX = 100
ADVISOR_PERMISSION = "pro_sensei.add_advisoranalysis"


# ---------------------------------------------------------------------------
# Threat Modeling
# ---------------------------------------------------------------------------

class ThreatModelStatus(models.TextChoices):
    QUEUED = "queued", _("Queued")
    RUNNING = "running", _("Running")
    SUCCESS = "success", _("Success")
    FAILED = "failed", _("Failed")
    CANCELLED = "cancelled", _("Cancelled")


class ThreatModelStage(models.TextChoices):
    EXTRACTING = "extracting", _("Extracting the Architecture")
    THREATS = "threats", _("Enumerating Threats")
    REQUIREMENTS = "requirements", _("Writing Security Requirements")
    ASSEMBLING = "assembling", _("Assembling Results")
    DONE = "done", _("Done")


THREAT_MODEL_STAGES = (ThreatModelStage.EXTRACTING, ThreatModelStage.THREATS, ThreatModelStage.REQUIREMENTS,
                       ThreatModelStage.ASSEMBLING)


class FailureKind(models.TextChoices):
    CONFIGURATION = "configuration", _("Configuration problem")
    TOO_LONG = "too_long", _("Input too long")
    SERVICE = "service", _("Temporary service error")


class Stride(models.TextChoices):
    SPOOFING = "spoofing", _("Spoofing")
    TAMPERING = "tampering", _("Tampering")
    REPUDIATION = "repudiation", _("Repudiation")
    INFORMATION_DISCLOSURE = "information_disclosure", _("Information Disclosure")
    DENIAL_OF_SERVICE = "denial_of_service", _("Denial of Service")
    ELEVATION_OF_PRIVILEGE = "elevation_of_privilege", _("Elevation of Privilege")


STRIDE_PREFIX = {Stride.SPOOFING: "S", Stride.TAMPERING: "T", Stride.REPUDIATION: "R",
                 Stride.INFORMATION_DISCLOSURE: "I", Stride.DENIAL_OF_SERVICE: "D",
                 Stride.ELEVATION_OF_PRIVILEGE: "E"}

# The only CWEs a threat may carry (common weaknesses in design-level threat models); any other value is dropped
THREAT_CWES = frozenset({
    20, 22, 74, 77, 78, 79, 89, 94, 116, 119, 125, 190, 200, 209, 250, 256, 259, 269, 276, 284, 285, 287, 290, 294,
    295, 306, 307, 311, 312, 319, 325, 326, 327, 330, 345, 346, 347, 352, 362, 367, 384, 400, 401, 416, 425, 434,
    441, 444, 476, 502, 521, 522, 532, 538, 548, 552, 565, 601, 611, 613, 639, 640, 654, 668, 693, 703, 732, 755,
    770, 778, 787, 798, 799, 829, 841, 862, 863, 915, 917, 918, 922, 942, 1021, 1188, 1236, 1321, 1333, 1390,
})

THREAT_MODEL_ENGAGEMENT = "Sensei Threat Modeling"
THREAT_MODEL_TEST_TYPE = "Sensei Threat Model"
THREAT_MODEL_TAG = "sensei-threat-model"
DESIGN_FILE_MAX_BYTES = 10 * 1024 * 1024
DIAGRAM_MAX_BYTES = 5 * 1024 * 1024
DESIGN_TEXT_MAX_CHARS = 500_000
DESIGN_EXTENSIONS = (".md", ".markdown", ".txt", ".text", ".pdf")
DIAGRAM_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp",
                 ".gif": "image/gif"}
