import pghistory
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models import Q
from django.utils.translation import gettext_lazy as _

from dojo.models import UniqueUploadNameProvider
from dojo.pro.sensei.constants import (
    ADVISOR_DAILY_LIMIT,
    ADVISOR_DAILY_LIMIT_MAX,
    OPEN_FIX_STATUSES,
    AnalysisStatus,
    ConnectionKind,
    FailureKind,
    FixOrigin,
    FixStatus,
    Provider,
    RecommendationStatus,
    RepositoryStatus,
    RunKind,
    RunStatus,
    RunTrigger,
    ScmProvider,
    ThreatModelStage,
    ThreatModelStatus,
)

SECRET_FIELDS = ("api_key", "aws_access_key_id", "aws_secret_access_key", "aws_session_token",
                 "vertex_service_account_json")


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
    exclude=list(SECRET_FIELDS),
)
class AIModelSettings(models.Model):

    """
    The instance's language model: a singleton. With no row, ``load()`` returns unsaved defaults.

    The secrets are stored encrypted with ``dojo_crypto_encrypt``, decrypted only by ``llm.build_client``, never
    rendered, and kept out of the audit trail (``exclude``). ``api_key_base_url`` and ``aws_secret_base_url`` hold
    the API Base URL each secret was saved for: a secret is never sent to another base URL without being re-entered.
    """

    provider = models.CharField(max_length=16, choices=Provider.choices, default=Provider.ANTHROPIC,
                                verbose_name=_("LLM Provider"))
    model = models.CharField(max_length=255, blank=True, verbose_name=_("Model (Optional)"))
    base_url = models.CharField(max_length=500, blank=True, verbose_name=_("API Base URL (Optional)"))
    api_key = models.TextField(blank=True, editable=False)
    api_key_base_url = models.CharField(max_length=500, blank=True, editable=False)
    aws_region = models.CharField(max_length=64, blank=True, verbose_name=_("AWS Region"))
    aws_access_key_id = models.TextField(blank=True, editable=False)
    aws_secret_access_key = models.TextField(blank=True, editable=False)
    aws_session_token = models.TextField(blank=True, editable=False)
    aws_secret_base_url = models.CharField(max_length=500, blank=True, editable=False)
    vertex_project_id = models.CharField(max_length=255, blank=True, verbose_name=_("Vertex Project ID"))
    vertex_region = models.CharField(max_length=64, blank=True, default="global", verbose_name=_("Vertex Region"))
    vertex_service_account_json = models.TextField(blank=True, editable=False)
    use_platform_credentials = models.BooleanField(
        default=False, verbose_name=_("Use the platform's credentials"),
        help_text=_("Bedrock: the engine's AWS credentials (environment variables, EKS IRSA or Pod Identity, ECS task "
                    "role, EC2 instance role). Vertex: Application Default Credentials (GOOGLE_APPLICATION_CREDENTIALS, "
                    "gcloud, GKE Workload Identity or the GCE metadata server). The keys below are then not used."))
    daily_fix_quota = models.PositiveSmallIntegerField(default=0, verbose_name=_("Daily Fix Quota"))
    advisor_daily_limit = models.PositiveSmallIntegerField(
        default=ADVISOR_DAILY_LIMIT,
        validators=[MinValueValidator(1), MaxValueValidator(ADVISOR_DAILY_LIMIT_MAX)],
        verbose_name=_("Advisor Daily Limit"),
        help_text=_("Sensei Advisor analyses per day across the instance. Default %(default)s; from 1 to %(max)s.")
        % {"default": ADVISOR_DAILY_LIMIT, "max": ADVISOR_DAILY_LIMIT_MAX})
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("AI Model Settings")
        verbose_name_plural = _("AI Model Settings")
        constraints = [
            # No path (form, admin, queryset update) can store a limit outside 1..ADVISOR_DAILY_LIMIT_MAX
            models.CheckConstraint(condition=models.Q(advisor_daily_limit__gte=1,
                                                      advisor_daily_limit__lte=ADVISOR_DAILY_LIMIT_MAX),
                                   name="pro_sensei_advisor_daily_limit_range"),
        ]

    def __str__(self):
        return f"AI Model Settings ({self.get_provider_display()})"

    def clean_fields(self, exclude=None):
        # IntegerField would silently truncate 2.5 to 2: refuse a non-integral limit before it is converted
        value = self.advisor_daily_limit
        if isinstance(value, float) and not value.is_integer():
            raise ValidationError({"advisor_daily_limit": _("Enter a whole number.")})
        super().clean_fields(exclude=exclude)

    @classmethod
    def load(cls):
        """The singleton, unsaved when it was never configured (GET handlers must not write)."""
        return cls.objects.order_by("id").first() or cls()

    @property
    def is_configured(self) -> bool:
        if self.provider == Provider.ANTHROPIC:
            return bool(self.api_key)
        if self.provider == Provider.BEDROCK:
            return bool(self.aws_region)
        if self.provider == Provider.VERTEX:
            return bool(self.vertex_project_id)
        return False

    @property
    def has_static_aws_keys(self) -> bool:
        return bool(self.aws_access_key_id and self.aws_secret_access_key)


class SenseiRun(models.Model):

    """The ledger of every model call Sensei makes: test connections, fixes and the later AI features."""

    kind = models.CharField(max_length=16, choices=RunKind.choices)
    status = models.CharField(max_length=16, choices=RunStatus.choices, default=RunStatus.QUEUED)
    trigger = models.CharField(max_length=16, choices=RunTrigger.choices, default=RunTrigger.MANUAL)
    actor = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    product = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    subject_label = models.CharField(max_length=255, blank=True)
    subject_url = models.CharField(max_length=500, blank=True)
    provider = models.CharField(max_length=16, blank=True)
    model = models.CharField(max_length=255, blank=True)
    stop_reason = models.CharField(max_length=64, blank=True)
    refusal_category = models.CharField(max_length=64, blank=True)
    input_tokens = models.PositiveIntegerField(null=True, blank=True)
    output_tokens = models.PositiveIntegerField(null=True, blank=True)
    cache_read_tokens = models.PositiveIntegerField(null=True, blank=True)
    cache_creation_tokens = models.PositiveIntegerField(null=True, blank=True)
    tool_turns = models.PositiveIntegerField(default=0)
    transcript = models.JSONField(default=list, blank=True)
    message = models.TextField(blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("Sensei Run")
        ordering = ("-created_at", "-id")
        indexes = [
            models.Index(fields=["kind", "-created_at"], name="pro_sensei_run_kind_created"),
            models.Index(fields=["status"], name="pro_sensei_run_status"),
        ]

    def __str__(self):
        return f"Sensei run {self.pk} ({self.kind}, {self.status})"


GITHUB_APP_SECRET_FIELDS = ("private_key", "client_secret", "webhook_secret")


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
    exclude=[*GITHUB_APP_SECRET_FIELDS, "last_error"],
)
class GitHubAppRegistration(models.Model):

    """
    A GitHub App this instance acts as for Sensei: registered through the manifest flow or entered manually.

    The private key, client secret and webhook secret are stored encrypted with ``dojo_crypto_encrypt``, decrypted
    only by ``github_app`` inside Celery tasks and the two GitHub callback views, never rendered or logged, and kept
    out of the audit trail (``exclude``). ``web_base_url`` and ``api_base_url`` are the GitHub (github.com or a
    GitHub Enterprise Server) the App belongs to: its JWT and tokens are sent only there.
    """

    label = models.CharField(max_length=255, blank=True)
    slug = models.CharField(max_length=255, blank=True)
    app_id = models.BigIntegerField()
    client_id = models.CharField(max_length=64, blank=True)
    html_url = models.CharField(max_length=500, blank=True)
    owner_login = models.CharField(max_length=255, blank=True)
    owner_type = models.CharField(max_length=32, blank=True)
    private_key = models.TextField(editable=False)
    client_secret = models.TextField(blank=True, editable=False)
    webhook_secret = models.TextField(blank=True, editable=False)
    web_base_url = models.CharField(max_length=500, default="https://github.com")
    api_base_url = models.CharField(max_length=500, default="https://api.github.com")
    created_for_origin = models.CharField(max_length=500, blank=True)
    requested_permissions = models.JSONField(default=dict, blank=True)
    last_error = models.TextField(blank=True)
    last_checked_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("GitHub App Registration")
        ordering = ("created_at", "id")
        constraints = [
            models.UniqueConstraint(fields=["api_base_url", "app_id"], name="pro_sensei_unique_github_app"),
        ]

    def __str__(self):
        return self.name

    @property
    def name(self) -> str:
        return self.label or self.slug or f"App {self.app_id}"


class GitHubAppInstallation(models.Model):

    """
    One installation of a registered App on a user or organization account, as GitHub last reported it (looked up
    with the App's JWT, never taken from a callback's query string). ``repositories`` is the last list of the
    repositories it can push to, refreshed by a Celery task.
    """

    registration = models.ForeignKey(GitHubAppRegistration, on_delete=models.CASCADE, related_name="installations")
    installation_id = models.BigIntegerField()
    account_login = models.CharField(max_length=255, blank=True)
    account_type = models.CharField(max_length=32, blank=True)
    repository_selection = models.CharField(max_length=16, blank=True)
    granted_permissions = models.JSONField(default=dict, blank=True)
    suspended_at = models.DateTimeField(null=True, blank=True)
    repositories = models.JSONField(default=list, blank=True)
    repositories_synced_at = models.DateTimeField(null=True, blank=True)
    last_synced_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("GitHub App Installation")
        ordering = ("account_login", "id")
        constraints = [
            models.UniqueConstraint(fields=["registration", "installation_id"],
                                    name="pro_sensei_unique_github_installation"),
        ]

    def __str__(self):
        return f"{self.account_login or self.installation_id} ({self.registration_id})"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
    exclude=["access_token", "last_error"],
)
class SenseiRepository(models.Model):

    """
    A repository Sensei may read and open pull requests on, linked to an asset.

    ``access_token`` is stored encrypted, decrypted only by ``scm.client_for`` inside Celery tasks, never rendered and
    kept out of the audit trail. ``token_provider`` and ``token_base_url`` are the provider and API Base URL the token
    was saved for: the token is sent only while both still match (``scm.client_for``).

    A repository onboarded through a GitHub App (``connection_kind`` github_app) has no token: each job mints an
    installation token limited to this repository. Its ``installation`` is cleared when the App is disconnected, and
    the repository stays, Not Configured.
    """

    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="pro_sensei_repositories")
    provider = models.CharField(max_length=16, choices=ScmProvider.choices, default=ScmProvider.GITHUB)
    api_base_url = models.CharField(max_length=500, blank=True, verbose_name=_("API Base URL (Optional)"))
    full_name = models.CharField(max_length=255, verbose_name=_("Repository"))
    web_url = models.CharField(max_length=500, blank=True)
    default_branch = models.CharField(max_length=255, blank=True)
    access_token = models.TextField(blank=True, editable=False)
    token_base_url = models.CharField(max_length=500, blank=True, editable=False)
    token_provider = models.CharField(max_length=16, blank=True, editable=False)
    connection_kind = models.CharField(max_length=16, choices=ConnectionKind.choices, default=ConnectionKind.PAT)
    installation = models.ForeignKey(GitHubAppInstallation, null=True, blank=True, on_delete=models.PROTECT,
                                     related_name="sensei_repositories")
    status = models.CharField(max_length=16, choices=RepositoryStatus.choices, default=RepositoryStatus.NOT_CONFIGURED)
    last_error = models.TextField(blank=True)
    last_checked_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Sensei Repository")
        verbose_name_plural = _("Sensei Repositories")
        ordering = ("full_name", "id")
        constraints = [
            models.UniqueConstraint(fields=["product", "provider", "full_name"], name="pro_sensei_unique_repo"),
        ]

    def __str__(self):
        return f"{self.full_name} ({self.get_provider_display()})"

    @property
    def uses_app(self) -> bool:
        return self.connection_kind == ConnectionKind.GITHUB_APP

    @property
    def has_credential(self) -> bool:
        """A saved token, or (through a GitHub App) an installation to mint one from."""
        return self.installation_id is not None if self.uses_app else bool(self.access_token)

    @staticmethod
    def credentialed_q() -> Q:
        return (Q(connection_kind=ConnectionKind.PAT) & ~Q(access_token="")) | Q(
            connection_kind=ConnectionKind.GITHUB_APP, installation__isnull=False)


class SenseiAssetSettings(models.Model):

    """Per-asset consent for Sensei fixes, tied to the AI provider and base URL that were acknowledged."""

    product = models.OneToOneField("dojo.Product", primary_key=True, on_delete=models.CASCADE,
                                   related_name="pro_sensei_settings")
    fixes_enabled = models.BooleanField(default=False)
    egress_acknowledged_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                               related_name="+")
    egress_acknowledged_at = models.DateTimeField(null=True, blank=True)
    egress_destination = models.CharField(max_length=600, blank=True)

    class Meta:
        verbose_name = _("Sensei Asset Settings")
        verbose_name_plural = _("Sensei Asset Settings")

    def __str__(self):
        return f"Sensei settings of asset {self.product_id}"


class FixCandidate(models.Model):

    """
    One Sensei fix of a Remediation Center action: the run's proposal, the human review and the pull request.

    A proposal exists only after an approved, quota-counted run; it carries no confidence score, and nothing here
    changes a finding. At most one fix per action is open (in progress, awaiting review or with its PR open).
    """

    action = models.ForeignKey("pro_remediation.RemediationAction", on_delete=models.CASCADE,
                               related_name="pro_sensei_fixes")
    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    repository = models.ForeignKey(SenseiRepository, null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="fixes")
    origin = models.CharField(max_length=16, choices=FixOrigin.choices, default=FixOrigin.ACTION)
    base_branch = models.CharField(max_length=255)
    base_sha = models.CharField(max_length=64, blank=True)
    status = models.CharField(max_length=20, choices=FixStatus.choices, default=FixStatus.IN_PROGRESS)
    requested_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                     related_name="+")
    reviewed_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="+")
    reviewed_at = models.DateTimeField(null=True, blank=True)
    review_note = models.TextField(blank=True)
    summary = models.TextField(blank=True)
    rationale = models.TextField(blank=True)
    upgrade_risk = models.JSONField(default=dict, blank=True)
    test_plan = models.TextField(blank=True)
    notes_for_reviewer = models.TextField(blank=True)
    files = models.JSONField(default=list, blank=True)
    tried_edits = models.JSONField(default=list, blank=True)
    diff = models.TextField(blank=True)
    model = models.CharField(max_length=255, blank=True)
    run = models.ForeignKey(SenseiRun, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    branch_name = models.CharField(max_length=255, blank=True)
    pr_number = models.PositiveIntegerField(null=True, blank=True)
    pr_url = models.CharField(max_length=500, blank=True)
    failure_reason = models.TextField(blank=True)
    attempts = models.PositiveSmallIntegerField(default=1)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Sensei Fix")
        ordering = ("-created_at", "-id")
        constraints = [
            models.UniqueConstraint(fields=["action"], condition=Q(status__in=list(OPEN_FIX_STATUSES)),
                                    name="pro_sensei_one_open_fix"),
        ]
        indexes = [models.Index(fields=["status"], name="pro_sensei_fix_status"),
                   models.Index(fields=["created_at"], name="pro_sensei_fix_created")]

    def __str__(self):
        return f"Sensei fix {self.pk} of action {self.action_id} ({self.status})"

    @property
    def is_open(self) -> bool:
        return self.status in OPEN_FIX_STATUSES


class AdvisorAnalysis(models.Model):

    """
    One Sensei Advisor analysis. ``aggregates`` is exactly what was sent to the model: configuration and counts only
    (``advisor.assert_allowlisted`` enforces it), never finding content.
    """

    domains = models.JSONField(default=list)
    status = models.CharField(max_length=16, choices=AnalysisStatus.choices, default=AnalysisStatus.QUEUED)
    recommendation_count = models.PositiveIntegerField(default=0)
    aggregates = models.JSONField(default=dict, blank=True)
    actor = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    run = models.ForeignKey(SenseiRun, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    message = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("Advisor Analysis")
        verbose_name_plural = _("Advisor Analyses")
        ordering = ("-created_at", "-id")
        indexes = [models.Index(fields=["created_at"], name="pro_sensei_advisor_created")]

    def __str__(self):
        return f"Advisor analysis {self.pk} ({self.status})"


class AdvisorRecommendation(models.Model):

    """
    One recommendation of an analysis. ``rationale`` is the model's text; ``stats`` and ``impact`` are computed by our
    code, never taken from the model. Apply records ``previous`` and, for a prioritization change, the new unassigned
    engine it created.
    """

    analysis = models.ForeignKey(AdvisorAnalysis, on_delete=models.CASCADE, related_name="recommendations")
    domain = models.CharField(max_length=32)
    title = models.CharField(max_length=200)
    rationale = models.TextField(blank=True)
    stats = models.JSONField(default=dict, blank=True)
    impact = models.JSONField(default=dict, blank=True)
    change = models.JSONField(default=dict, blank=True)
    low_effect = models.BooleanField(default=False)
    status = models.CharField(max_length=16, choices=RecommendationStatus.choices,
                              default=RecommendationStatus.PROPOSED)
    apply_available = models.BooleanField(default=False)
    apply_unavailable_reason = models.TextField(blank=True)
    previous = models.JSONField(null=True, blank=True)
    created_engine = models.ForeignKey("pro_prioritization.PrioritizationEngine", null=True, blank=True,
                                       on_delete=models.SET_NULL, related_name="+")
    applied_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    applied_at = models.DateTimeField(null=True, blank=True)
    reverted_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="+")
    reverted_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("Advisor Recommendation")
        ordering = ("id",)

    def __str__(self):
        return f"Advisor recommendation {self.pk} ({self.domain}, {self.status})"


class ThreatModel(models.Model):

    """A named threat model of a feature design on one asset. Each generation is a ThreatModelVersion."""

    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="pro_threat_models")
    name = models.CharField(max_length=200)
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Threat Model")
        ordering = ("-updated_at", "-id")

    def __str__(self):
        return self.name


class ThreatModelVersion(models.Model):

    """
    One generation of a threat model: the design inputs (private media, served by no URL), the run's progress and
    checkpoint, and the assembled result. ``consent_destination`` is the AI provider the user agreed to send the
    design to; a run refuses to start when the configured provider is no longer that one.
    """

    threat_model = models.ForeignKey(ThreatModel, on_delete=models.CASCADE, related_name="versions")
    version = models.PositiveIntegerField()
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    design_text = models.TextField(blank=True)
    design_file = models.FileField(upload_to=UniqueUploadNameProvider("pro_sensei/threat_models"), blank=True)
    diagram = models.FileField(upload_to=UniqueUploadNameProvider("pro_sensei/threat_models"), blank=True)
    consented_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                     related_name="+")
    consented_at = models.DateTimeField(null=True, blank=True)
    consent_destination = models.CharField(max_length=600, blank=True)
    status = models.CharField(max_length=16, choices=ThreatModelStatus.choices, default=ThreatModelStatus.QUEUED)
    stage = models.CharField(max_length=16, choices=ThreatModelStage.choices, default=ThreatModelStage.EXTRACTING)
    checkpoint = models.JSONField(default=dict, blank=True)
    cancel_requested = models.BooleanField(default=False)
    result = models.JSONField(default=dict, blank=True)
    threat_count = models.PositiveIntegerField(null=True, blank=True)
    requirement_count = models.PositiveIntegerField(null=True, blank=True)
    dropped_count = models.PositiveIntegerField(default=0)
    unverified_count = models.PositiveIntegerField(default=0)
    failure_kind = models.CharField(max_length=16, choices=FailureKind.choices, blank=True)
    failure_reason = models.TextField(blank=True)
    test = models.ForeignKey("dojo.Test", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    run = models.ForeignKey(SenseiRun, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Threat Model Version")
        ordering = ("-version",)
        constraints = [
            models.UniqueConstraint(fields=["threat_model", "version"], name="pro_sensei_tm_version_unique"),
        ]

    def __str__(self):
        return f"{self.threat_model_id} v{self.version} ({self.status})"


class ThreatModelFinding(models.Model):

    """The finding a pushed requirement became, keyed by sha256 of its normalised statement."""

    threat_model = models.ForeignKey(ThreatModel, on_delete=models.CASCADE, related_name="finding_links")
    requirement_key = models.CharField(max_length=64)
    finding = models.OneToOneField("dojo.Finding", on_delete=models.CASCADE, related_name="pro_threat_model_link")

    class Meta:
        verbose_name = _("Threat Model Finding")
        constraints = [
            models.UniqueConstraint(fields=["threat_model", "requirement_key"], name="pro_sensei_tm_requirement_unique"),
        ]

    def __str__(self):
        return f"{self.threat_model_id}: {self.requirement_key} -> {self.finding_id}"
