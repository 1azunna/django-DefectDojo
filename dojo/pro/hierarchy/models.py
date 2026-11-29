import uuid

import pghistory
from django.db import models
from django.db.models import F, Q
from django.utils.translation import gettext_lazy as _


class Relationship(models.TextChoices):

    """Pro's link types, with Pro's codes (the ``relationship_code`` of a hierarchy edge)."""

    PARENT = "parent", _("parent")
    CONTAINS = "contains", _("contains")
    DERIVED_FROM = "derived_from", _("derived from")
    DEPLOYS_TO = "deploys_to", _("deploys to")


# Pro's vocabulary (the ``relationships`` array of a tree response), in Pro's order.
RELATIONSHIPS = (
    {"code": Relationship.PARENT, "forward": _("parent"), "reverse": _("child"), "forward_collective": _("parents"),
     "reverse_collective": _("children"),
     "description": _("The source asset is the parent of the target asset.")},
    {"code": Relationship.CONTAINS, "forward": _("contains"), "reverse": _("contained by"),
     "forward_collective": _("contains"), "reverse_collective": _("contained by"),
     "description": _("The source asset contains the target asset (composition).")},
    {"code": Relationship.DERIVED_FROM, "forward": _("derived from"), "reverse": _("base of"),
     "forward_collective": _("derived from"), "reverse_collective": _("bases of"),
     "description": _("The source asset is derived from the target asset (e.g. an image built from a base image).")},
    {"code": Relationship.DEPLOYS_TO, "forward": _("deploys to"), "reverse": _("hosts"),
     "forward_collective": _("deploys to"), "reverse_collective": _("hosts"),
     "description": _("The source asset is deployed onto the target asset (e.g. a service onto a cluster).")},
)

# Findings roll up from target to source over these types only (indirect counts, "Include Child Assets").
ROLLUP = (Relationship.PARENT, Relationship.CONTAINS)


class Origin(models.TextChoices):
    MANUAL = "manual", _("People")
    CONNECTOR = "connector", _("Connector")
    CONTAINER_EVIDENCE = "container_evidence", _("Container evidence")


@pghistory.track(pghistory.InsertEvent(), pghistory.UpdateEvent(), pghistory.DeleteEvent())
class AssetLink(models.Model):

    """
    A typed link from ``source`` to ``target`` (a side table: no column on ``dojo_product``).

    ``parent``: source is the target's parent; an asset has at most one. Deleting either asset deletes only the
    link, so the children of a deleted parent become top-level assets. Loops and the same-Organization rule are
    checked by ``services`` under a per-Organization row lock, not by the database.
    """

    source = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="pro_links_out")
    target = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="pro_links_in")
    relationship = models.CharField(max_length=20, choices=Relationship.choices)
    origin = models.CharField(max_length=24, choices=Origin.choices, default=Origin.MANUAL)
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("Asset Link")
        constraints = [
            models.UniqueConstraint(fields=["source", "target", "relationship"], name="pro_hierarchy_link_unique"),
            models.UniqueConstraint(fields=["target"], condition=Q(relationship="parent"),
                                    name="pro_hierarchy_one_parent"),
            models.CheckConstraint(condition=~Q(source=F("target")), name="pro_hierarchy_link_not_self"),
        ]
        indexes = [models.Index(fields=["relationship", "source"], name="pro_hier_rel_source_idx")]

    def __str__(self):
        return f"{self.source_id} {self.relationship} {self.target_id}"


class PlanStatus(models.TextChoices):

    """Pro's Change Plan states (``/api/v2/hierarchy/plans/``), in Pro's order."""

    DRAFT = "draft", _("Draft")
    APPLYING = "applying", _("Applying")
    APPLIED = "applied", _("Applied")
    FAILED = "failed", _("Failed")
    STALE = "stale", _("Stale")
    DISCARDED = "discarded", _("Discarded")


class PlanSource(models.TextChoices):
    API = "api", _("API")
    CSV = "csv", _("CSV import")
    UNDO = "undo", _("Undo")
    ADVISOR = "advisor", _("Advisor")


# Every change of state is recorded; the operations, the diff and the apply record are left out of the events (up to
# 10,000 operations each), and stay on the plan, which is never edited after its dry run.
@pghistory.track(pghistory.InsertEvent(), pghistory.UpdateEvent(), pghistory.DeleteEvent(),
                 exclude=["ops", "diff", "result", "summary"])
class ChangePlan(models.Model):

    """
    A named list of hierarchy operations, dry-run into ``diff`` when it is created (nothing is written), reviewed,
    then applied as a whole (``plans``). ``ops`` holds the operations with every reference the dry run resolved
    turned into ``{"id": n}``; ``diff`` the per-operation results, errors and effects; ``result`` the record of an
    apply (or the drift that made it stale); ``summary`` the diff's counts, kept apart so lists never load the diff.
    """

    name = models.CharField(max_length=255)
    status = models.CharField(max_length=12, choices=PlanStatus.choices, default=PlanStatus.DRAFT)
    source = models.CharField(max_length=12, choices=PlanSource.choices, default=PlanSource.API)
    ops = models.JSONField(default=list, verbose_name=_("Operations"))
    diff = models.JSONField(default=dict)
    result = models.JSONField(default=dict)
    summary = models.JSONField(default=dict)
    inverse_of = models.ForeignKey("self", null=True, blank=True, on_delete=models.SET_NULL, related_name="+",
                                   verbose_name=_("Undoes"))
    suggestion = models.ForeignKey("pro_hierarchy.HierarchySuggestion", null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="plans")
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    applied_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True, verbose_name=_("Created"))
    apply_started_at = models.DateTimeField(null=True, blank=True, verbose_name=_("Apply started"))
    applied_at = models.DateTimeField(null=True, blank=True, verbose_name=_("Apply finished"))
    updated_at = models.DateTimeField(auto_now=True, verbose_name=_("Updated"))

    class Meta:
        verbose_name = _("hierarchy change plan")
        ordering = ("-created_at", "-id")
        indexes = [
            models.Index(fields=["created_by", "-created_at"], name="pro_hier_plan_creator_idx"),
            models.Index(fields=["applied_by", "-created_at"], name="pro_hier_plan_applier_idx"),
        ]

    def __str__(self):
        return self.name


# --------------------------------------------------------------------------------------------------
# Advisor > Hierarchy (Pro's hierarchy suggestions: rule checks, no AI)
# --------------------------------------------------------------------------------------------------

class SuggestionStatus(models.TextChoices):

    """Pro's HierarchySuggestion.status, in Pro's order."""

    OPEN = "open", _("Open")
    APPLYING = "applying", _("Applying")
    APPLIED = "applied", _("Applied")
    PARTLY_APPLIED = "partly_applied", _("Partly Applied")
    UNDONE = "undone", _("Undone")
    SNOOZED = "snoozed", _("Snoozed")
    DISMISSED = "dismissed", _("Dismissed")
    RESOLVED = "resolved", _("Resolved")


# A check finds a problem (check, target_key) at most once among these: the next run updates it rather than opening
# another. Applied, partly applied, undone and resolved suggestions are history; a problem found again after them is
# a new suggestion that names the old one (reappeared_from).
ACTIVE_SUGGESTION_STATUSES = (SuggestionStatus.OPEN, SuggestionStatus.APPLYING, SuggestionStatus.SNOOZED,
                              SuggestionStatus.DISMISSED)


class ScopeType(models.TextChoices):
    ORGANIZATION = "organization", _("Organization")
    CONNECTOR_CONFIG = "connector_config", _("Connector")
    INSTANCE = "instance", _("Instance")


class Confidence(models.TextChoices):
    HIGH = "high", _("High")
    MEDIUM = "medium", _("Medium")
    INFO = "info", _("Informational")


class DismissReason(models.TextChoices):
    INTENTIONAL = "intentional", _("This is intentional")
    WRONG_GROUPING = "wrong_grouping", _("The grouping is wrong")
    FIX_AT_SOURCE = "fix_at_source", _("We will fix it at the source")


@pghistory.track(pghistory.InsertEvent(), pghistory.UpdateEvent(), pghistory.DeleteEvent(),
                 exclude=["params", "facts", "groups"])
class HierarchySuggestion(models.Model):

    """
    One structural problem a check found, with its fix (``checks``, ``suggestions``). ``groups`` is the fix of an
    actionable suggestion: ``[{"gid", "name", "existing_id", "members": [asset ids]}]``, each group a parent asset the
    plan creates (``existing_id`` null) or reuses, and the assets it places under it. The check's key is stored in the
    ``check`` column (``check_key`` here: a field named ``check`` would hide ``Model.check``).
    """

    check_key = models.CharField(max_length=16, db_column="check")
    check_version = models.PositiveSmallIntegerField(default=1)
    kind = models.CharField(max_length=48)
    status = models.CharField(max_length=16, choices=SuggestionStatus.choices, default=SuggestionStatus.OPEN)
    step = models.PositiveSmallIntegerField(default=1)
    informational = models.BooleanField(default=False)
    scope_type = models.CharField(max_length=16, choices=ScopeType.choices)
    scope_id = models.PositiveIntegerField(null=True, blank=True)
    organization = models.ForeignKey("dojo.Product_Type", null=True, blank=True, on_delete=models.CASCADE,
                                     related_name="+")
    target_key = models.CharField(max_length=255)
    params = models.JSONField(default=dict)
    facts = models.JSONField(default=list)
    groups = models.JSONField(default=list)
    assets_affected = models.PositiveIntegerField(default=0)
    confidence = models.CharField(max_length=8, choices=Confidence.choices, default=Confidence.INFO)
    fallback_title = models.CharField(max_length=255)
    fallback_rationale = models.TextField(blank=True, default="")
    dismiss_reason = models.CharField(max_length=16, choices=DismissReason.choices, blank=True, default="")
    dismiss_note = models.TextField(blank=True, default="")
    remind_at = models.DateTimeField(null=True, blank=True)
    reappeared_from = models.ForeignKey("self", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    status_changed_at = models.DateTimeField(null=True, blank=True)
    status_changed_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                          related_name="+")
    applied = models.JSONField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    last_seen_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("hierarchy suggestion")
        constraints = [
            models.UniqueConstraint(fields=["check_key", "target_key"],
                                    condition=Q(status__in=[str(s) for s in ACTIVE_SUGGESTION_STATUSES]),
                                    name="pro_hier_suggestion_active_unique"),
        ]
        indexes = [
            models.Index(fields=["status", "-assets_affected"], name="pro_hier_sugg_status_idx"),
            models.Index(fields=["organization", "status"], name="pro_hier_sugg_org_idx"),
            models.Index(fields=["scope_type", "scope_id", "status"], name="pro_hier_sugg_scope_idx"),
        ]

    def __str__(self):
        return f"{self.check_key} {self.kind} {self.target_key}"

    @property
    def previewable(self):
        return not self.informational and self.status == SuggestionStatus.OPEN


class SuggestionDraft(models.Model):

    """
    One viewer's review of an actionable suggestion (Pro's HierarchySuggestionDraft): their edits, the review built
    from them, and the advisor change plan the preview dry-ran. Every preview bumps ``revision``; apply names it.
    """

    suggestion = models.ForeignKey(HierarchySuggestion, on_delete=models.CASCADE, related_name="drafts")
    user = models.ForeignKey("dojo.Dojo_User", on_delete=models.CASCADE, related_name="+")
    revision = models.PositiveIntegerField(default=0)
    edits = models.JSONField(default=dict)
    review = models.JSONField(default=dict)
    plan = models.ForeignKey(ChangePlan, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    expires_at = models.DateTimeField()
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["suggestion", "user"], name="pro_hier_draft_unique")]

    def __str__(self):
        return f"{self.suggestion_id} {self.user_id} r{self.revision}"


class HierarchyHealthSettings(models.Model):

    """Pro's HierarchyHealthSettings: the thresholds the checks use, the checks turned off, flat structure. One row."""

    flat_org_min_assets = models.PositiveIntegerField(default=25)
    flat_org_max_parented_percent = models.PositiveSmallIntegerField(default=10)
    dimension_min_coverage_percent = models.PositiveSmallIntegerField(default=60)
    dimension_min_values = models.PositiveSmallIntegerField(default=2)
    dimension_max_values = models.PositiveSmallIntegerField(default=12)
    placement_high_coverage_percent = models.PositiveSmallIntegerField(default=90)
    stale_days = models.PositiveIntegerField(default=90)
    stale_min_age_days = models.PositiveIntegerField(default=30)
    sprawl_min_engagements = models.PositiveIntegerField(default=20)
    duplicate_min_jaccard_percent = models.PositiveSmallIntegerField(default=80)
    duplicate_min_shared_hashes = models.PositiveIntegerField(default=10)
    phone_apply_max_assets = models.PositiveIntegerField(default=50)
    left_out_blocking_percent = models.PositiveSmallIntegerField(default=50)
    debounce_minutes = models.PositiveSmallIntegerField(default=10)
    disabled_checks = models.JSONField(default=list, blank=True)
    flat_structure_instance = models.BooleanField(default=False)
    flat_structure_organizations = models.ManyToManyField("dojo.Product_Type", blank=True, related_name="+")
    notify = models.BooleanField(default=False)
    sensei_names = models.BooleanField(null=True, blank=True)
    # Pro's shadow mode (P8 8.4): the checks run and store suggestions, only superusers see them, nothing is applied.
    shadow_mode = models.BooleanField(default=False)
    shadow_mode_changed_at = models.DateTimeField(null=True, blank=True)
    last_check_at = models.DateTimeField(null=True, blank=True)
    last_sweep_at = models.DateTimeField(null=True, blank=True)
    last_incremental_sweep_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("hierarchy suggestion settings")
        verbose_name_plural = _("hierarchy suggestion settings")

    def __str__(self):
        return "Hierarchy suggestion settings"

    @classmethod
    def load(cls):
        return cls.objects.get_or_create(pk=1)[0]


class LabelVerdict(models.TextChoices):
    RIGHT = "right", _("Right")
    WRONG = "wrong", _("Wrong")
    UNCLEAR = "unclear", _("Unclear")


@pghistory.track(pghistory.InsertEvent(), pghistory.UpdateEvent(), pghistory.DeleteEvent())
class HierarchySuggestionLabel(models.Model):

    """
    A superuser's verdict on whether a check got one suggestion right (Pro's HierarchySuggestionLabel, P8 8.4), for the
    check's precision. One per suggestion: a new label replaces it. ``check_version`` and ``kind`` are the check's and
    the suggestion's when it was labeled; a label counts only while both still hold.
    """

    suggestion = models.OneToOneField(HierarchySuggestion, on_delete=models.CASCADE, related_name="pro_label")
    verdict = models.CharField(max_length=8, choices=LabelVerdict.choices)
    note = models.TextField(blank=True, default="")
    check_version = models.PositiveSmallIntegerField()
    kind = models.CharField(max_length=48)
    labeled_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    labeled_at = models.DateTimeField()

    class Meta:
        verbose_name = _("hierarchy suggestion label")

    def __str__(self):
        return f"{self.suggestion_id} {self.verdict}"


@pghistory.track(pghistory.InsertEvent(), pghistory.DeleteEvent())
class HierarchyPairSuppression(models.Model):

    """
    "These are not copies" for one pair of assets in one Organization (h9 Possible Duplicates, P8 8.4): the pair is
    not suggested again there until someone takes it back. ``low`` is the lower asset id. A pair is marked per
    Organization: assets that move to another Organization are suggested, and marked, there afresh.
    """

    organization = models.ForeignKey("dojo.Product_Type", on_delete=models.CASCADE, related_name="+")
    low = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    high = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    suggestion = models.ForeignKey(HierarchySuggestion, null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("hierarchy pair marked not copies")
        constraints = [
            models.UniqueConstraint(fields=["organization", "low", "high"], name="pro_hier_pair_org_unique"),
            models.CheckConstraint(condition=Q(low__lt=F("high")), name="pro_hier_pair_ordered"),
        ]

    def __str__(self):
        return f"{self.low_id}-{self.high_id}"


class CheckRunStatus(models.TextChoices):
    QUEUED = "queued", _("Queued")
    RUNNING = "running", _("Running")
    COMPLETED = "completed", _("Completed")
    PARTIAL = "partial", _("Partly Completed")
    FAILED = "failed", _("Failed")


class CheckRunTrigger(models.TextChoices):
    CHECK_NOW = "check_now", _("Check Now")
    NIGHTLY = "nightly", _("Nightly")


class HierarchyCheckRun(models.Model):

    """One run of the checks (Check Now or the nightly sweep) over a scope, run by a Celery task (``checks.run``)."""

    scope_type = models.CharField(max_length=16, choices=ScopeType.choices)
    scope_id = models.PositiveIntegerField(null=True, blank=True)
    status = models.CharField(max_length=12, choices=CheckRunStatus.choices, default=CheckRunStatus.QUEUED)
    trigger = models.CharField(max_length=12, choices=CheckRunTrigger.choices, default=CheckRunTrigger.CHECK_NOW)
    requested_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                     related_name="+")
    result = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("hierarchy check run")
        indexes = [models.Index(fields=["scope_type", "scope_id", "-created_at"], name="pro_hier_run_scope_idx")]

    def __str__(self):
        return f"{self.scope_type} {self.scope_id or ''} {self.status}"


# --------------------------------------------------------------------------------------------------
# Edge suggestions (Pro's /api/vue/edge_suggestions: deploys_to from container image evidence)
# --------------------------------------------------------------------------------------------------

class EdgeSuggestionStatus(models.TextChoices):
    SUGGESTED = "suggested", _("Suggested")
    ACCEPTED = "accepted", _("Accepted")
    DISMISSED = "dismissed", _("Dismissed")


class EdgeSuggestion(models.Model):

    """
    A ``deploys_to`` link the container evidence suggests: an image built from ``source`` seen running in ``target``
    (same Organization, no such link yet). Accepting draws the link through ``services.add_link``. ``edges.generate``
    writes these rows from the Attack Surface's container image records.
    """

    source = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    target = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    relationship = models.CharField(max_length=20, choices=Relationship.choices, default=Relationship.DEPLOYS_TO)
    status = models.CharField(max_length=12, choices=EdgeSuggestionStatus.choices,
                              default=EdgeSuggestionStatus.SUGGESTED)
    evidence = models.JSONField(default=list)
    evidence_count = models.PositiveIntegerField(default=0)
    dismiss_reason = models.CharField(max_length=255, blank=True, default="")
    decided_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    decided_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("edge suggestion")
        constraints = [models.UniqueConstraint(fields=["source", "target", "relationship"],
                                               name="pro_hier_edge_suggestion_unique")]

    def __str__(self):
        return f"{self.source_id} {self.relationship} {self.target_id} ({self.status})"


class ArchiveModel(models.TextChoices):

    """What an archive was made from (Pro's Archived page "All Types" filter), top of the hierarchy first."""

    ORGANIZATION = "product_type", _("Organization")
    ASSET = "product", _("Asset")
    ENGAGEMENT = "engagement", _("Engagement")
    TEST = "test", _("Test")
    FINDING = "finding", _("Finding")


class ArchiveState(models.TextChoices):
    ARCHIVING = "archiving", _("Archiving")
    ARCHIVED = "archived", _("Archived")
    RESTORING = "restoring", _("Restoring")


class ArchiveSource(models.TextChoices):
    UI = "ui", _("User Interface")
    API = "api", _("API")


# Audited: the record holds the reason, and its insert, state changes and delete (on restore) stay in the history.
@pghistory.track(pghistory.InsertEvent(), pghistory.UpdateEvent(), pghistory.DeleteEvent(), exclude=["claimed_at"])
class ArchiveRecord(models.Model):

    """
    One archive (``archive``): the rows stamped with ``batch`` in upstream's ``archive_batch`` column. Made from one
    object (``model`` and ``object_id``) and everything under it, or from a set of Findings (``object_id`` empty).
    ``contents`` counts the rows per model at archive time and ``label`` names the object then, so the Archived page
    never reads the archived rows. Deleted once its rows are restored; nothing is ever purged.
    """

    batch = models.UUIDField(unique=True, default=uuid.uuid4, editable=False)
    model = models.CharField(max_length=16, choices=ArchiveModel.choices)
    object_id = models.PositiveIntegerField(null=True, blank=True)
    label = models.CharField(max_length=255, blank=True, default="")
    reason = models.TextField(max_length=1000)
    source = models.CharField(max_length=8, choices=ArchiveSource.choices, default=ArchiveSource.UI)
    state = models.CharField(max_length=12, choices=ArchiveState.choices, default=ArchiveState.ARCHIVING)
    contents = models.JSONField(default=dict)
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    # Set while a background run holds the archive (one run at a time; a claim older than the stall time is taken over).
    claimed_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("archive")
        ordering = ("-created_at", "-id")

    def __str__(self):
        return f"{self.model} {self.object_id or ''} ({self.state})"


class AliasOrigin(models.TextChoices):

    """Who asserted an identity (Pro's origin tags). Only ``user`` is written in this build."""

    USER = "user", _("User")
    CONNECTOR = "connector", _("Connector")
    RULE = "rule", _("Rule")
    IMPORT = "import", _("Import")


@pghistory.track(pghistory.InsertEvent(), pghistory.DeleteEvent())
class AssetAlias(models.Model):

    """
    One identity of an asset (Pro's Asset Identity, ``asset_aliases``): an identifier a source knows the asset by, in a
    namespace and type of ``identity.VOCABULARY``. ``value`` is kept as entered; ``value_key`` is its normalized form
    (``identity.normalize``), unique per namespace and type across the instance, so an identifier resolves to one asset.
    Asserted or withdrawn, never edited.
    """

    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    namespace = models.CharField(max_length=32)
    alias_type = models.CharField(max_length=32)
    value = models.CharField(max_length=500)
    value_key = models.CharField(max_length=500)
    origin = models.CharField(max_length=12, choices=AliasOrigin.choices, default=AliasOrigin.USER)
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("asset identity")
        verbose_name_plural = _("asset identities")
        ordering = ("id",)
        constraints = [
            models.UniqueConstraint(fields=("namespace", "alias_type", "value_key"), name="pro_asset_alias_unique"),
        ]
        indexes = [models.Index(fields=("value_key",), name="pro_asset_alias_key")]

    def __str__(self):
        return f"{self.namespace}:{self.alias_type}:{self.value}"


class FormerNameKind(models.TextChoices):
    ASSET_NAME = "asset_name", _("Asset name")
    ASSET_ORGANIZATION = "asset_organization", _("Previous organization")
    ORGANIZATION_NAME = "organization_name", _("Organization name")


@pghistory.track(pghistory.InsertEvent(), pghistory.DeleteEvent())
class FormerName(models.Model):

    """
    A name an asset or Organization had before (Imports Follow Renames and Moves), written by ``signals`` on a rename
    or move whether or not the switch is on. ``asset_name`` and ``asset_organization`` (the name of the Organization the
    asset left) belong to ``product``; ``organization_name`` belongs to ``product_type``. Followed for
    ``identity.FORMER_NAME_DAYS`` days after ``recorded_at``.
    """

    kind = models.CharField(max_length=20, choices=FormerNameKind.choices)
    name = models.CharField(max_length=255)
    product = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    product_type = models.ForeignKey("dojo.Product_Type", null=True, blank=True, on_delete=models.CASCADE,
                                     related_name="+")
    recorded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("former name")
        ordering = ("-recorded_at", "-id")
        indexes = [models.Index(fields=("kind", "name"), name="pro_former_name_lookup")]

    def __str__(self):
        return f"{self.kind}: {self.name}"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class AssetIdentitySettings(models.Model):

    """Asset Identity instance settings: a singleton (pk=1), changed by superusers only. With no row, the defaults apply."""

    import_name_tolerance = models.BooleanField(
        default=False, verbose_name=_("Imports Follow Renames and Moves"),
        help_text=_("When on, an import or reimport that names an asset or Organization by a former name, or an asset "
                    "by one of its identities, goes into that asset when no asset or Organization has that name now. "
                    "Former names are followed for 180 days. A name several assets had is refused."))
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("asset identity settings")
        verbose_name_plural = _("asset identity settings")

    def __str__(self):
        return "Asset identity settings"
