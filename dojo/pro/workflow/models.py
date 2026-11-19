"""
Mitigation Policies and Dedupe Pools (Pro: Settings > Finding Workflow).

``MitigationPolicy``         a named statement of how to remediate a finding: steps, checks, people to inform. At
                             most one is the default, which new findings and findings without a policy receive.
``FindingMitigationPolicy``  side table: the policy of one finding (``Finding.pro_mitigation_policy``). No column on
                             dojo_finding. Deleting a policy deletes its rows, so its findings have no policy.

A policy is guidance only: nothing here reads or changes a finding's status, SLA or risk acceptance.

``DedupePool``               a named group of assets whose findings deduplicate against each other, and where their
                             originals collect (``originals_policy``, ``designated_product``).
``DedupePoolMembership``     side table: one asset in one pool for one matching kind. An asset is in at most one pool
                             per kind. Deleting a pool or an asset deletes its rows. No column on dojo_product.

What a pool changes, and how deduplication reads it, is in ``dojo/pro/workflow/dedupe.py``.

``MatchingOverride``         Matching Configuration: the hash fields a superuser chose for one tool, in place of
                             DefectDojo's ``HASHCODE_FIELDS_PER_SCANNER`` entry. No row, no change: the tool hashes
                             exactly as DefectDojo does. Read by ``dojo/pro/workflow/matching.py``.
``RehashRun``                one background recompute of a tool's stored hashes after its fields changed, with its
                             progress (``matching.run_rehash``).

Every model except ``RehashRun`` (a progress row) is tracked by pghistory, so the Audit Log lists every change.
"""
import pghistory
from django.db import models
from django.utils.translation import gettext_lazy as _

from dojo.pro.workflow.constants import POOL_NAME_MAX_LENGTH, TITLE_MAX_LENGTH

_AUDIT_META = {
    "indexes": [
        models.Index(fields=["pgh_created_at"]),
        models.Index(fields=["pgh_label"]),
        models.Index(fields=["pgh_context_id"]),
    ],
}


def _tracked(model):
    return pghistory.track(
        pghistory.InsertEvent(),
        pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
        pghistory.DeleteEvent(),
        meta=_AUDIT_META,
    )(model)


@_tracked
class MitigationPolicy(models.Model):
    title = models.CharField(_("Title"), max_length=TITLE_MAX_LENGTH, unique=True,
                             help_text=_("A brief description of the mitigation policy. Shown on findings and in "
                                         "finding filters."))
    description = models.TextField(_("Description"), help_text=_(
        "The detailed description of the policy, including how to mitigate the finding and any stakeholders to "
        "inform. Markdown is supported."))
    is_default = models.BooleanField(_("Default"), default=False, help_text=_(
        "Whether this policy is the default policy for findings where no policy is specified. Only one policy is "
        "the default: making this one the default clears the previous one."))
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("id",)
        verbose_name = _("Mitigation Policy")
        verbose_name_plural = _("Mitigation Policies")
        constraints = [
            models.UniqueConstraint(fields=["is_default"], condition=models.Q(is_default=True),
                                    name="pro_workflow_single_default_policy"),
        ]

    def __str__(self):
        return self.title

    def validate_constraints(self, exclude=None):
        # Forms never reject a second default: saving one clears the previous default (services.save_policy), and the
        # single-default constraint still guards the table.
        return super().validate_constraints(exclude={*(exclude or ()), "is_default"})


@_tracked
class FindingMitigationPolicy(models.Model):
    finding = models.OneToOneField("dojo.Finding", on_delete=models.CASCADE, primary_key=True,
                                   related_name="pro_mitigation_policy")
    policy = models.ForeignKey(MitigationPolicy, on_delete=models.CASCADE, related_name="finding_rows")
    # Who chose it; empty when the default was applied automatically.
    set_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Finding Mitigation Policy")
        verbose_name_plural = _("Finding Mitigation Policies")
        indexes = [models.Index(fields=["policy"], name="pro_wf_fmp_policy")]

    def __str__(self):
        return f"{self.finding_id} -> {self.policy_id}"


class MatchingKind(models.TextChoices):
    SAME_TOOL = "same_tool", _("Same Tool")
    CROSS_TOOL = "cross_tool", _("Cross Tool")


class OriginalsPolicy(models.TextChoices):
    OLDEST = "oldest", _("Oldest Finding Wins")
    DESIGNATED_THEN_OLDEST = "designated_then_oldest", _("Designated Asset, Then Oldest")


class MembershipOrigin(models.TextChoices):
    USER = "user", _("By Hand")
    SUBTREE = "subtree", _("From Parent")
    RULE = "rule", _("By Rule")


@_tracked
class DedupePool(models.Model):
    name = models.CharField(_("Name"), max_length=POOL_NAME_MAX_LENGTH, unique=True)
    description = models.TextField(_("Why these deduplicate together"), blank=True, default="")
    originals_policy = models.CharField(_("Original Placement"), max_length=32, choices=OriginalsPolicy.choices,
                                        default=OriginalsPolicy.OLDEST)
    # Must be a member when the placement is designated (services.set_placement); cleared when it leaves the pool.
    designated_product = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.SET_NULL,
                                           related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("name", "id")
        verbose_name = _("Dedupe Pool")
        verbose_name_plural = _("Dedupe Pools")

    def __str__(self):
        return self.name


@_tracked
class DedupePoolMembership(models.Model):
    pool = models.ForeignKey(DedupePool, on_delete=models.CASCADE, related_name="memberships")
    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    kind = models.CharField(_("Matching Kind"), max_length=16, choices=MatchingKind.choices,
                            default=MatchingKind.SAME_TOOL)
    origin = models.CharField(_("Added By"), max_length=16, choices=MembershipOrigin.choices,
                              default=MembershipOrigin.USER)
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("Dedupe Pool Membership")
        verbose_name_plural = _("Dedupe Pool Memberships")
        constraints = [
            models.UniqueConstraint(fields=["product", "kind"], name="pro_wf_dedupe_one_pool_per_kind"),
        ]
        indexes = [models.Index(fields=["pool", "kind"], name="pro_wf_dedupe_pool_kind")]

    def __str__(self):
        return f"{self.pool_id}:{self.kind}:{self.product_id}"


class RehashStatus(models.TextChoices):
    QUEUED = "queued", _("Queued")
    RUNNING = "running", _("Running")
    COMPLETED = "completed", _("Completed")
    FAILED = "failed", _("Failed")


class RehashPhase(models.TextChoices):
    HASH = "hash", _("Recomputing hashes")
    DEDUPE = "dedupe", _("Deduplicating")


@_tracked
class MatchingOverride(models.Model):
    # The tool, by the name DefectDojo's HASHCODE_FIELDS_PER_SCANNER uses (a test type name or scan type), like Pro's
    # dedupe_specs.scan_type: the settings are keyed by name and a Test_Type row need not exist for every tool.
    scan_type = models.CharField(_("Tool"), max_length=200, unique=True)
    hash_fields = models.JSONField(_("Hash Fields"), default=list)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("scan_type",)
        verbose_name = _("Matching Override")
        verbose_name_plural = _("Matching Overrides")

    def __str__(self):
        return self.scan_type


class RehashRun(models.Model):
    scan_type = models.CharField(_("Tool"), max_length=200)
    kind = models.CharField(_("Matching Kind"), max_length=16, choices=MatchingKind.choices,
                            default=MatchingKind.SAME_TOOL)
    status = models.CharField(_("Status"), max_length=16, choices=RehashStatus.choices, default=RehashStatus.QUEUED)
    phase = models.CharField(_("Phase"), max_length=16, choices=RehashPhase.choices, default=RehashPhase.HASH)
    # The hash fields the run recomputes with (None: DefectDojo's own), and the generation a later save bumps so the
    # tasks of the replaced definition stop.
    hash_fields = models.JSONField(_("Hash Fields"), null=True, blank=True)
    generation = models.PositiveIntegerField(default=1)
    cursor = models.BigIntegerField(default=0)  # the last finding id of the current phase that is done
    batches_done = models.PositiveIntegerField(default=0)
    batches_total = models.PositiveIntegerField(default=0)
    hashed = models.PositiveIntegerField(default=0)
    changed = models.PositiveIntegerField(default=0)
    marked = models.PositiveIntegerField(default=0)
    error = models.CharField(max_length=200, blank=True, default="")
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)
    finished = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-created", "-id")
        verbose_name = _("Rehash Run")
        verbose_name_plural = _("Rehash Runs")
        constraints = [
            models.UniqueConstraint(fields=["scan_type", "kind"], condition=models.Q(status__in=["queued", "running"]),
                                    name="pro_wf_one_active_rehash_per_tool"),
        ]

    def __str__(self):
        return f"{self.scan_type}:{self.kind}:{self.status}"
