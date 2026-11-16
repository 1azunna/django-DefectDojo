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
