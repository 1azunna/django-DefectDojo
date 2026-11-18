"""Authorization-scoped querysets for the Sensei pages."""
from django.db.models import Count, Exists, F, OuterRef, Prefetch, Q, Sum
from django.utils.translation import gettext as _

from dojo.authorization.authorization import user_has_global_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.pro.archived import live
from dojo.pro.remediation.constants import ActionStatus, Rule, SourceCategory
from dojo.pro.remediation.models import RemediationAction
from dojo.pro.remediation.queries import authorized_actions
from dojo.pro.sensei.constants import OPEN_FIX_STATUSES, FixStatus, RepositoryStatus
from dojo.pro.sensei.models import FixCandidate, SenseiRepository, SenseiRun
from dojo.product.queries import get_authorized_products


def authorized_repositories(user):
    return (SenseiRepository.objects
            .filter(product__in=live(get_authorized_products(Permissions.Product_View, user)))
            .select_related("product__prod_type", "product__pro_sensei_settings")
            .order_by("full_name", "id"))


def editable_products(user):
    return live(get_authorized_products(Permissions.Product_Edit, user))


def repository_rows(repositories, user, ai_settings) -> list[dict]:
    """One dict per repository with the per-row flags the Targets tab needs, without a query per row."""
    from dojo.pro.sensei.services import asset_opted_in  # noqa: PLC0415 -- services imports this module

    repositories = list(repositories)
    editable = set()
    if user_has_global_permission(user, Permissions.Product_Edit):
        editable = set(editable_products(user).filter(id__in={r.product_id for r in repositories})
                       .values_list("id", flat=True))
    return [{"repo": repo, "opted_in": asset_opted_in(repo.product, ai_settings),
             "can_edit": repo.product_id in editable} for repo in repositories]


# ---------------------------------------------------------------------------
# Fix agent (#37)
# ---------------------------------------------------------------------------

def _open_fix_exists():
    return Exists(FixCandidate.objects.filter(action=OuterRef("pk"), status__in=list(OPEN_FIX_STATUSES)))


def _active_repo_exists():
    return Exists(SenseiRepository.objects.filter(product=OuterRef("product"), status=RepositoryStatus.ACTIVE)
                  .filter(SenseiRepository.credentialed_q()))


def _open_actions(user):
    return authorized_actions(user).filter(suppressed=False).exclude(status=ActionStatus.COMPLETE)


def _opted_in_q(ai_settings):
    from dojo.pro.sensei.services import destination_label  # noqa: PLC0415 -- services imports this module

    if not ai_settings.is_configured:
        return Q(pk__in=[])
    return Q(product__pro_sensei_settings__fixes_enabled=True,
             product__pro_sensei_settings__egress_destination=destination_label(ai_settings))


def fix_candidates(user, ai_settings, *, search=""):
    """Open SCA dependency upgrades on opted-in assets with an active repository and no open fix."""
    qs = (_open_actions(user)
          .filter(rule=Rule.COMPONENT, source_category=SourceCategory.SCA)
          .filter(_opted_in_q(ai_settings))
          .filter(_active_repo_exists())
          .exclude(_open_fix_exists()))
    if search:
        qs = qs.filter(Q(title__icontains=search) | Q(component_name__icontains=search)
                       | Q(product__name__icontains=search))
    return (qs.select_related("product")
            .prefetch_related(Prefetch("product__pro_sensei_repositories", to_attr="sensei_active_repositories",
                                       queryset=SenseiRepository.objects.filter(status=RepositoryStatus.ACTIVE)
                                       .filter(SenseiRepository.credentialed_q()).order_by("full_name")))
            .order_by("severity_rank", F("max_priority").desc(nulls_last=True), "id"))


def exclusions(user, ai_settings) -> list[tuple[str, int]]:
    """Why open actions are not candidates, one aggregate: (reason, count) for each reason with a count."""
    upgrade = Q(rule=Rule.COMPONENT, source_category=SourceCategory.SCA)
    editable = Q(product__in=live(get_authorized_products(Permissions.Product_Edit, user)))
    counts = (_open_actions(user)
              .annotate(has_repo=_active_repo_exists(), has_open_fix=_open_fix_exists())
              .aggregate(
                  not_upgrade=Count("pk", filter=~upgrade),
                  no_repo=Count("pk", filter=upgrade & Q(has_repo=False)),
                  not_opted=Count("pk", filter=upgrade & Q(has_repo=True) & ~_opted_in_q(ai_settings)),
                  in_progress=Count("pk", filter=upgrade & Q(has_open_fix=True)),
                  not_editable=Count("pk", filter=upgrade & ~editable)))
    labels = (("no_repo", _("no linked repository")), ("not_opted", _("asset not opted in")),
              ("in_progress", _("fix already in progress")), ("not_editable", _("you cannot edit the asset")),
              ("not_upgrade", _("not a dependency upgrade")))
    return [(label, counts[key]) for key, label in labels if counts[key]]


def authorized_fixes(user):
    return (FixCandidate.objects.filter(product__in=live(get_authorized_products(Permissions.Product_View, user)))
            .select_related("action", "product", "repository", "requested_by", "reviewed_by"))


def authorized_runs(user):
    visible = Q(product__in=live(get_authorized_products(Permissions.Product_View, user)))
    if user.is_superuser:
        visible |= Q(product__isnull=True)
    return SenseiRun.objects.filter(visible).order_by("-created_at", "-id")


def fix_impact(user) -> dict:
    fixes = FixCandidate.objects.filter(product__in=live(get_authorized_products(Permissions.Product_View, user)))
    totals = fixes.aggregate(opened=Count("pk", filter=~Q(pr_url="")),
                             merged=Count("pk", filter=Q(status=FixStatus.PR_MERGED)))
    merged_actions = fixes.filter(status=FixStatus.PR_MERGED).values("action_id")
    open_left = (RemediationAction.objects.filter(pk__in=merged_actions)
                 .aggregate(n=Sum("open_findings"))["n"] or 0)
    top = list(fixes.filter(status=FixStatus.PR_MERGED).values("product__name")
               .annotate(merged=Count("pk")).order_by("-merged", "product__name")[:5])
    return {**totals, "open_left": open_left, "top_assets": top}


# ---------------------------------------------------------------------------
# Threat Modeling
# ---------------------------------------------------------------------------

def authorized_threat_models(user):
    from dojo.pro.sensei.models import ThreatModel  # noqa: PLC0415 -- keeps this module's import list short

    return (ThreatModel.objects.filter(product__in=live(get_authorized_products(Permissions.Product_View, user)))
            .select_related("product"))


def threat_model_rows(user):
    """The Threat Models table: the latest version's number, counts and time, and the linked findings, per row."""
    from django.db.models import Subquery  # noqa: PLC0415

    from dojo.pro.sensei.models import ThreatModelFinding, ThreatModelVersion  # noqa: PLC0415

    latest = ThreatModelVersion.objects.filter(threat_model=OuterRef("pk")).order_by("-version")
    done = latest.filter(status="success")
    findings = (ThreatModelFinding.objects.filter(threat_model=OuterRef("pk")).order_by().values("threat_model")
                .annotate(n=Count("pk")).values("n"))
    return (authorized_threat_models(user)
            .annotate(latest_version=Subquery(latest.values("version")[:1]),
                      latest_status=Subquery(latest.values("status")[:1]),
                      threats=Subquery(done.values("threat_count")[:1]),
                      requirements=Subquery(done.values("requirement_count")[:1]),
                      generated=Subquery(done.values("finished_at")[:1]),
                      findings=Subquery(findings))
            .order_by("-updated_at", "-id"))


def threat_model_activity(user):
    from dojo.pro.sensei.models import ThreatModelVersion  # noqa: PLC0415

    return (ThreatModelVersion.objects
            .filter(threat_model__product__in=live(get_authorized_products(Permissions.Product_View, user)))
            .select_related("threat_model__product").order_by("-created_at", "-id"))
