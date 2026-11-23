"""
AI Governance Policies pages (P7 7.4; spec: ai-sensei.md "AI Governance Policies"), Pro's
/ui/settings/ai-governance-policies.

Shown while Locations is on (the AI Inventory's gate), 404 otherwise. A viewer sees the global policies and the
policies of the organizations and assets they can view; VERDICTS counts verdicts on assets they can view. Changing a
policy needs the right on its scope (superuser for global, Product_Type_Edit for an organization, Product_Edit for an
asset), on the old and the new scope; a policy the viewer cannot see is 404, one they cannot change 403. Saving or
deleting dispatches the re-evaluation of the covered assets on commit; GET handlers write nothing.
"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Count, Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.location.feature import locations_enabled
from dojo.pro.archived import live
from dojo.pro.attack_surface import ai, governance
from dojo.pro.attack_surface.constants import (
    GOVERNANCE_DOCUMENTATION_URL,
    GOVERNANCE_MATCH_TYPES,
    GOVERNANCE_SCOPES,
    MAX_FORM_OPTIONS,
    MAX_GOVERNANCE_POLICIES,
)
from dojo.pro.attack_surface.models import AIGovernancePolicy, AIGovernanceSettings
from dojo.pro.attack_surface.tasks import evaluate_ai_governance
from dojo.pro.attack_surface.ui.forms import GovernancePolicyForm, GovernanceSettingsForm
from dojo.product.queries import get_authorized_products
from dojo.product_type.queries import get_authorized_product_types


def _gate():
    if not locations_enabled():
        raise Http404


def _viewable_products(user):
    return live(get_authorized_products(Permissions.Product_View, user)).order_by().values("id")


def visible_policies(user):
    """The policies ``user`` may see: global ones, and those of organizations and assets they can view."""
    organizations = live(get_authorized_product_types(Permissions.Product_Type_View)).order_by().values("id")
    return AIGovernancePolicy.objects.filter(
        Q(scope="global") | Q(scope="organization", organization__in=organizations)
        | Q(scope="asset", asset__in=_viewable_products(user)))


def can_change(user, scope, organization, asset):
    """Whether ``user`` may create, change or delete a policy with this scope."""
    if scope == "global":
        return user.is_superuser
    if scope == "organization":
        return organization is not None and user_has_permission(user, organization, Permissions.Product_Type_Edit)
    if scope == "asset":
        return asset is not None and user_has_permission(user, asset, Permissions.Product_Edit)
    return False


def _dispatch_on_commit(product_ids, user):
    transaction.on_commit(lambda: dojo_dispatch_task(evaluate_ai_governance, product_ids=product_ids,
                                                     user_id=user.id, force_async=True))


def _union(*scopes):
    """The assets several scopes cover together; None (every asset) when one of them is global."""
    if any(ids is None for ids in scopes):
        return None
    return sorted({product_id for ids in scopes for product_id in ids})


@login_required
@require_GET
def policies(request):
    _gate()
    user = request.user
    rows = list(visible_policies(user).select_related("organization", "asset")
                .annotate(verdict_count=Count("verdicts", filter=Q(verdicts__product__in=_viewable_products(user))))
                .order_by("name", "id")[:MAX_GOVERNANCE_POLICIES])
    organizations = {policy.organization_id for policy in rows if policy.organization_id}
    assets = {policy.asset_id for policy in rows if policy.asset_id}
    if not user.is_superuser:
        organizations = set(get_authorized_product_types(Permissions.Product_Type_Edit)
                            .filter(id__in=organizations).values_list("id", flat=True))
        assets = set(get_authorized_products(Permissions.Product_Edit, user).filter(id__in=assets)
                     .values_list("id", flat=True))
    editable = {"global": lambda _p: user.is_superuser,
                "organization": lambda p: p.organization_id in organizations,
                "asset": lambda p: p.asset_id in assets}
    match_labels = dict(GOVERNANCE_MATCH_TYPES)
    return render(request, "pro/attack_surface/ai_governance.html", {
        "rows": [{"policy": policy, "verdicts": policy.verdict_count, "editable": editable[policy.scope](policy),
                  "match_label": match_labels.get(policy.match_type, policy.match_type),
                  "match_display": ai.CATEGORY_LABELS.get(policy.match_value, policy.match_value)
                  if policy.match_type == "category" else policy.match_value,
                  "decision_label": ai.AUTHORIZATION_LABELS.get(policy.decision, policy.decision),
                  "decision_tag": ai.AUTHORIZATION_TAG.get(policy.decision, "dd-tag--neutral")}
                 for policy in rows],
        "capped": len(rows) >= MAX_GOVERNANCE_POLICIES,
        "settings": AIGovernanceSettings.load(),
        "scopes": dict(GOVERNANCE_SCOPES),
        "kinds": ai.KIND_TILES,
        "ai_package": ai.AI_PACKAGE,
        "documentation_url": GOVERNANCE_DOCUMENTATION_URL,
    })


def _form_page(request, policy):
    user = request.user
    is_new = policy.pk is None
    before = None if is_new else governance.assets_covered_by(policy)
    form = GovernancePolicyForm(request.POST or None, instance=policy, user=user)
    if request.method == "POST" and form.is_valid():
        saved = form.save(commit=False)
        if saved.pk is None:
            saved.created_by = user
        saved.updated_by = user
        saved.save()
        after = governance.assets_covered_by(saved)
        _dispatch_on_commit(after if is_new else _union(before, after), user)
        messages.success(request, _("The policy was saved. Matching components are re-evaluated in the background."))
        return redirect("pro_ai_governance_policies")
    organizations = list(form.fields["organization"].queryset.values_list("id", "name")[:MAX_FORM_OPTIONS])
    assets = list(form.fields["asset"].queryset.values_list("id", "name")[:MAX_FORM_OPTIONS])
    return render(request, "pro/attack_surface/ai_governance_form.html", {
        "form": form, "policy": policy,
        "title": _("Edit AI Governance Policy") if policy.pk else _("New AI Governance Policy"),
        "organizations": organizations, "assets": assets,
        "categories": ai.CATEGORIES, "providers": ai.PROVIDERS,
    })


@login_required
@require_http_methods(["GET", "POST"])
def policy_add(request):
    _gate()
    return _form_page(request, AIGovernancePolicy())


@login_required
@require_http_methods(["GET", "POST"])
def policy_edit(request, pk):
    _gate()
    policy = get_object_or_404(visible_policies(request.user).select_related("organization", "asset"), pk=pk)
    if not can_change(request.user, policy.scope, policy.organization, policy.asset):
        raise PermissionDenied
    return _form_page(request, policy)


@login_required
@require_POST
def policy_delete(request, pk):
    _gate()
    policy = get_object_or_404(visible_policies(request.user).select_related("organization", "asset"), pk=pk)
    if not can_change(request.user, policy.scope, policy.organization, policy.asset):
        raise PermissionDenied
    covered = governance.assets_covered_by(policy)
    policy.delete()
    _dispatch_on_commit(covered, request.user)
    messages.success(request, _("The policy was deleted. Components it decided are re-evaluated in the background."))
    return redirect("pro_ai_governance_policies")


@login_required
@require_POST
def evaluate(request):
    _gate()
    if not request.user.is_superuser:
        raise PermissionDenied
    _dispatch_on_commit(None, request.user)
    messages.success(request, _("A re-evaluation of every asset was queued. Verdicts and Findings update as it "
                                "finishes."))
    return redirect("pro_ai_governance_policies")


@login_required
@require_POST
def save_settings(request):
    _gate()
    if not request.user.is_superuser:
        raise PermissionDenied
    form = GovernanceSettingsForm(request.POST, instance=AIGovernanceSettings.load())
    if form.is_valid():
        saved = form.save(commit=False)
        saved.updated_by = request.user
        saved.save()
        _dispatch_on_commit(None, request.user)
        messages.success(request, _("Components needing review now raise Info Findings as they are evaluated.")
                         if saved.needs_review_findings else _("Components needing review no longer raise Findings."))
    return redirect("pro_ai_governance_policies")
