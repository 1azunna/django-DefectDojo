"""
Supply Chain Security pages (spec: ai-sensei.md "Supply Chain Security", Pages).

The settings page (switch, ecosystems, feed state, Sync Now, Evaluate Now) is a superuser's, 404 for anyone else and
for everyone while Locations is off. The License Policies pages are for signed-in users while Locations is on (404
otherwise; the switch does not gate them, so policies can be prepared before the sync is on): the default policy and the policies of assets the viewer can view are listed; the default is
changed by superusers, an asset's by those who may edit the asset (403 when seen but not changeable, 404 when not
seen). Dispatches happen on commit with force_async; GET handlers write nothing.
"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods, require_POST

from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.location.feature import locations_enabled
from dojo.models import Finding
from dojo.pro.archived import live
from dojo.pro.supply_chain import matching
from dojo.pro.supply_chain.api.views import can_change, visible_policies
from dojo.pro.supply_chain.constants import (
    ECOSYSTEMS,
    FEED_LICENSE,
    FEED_SOURCE_URL,
    MAX_FORM_OPTIONS,
    MAX_POLICIES,
    SCAN_TYPE,
)
from dojo.pro.supply_chain.models import LicensePolicy, MalwareFeedState, SupplyChainSettings
from dojo.pro.supply_chain.tasks import evaluate_supply_chain, sync_supply_chain_feed
from dojo.pro.supply_chain.ui.forms import LicensePolicyForm, SettingsForm
from dojo.product.queries import get_authorized_products


def _superuser_gate(request):
    if not (locations_enabled() and request.user.is_superuser):
        raise Http404


def _policies_gate():
    if not locations_enabled():
        raise Http404


def not_checked_count():
    """Components of live assets' active findings whose ecosystem is not known (never matched), in one query."""
    rows = (live(Finding.objects.filter(active=True)).exclude(component_name__isnull=True).exclude(component_name="")
            .exclude(test__test_type__name=SCAN_TYPE)
            .values_list("component_name", "component_version", "file_path", "test__test_type__name",
                         "test__scan_type").distinct())
    return len({(name, version) for name, version, file_path, test_type, scan_type in rows
                if matching.component_ecosystem(scan_type or test_type, file_path) is None
                and matching.component_ecosystem(test_type, file_path) is None})


@login_required
@require_http_methods(["GET", "POST"])
def settings_page(request):
    _superuser_gate(request)
    config = SupplyChainSettings.load()
    form = SettingsForm(request.POST or None, instance=config)
    if request.method == "POST" and form.is_valid():
        saved = form.save(commit=False)
        saved.updated_by = request.user
        saved.save()
        messages.success(request, _("Supply Chain Security is on. The feed syncs every night, or now with Sync Now.")
                         if saved.enabled else _("Supply Chain Security is off."))
        return redirect("pro_supply_chain_settings")
    states = {state.ecosystem: state for state in MalwareFeedState.objects.all()}
    return render(request, "pro/supply_chain/settings.html", {
        "form": form, "settings": config,
        "feeds": [{"ecosystem": ecosystem, "state": states.get(ecosystem), "chosen": ecosystem in config.ecosystems}
                  for ecosystem in ECOSYSTEMS],
        "open_findings": live(Finding.objects.filter(active=True, test__test_type__name=SCAN_TYPE)).count(),
        "not_checked": not_checked_count(),
        "source_url": FEED_SOURCE_URL, "feed_license": FEED_LICENSE,
    })


@login_required
@require_POST
def sync_now(request):
    _superuser_gate(request)
    transaction.on_commit(lambda: dojo_dispatch_task(sync_supply_chain_feed, force_async=True))
    messages.success(request, _("A feed sync was queued. Every asset is evaluated when it finishes."))
    return redirect("pro_supply_chain_settings")


@login_required
@require_POST
def evaluate_now(request):
    _superuser_gate(request)
    user_id = request.user.id
    transaction.on_commit(lambda: dojo_dispatch_task(evaluate_supply_chain, user_id=user_id, force_async=True))
    messages.success(request, _("An evaluation of every asset was queued against the records already synced."))
    return redirect("pro_supply_chain_settings")


@login_required
@require_http_methods(["GET"])
def license_policies(request):
    _policies_gate()
    user = request.user
    rows = list(visible_policies(user).select_related("product").order_by("product_id", "name", "id")[:MAX_POLICIES])
    editable = {row.product_id for row in rows if row.product_id}
    if not user.is_superuser:
        editable = set(get_authorized_products(Permissions.Product_Edit, user).filter(id__in=editable)
                       .values_list("id", flat=True))
    return render(request, "pro/supply_chain/license_policies.html", {
        "rows": [{"policy": row, "editable": user.is_superuser if row.product_id is None else row.product_id in editable}
                 for row in rows],
        "capped": len(rows) >= MAX_POLICIES,
    })


def _form_page(request, policy):
    form = LicensePolicyForm(request.POST or None, instance=policy, user=request.user)
    if request.method == "POST" and form.is_valid():
        saved = form.save(commit=False)
        if saved.pk is None:
            saved.created_by = request.user
        saved.updated_by = request.user
        saved.save()
        messages.success(request, _("The license policy was saved."))
        return redirect("pro_supply_chain_license_policies")
    return render(request, "pro/supply_chain/license_policy_form.html", {
        "form": form, "policy": policy,
        "title": _("Edit License Policy") if policy.pk else _("New License Policy"),
        "assets": list(form.fields["product"].queryset.values_list("id", "name")[:MAX_FORM_OPTIONS]),
    })


def _policy_or_404(request, pk):
    policy = get_object_or_404(visible_policies(request.user).select_related("product"), pk=pk)
    if not can_change(request.user, policy.product):
        raise PermissionDenied
    return policy


@login_required
@require_http_methods(["GET", "POST"])
def license_policy_add(request):
    _policies_gate()
    return _form_page(request, LicensePolicy())


@login_required
@require_http_methods(["GET", "POST"])
def license_policy_edit(request, pk):
    _policies_gate()
    return _form_page(request, _policy_or_404(request, pk))


@login_required
@require_POST
def license_policy_delete(request, pk):
    _policies_gate()
    _policy_or_404(request, pk).delete()
    messages.success(request, _("The license policy was deleted."))
    return redirect("pro_supply_chain_license_policies")
