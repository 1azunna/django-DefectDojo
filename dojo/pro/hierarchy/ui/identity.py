"""
Asset Identity (P8 8.1): the asset's identity page (Pro's Asset Identity widget, with Add Identity and Withdraw) and
the superuser-only Asset Identity settings page holding the Imports Follow Renames and Moves switch (Q13, Q18).
An asset the user cannot view is a 404; adding or withdrawing needs Product_Edit on it (403 otherwise).
"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import ValidationError
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy, ngettext
from django.views.decorators.http import require_http_methods, require_POST

from dojo.pro.hierarchy import identity, queries
from dojo.pro.hierarchy.models import AssetAlias, FormerName, FormerNameKind
from dojo.utils import add_breadcrumb

# Pro's origin tags (AssetIdentityWidget): label, dd-tag colour, icon.
ORIGINS = {
    "user": (gettext_lazy("User"), "ok", "fa-user-pen"),
    "connector": (gettext_lazy("Connector"), "accent", "fa-plug"),
    "rule": (gettext_lazy("Rule"), "medium", "fa-wand-magic-sparkles"),
    "import": (gettext_lazy("Import"), "blue", "fa-file-import"),
}


def _viewable_asset(user, product_id):
    asset = queries.viewable_products(user).select_related("prod_type").filter(id=product_id).first()
    if asset is None:
        raise Http404
    return asset


def origin_tag(origin):
    label, color, icon = ORIGINS.get(origin, (origin or _("Unknown"), "neutral", "fa-circle-question"))
    return {"label": label, "color": color, "icon": icon}


def alias_rows(aliases):
    return [{"alias": alias, "origin": origin_tag(alias.origin),
             "namespace_label": identity.namespace_label(alias.namespace),
             "type_label": identity.type_label(alias.namespace, alias.alias_type),
             "confirm": _('Withdraw "%(value)s"? Sources that resolve this asset by that identifier will fall back to '
                          "matching it by name.") % {"value": alias.value}}
            for alias in aliases]


def summary(count):
    return ngettext("%(count)s identity", "%(count)s identities", count) % {"count": count}


def former_name_rows(asset):
    cutoff = identity.former_name_cutoff()
    kinds = dict(FormerNameKind.choices)
    rows = FormerName.objects.filter(product=asset) | FormerName.objects.filter(
        product_type_id=asset.prod_type_id, kind=FormerNameKind.ORGANIZATION_NAME)
    return [{"name": row.name, "kind": kinds.get(row.kind, row.kind), "recorded_at": row.recorded_at,
             "until": row.recorded_at + timezone.timedelta(days=identity.FORMER_NAME_DAYS),
             "expired": row.recorded_at < cutoff}
            for row in rows.order_by("-recorded_at", "-id")]


@login_required
@require_http_methods(["GET", "POST"])
def asset_identity(request, product_id):
    asset = _viewable_asset(request.user, product_id)
    can_edit = identity.can_edit(request.user, asset)
    form = {"namespace": "", "alias_type": "", "value": "", "error": None}
    if request.method == "POST":
        if not can_edit:
            return render(request, "403.html", {}, status=403)
        form.update({key: request.POST.get(key, "") for key in ("namespace", "alias_type", "value")})
        try:
            identity.add_alias(asset, namespace=form["namespace"], alias_type=form["alias_type"], value=form["value"],
                               user=request.user)
        except ValidationError as error:
            form["error"] = " ".join(error.messages)
            messages.error(request, _("Identity Not Added"))
        else:
            messages.success(request, _("Identity Added"))
            return redirect("pro_asset_identity", product_id=asset.id)
    aliases = list(AssetAlias.objects.filter(product=asset).select_related("created_by"))
    add_breadcrumb(title=asset.name, top_level=True, request=request)
    add_breadcrumb(title=_("Asset Identity"), top_level=False, request=request)
    return render(request, "pro/hierarchy/asset_identity.html", {
        "product": asset, "aliases": alias_rows(aliases), "summary": summary(len(aliases)), "can_edit": can_edit,
        "form": form, "vocabulary": identity.vocabulary()["namespaces"], "former_names": former_name_rows(asset),
        "former_days": identity.FORMER_NAME_DAYS, "tolerance": identity.tolerance_enabled(),
    }, status=400 if form["error"] else 200)


@login_required
@require_POST
def withdraw(request, product_id, alias_id):
    asset = _viewable_asset(request.user, product_id)
    alias = AssetAlias.objects.filter(id=alias_id, product=asset).first()
    if alias is None:
        raise Http404
    if not identity.can_edit(request.user, asset):
        return render(request, "403.html", {}, status=403)
    identity.withdraw_alias(alias)
    messages.success(request, _("Identity Removed"))
    return redirect("pro_asset_identity", product_id=asset.id)


@login_required
@require_http_methods(["GET", "POST"])
def settings_page(request):
    """The Imports Follow Renames and Moves switch (Q13: superusers only, off by default)."""
    if not request.user.is_superuser:
        return render(request, "403.html", {}, status=403)
    if request.method == "POST":
        identity.set_tolerance(request.POST.get("import_name_tolerance") == "on", user=request.user)
        messages.success(request, _("Asset Identity settings saved."))
        return redirect("pro_asset_identity_settings")
    add_breadcrumb(title=_("Asset Identity"), top_level=True, request=request)
    return render(request, "pro/hierarchy/asset_identity_settings.html", {
        "import_name_tolerance": identity.tolerance_enabled(), "former_days": identity.FORMER_NAME_DAYS,
        "settings_all_url": reverse("pro_settings_all"),
    })
