"""
The LDAP settings page (Pro's ``/ui/settings/ldap``, BETA), Test Connection and Validate Config. Superusers only;
every change is audited (pghistory on IdentityProviderConfig, the bind password excluded). No view here contacts the
directory: Test Connection is a Celery task, and Validate Config checks the posted values only.
"""
from functools import wraps

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods, require_POST

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.identity import providers, tasks
from dojo.pro.identity.sso import ldap_auth, services, validate
from dojo.pro.identity.ui import sso_views
from dojo.pro.identity.ui.forms import LdapAttributeMappingFormSet, LdapSettingsForm
from dojo.utils import add_breadcrumb

GROUPS_UNAVAILABLE = _("Groups grant no access while this instance runs legacy authorization.")
DEFAULT_MAPPING = [{"claim": "uid", "field": "username"}, {"claim": "mail", "field": "email"},
                   {"claim": "givenName", "field": "first_name"}, {"claim": "sn", "field": "last_name"}]


def _superuser_required(view):
    @wraps(view)
    def wrapped(request, *args, **kwargs):
        if not request.user.is_superuser:
            raise PermissionDenied
        return view(request, *args, **kwargs)
    return wrapped


def _mapping_initial(row):
    return list(row.get("claim_mapping") or []) if row else DEFAULT_MAPPING


@require_http_methods(["GET", "POST"])
@_superuser_required
def ldap_settings(request):
    row = ldap_auth.saved_row()
    form = LdapSettingsForm(row, request.POST or None)
    mappings = LdapAttributeMappingFormSet(request.POST or None, prefix="claims", initial=_mapping_initial(row))
    if request.method == "POST":
        if form.is_valid() and mappings.is_valid():
            services.save_ldap(form.values(), bind_password=form.cleaned_data["bind_password"],
                               attribute_mapping=mappings.mappings(), enabled=form.cleaned_data["enabled"],
                               user=request.user)
            messages.add_message(request, messages.SUCCESS, _("LDAP settings saved."), extra_tags="alert-success")
            return redirect("pro_sso_ldap_settings")
        messages.add_message(request, messages.ERROR, _("The settings were not saved. Check the highlighted fields."),
                             extra_tags="alert-danger")
    state = providers.get_provider(ldap_auth.LDAP)
    title = _("LDAP Settings")
    add_breadcrumb(title=title, top_level=True, request=request)
    return render(request, "pro/identity/ldap_settings.html", {
        "spec": state.spec, "state": state, "title": title, "form": form, "claims": mappings,
        "missing": ldap_auth.missing_requirements(), "secret_saved": ldap_auth.has_bind_password(row),
        "connection_test": ldap_auth.values(row).get("connection_test") or {},
        "groups_unavailable": GROUPS_UNAVAILABLE,
        "group_mapping": sso_views.group_mapping_context(state.spec),
    })


@require_POST
@_superuser_required
def ldap_test_connection(request):
    """Test the saved configuration, in Celery (never in this request)."""
    if not ldap_auth.saved_row():
        messages.add_message(request, messages.ERROR, _("Save the LDAP settings first."), extra_tags="alert-danger")
    else:
        transaction.on_commit(lambda: dojo_dispatch_task(tasks.check_ldap_connection, force_async=True))
        messages.add_message(request, messages.SUCCESS, _("The connection is being tested in the background. Refresh "
                                                          "this page in a moment."), extra_tags="alert-success")
    return redirect("pro_sso_ldap_settings")


def validate_ldap(request):
    """Validate Config for LDAP: the posted values, without saving and without contacting the directory."""
    run = validate.Run()
    row = ldap_auth.saved_row()
    form = LdapSettingsForm(row, request.POST)
    form.is_valid()
    data = getattr(form, "cleaned_data", {})
    mappings = LdapAttributeMappingFormSet(request.POST, prefix="claims")
    fields = {m["field"] for m in mappings.mappings()} if mappings.is_valid() else set()
    if ldap_auth.missing_requirements():
        run.add(_("Libraries"), validate.ERROR, _("Not installed: python-ldap. The image must be rebuilt with the "
                                                  "pinned requirements."))
    else:
        run.add(_("Libraries"), validate.OK, _("python-ldap is installed."))
    for name, errors in form.errors.items():
        label = form.fields[name].label if name in form.fields else _("Settings")
        run.add(label, validate.ERROR, " ".join(errors))
    if data.get("server_uri") and "server_uri" not in form.errors:
        transport = (_("StartTLS") if data.get("start_tls") and data["server_uri"].startswith("ldap://") else
                     _("LDAPS") if data["server_uri"].startswith("ldaps://") else _("Plain LDAP to a private host"))
        run.add(_("Server URI"), validate.OK, transport)
    if data.get("user_search_filter") and "user_search_filter" not in form.errors:
        run.add(_("User Search Filter"), validate.OK, _("The username is escaped before it is put in the filter."))
    for error in mappings.non_form_errors():
        run.add(_("User Attribute Mapping"), validate.ERROR, str(error))
    if fields:
        if "email" not in fields:
            run.add(_("User Attribute Mapping"), validate.WARNING, _("No attribute is mapped to Email: existing "
                                                                     "accounts can never be linked."))
        run.add(_("User Attribute Mapping"), validate.OK, _("%(n)s attribute(s) mapped.") % {"n": len(fields)})
    run.add(_("Connection"), validate.WARNING, _("Not contacted here. Save, then use Test Connection: it runs in the "
                                                 "background."))
    return JsonResponse({"checks": run.checks})
