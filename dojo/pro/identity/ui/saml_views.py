"""
The SAML settings page (Pro's ``/ui/settings/saml``), its ``initial`` contract, the SP key pair actions, the metadata
refresh and Validate Config. Superusers only; every change is audited (pghistory on IdentityProviderConfig and
SamlIdpMetadata, the private key excluded).
"""
from functools import wraps

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.identity import providers, tasks
from dojo.pro.identity.sso import saml, saml_metadata, services, validate
from dojo.pro.identity.ui import sso_views
from dojo.pro.identity.ui.forms import SamlAttributeMappingFormSet, SamlKeyPairForm, SamlSettingsForm
from dojo.utils import add_breadcrumb

GROUPS_UNAVAILABLE = _("Groups grant no access while this instance runs legacy authorization.")
SLO_UNAVAILABLE = _("Single Logout is not built in this instance: signing out of DefectDojo does not sign out of the "
                    "identity provider.")
DEBUG_UNAVAILABLE = _("Use Capture raw responses on the SAML Login Attempts card: it keeps each attempt's details, "
                      "redacted, for an hour.")
ASSERTIONS_ALWAYS = _("Always on: an unsigned assertion is never accepted.")


def _superuser_required(view):
    @wraps(view)
    def wrapped(request, *args, **kwargs):
        if not request.user.is_superuser:
            raise PermissionDenied
        return view(request, *args, **kwargs)
    return wrapped


def _mapping_initial(row):
    return list((row or {}).get("claim_mapping") or [])


def _metadata_record():
    from dojo.pro.identity.models import SamlIdpMetadata  # noqa: PLC0415 -- lazy import, app registry

    return SamlIdpMetadata.objects.filter(pk=1).only("source", "url", "fetched_at", "error", "error_at",
                                                     "sha256").first()


@require_http_methods(["GET", "POST"])
@_superuser_required
def saml_settings(request):
    row = saml.saved_row()
    form = SamlSettingsForm(row, request.POST or None, request.FILES or None)
    mappings = SamlAttributeMappingFormSet(request.POST or None, prefix="claims", initial=_mapping_initial(row))
    if request.method == "POST":
        if form.is_valid() and mappings.is_valid():
            services.save_saml(form.values(), attribute_mapping=mappings.mappings(),
                               enabled=form.cleaned_data["enabled"], metadata=form.cleaned_data["metadata"],
                               user=request.user)
            messages.add_message(request, messages.SUCCESS, _("SAML settings saved."), extra_tags="alert-success")
            return redirect("pro_sso_saml_settings")
        messages.add_message(request, messages.ERROR, _("The settings were not saved. Check the highlighted fields."),
                             extra_tags="alert-danger")
    state = providers.get_provider(saml.SAML)
    title = _("SAML Settings")
    add_breadcrumb(title=title, top_level=True, request=request)
    saved = saml.values(row)
    return render(request, "pro/identity/saml_settings.html", {
        "spec": state.spec, "state": state, "title": title, "form": form, "claims": mappings,
        "sp_urls": saml.sp_urls(request), "missing": saml.missing_requirements(),
        "idp": saved.get("idp") or {}, "metadata": _metadata_record(),
        "key_pair": saml.certificate_facts(saved.get("sp_certificate", "")) if saml.has_key_pair(row) else {},
        "key_source": saved.get("sp_key_source", ""), "key_form": SamlKeyPairForm(),
        "groups_unavailable": GROUPS_UNAVAILABLE,
        "group_mapping": sso_views.group_mapping_context(state.spec), "slo_unavailable": SLO_UNAVAILABLE,
        "debug_unavailable": DEBUG_UNAVAILABLE, "assertions_always": ASSERTIONS_ALWAYS,
    })


@require_GET
@_superuser_required
def saml_settings_data(request):
    """Pro's ``saml_settings/initial`` contract. Never a key; the metadata document is not returned either."""
    row = saml.saved_row()
    saved = saml.values(row)
    metadata = _metadata_record()
    return JsonResponse({
        "default": {
            "name_format_choices": [{"value": value, "label": str(label)} for value, label in saml.NAME_ID_FORMATS],
            "user_attribute_choices": [{"value": value, "label": str(label)} for value, label in providers.CLAIM_FIELDS],
        },
        "initial": {
            "entity_id": saved.get("entity_id", ""), "saml_button_text": saved.get("button_text", ""),
            "saml_logout_url": "", "required_attributes": saved.get("required_attributes", ""),
            "name_id_format": saved.get("name_id_format", ""),
            "attribute_mapping": [{"saml_attribute": m["claim"], "user_attribute": m["field"]}
                                  for m in (row or {}).get("claim_mapping") or ()],
            "create_unknown_user": bool(saved.get("create_unknown_user")),
            "use_mapped_username": bool(saved.get("use_mapped_username")),
            "allow_unknown_attributes": bool(saved.get("allow_unknown_attributes")),
            "assertions_signed": True, "responses_signed": bool(saved.get("responses_signed")),
            "logout_requests_signed": False,
            "force_authentication": bool(saved.get("force_authentication", True)),
            "saml_enabled": bool(row and row["enabled"]), "saml_debug_enabled": False,
            "saml_metadata": saved.get("metadata_url") or None,
            "saml_group_mapping_enabled": False, "saml_group_filter": None, "saml_group_attribute_name": None,
        },
        "sp_urls": saml.sp_urls(request),
        "local_metadata_exists": bool(metadata is not None and metadata.source == "local" and metadata.sha256),
    })


@require_POST
@_superuser_required
def saml_key_pair(request):
    """``action``: generate (a new RSA 3072 pair), upload (``private_key`` and ``certificate``, PEM) or remove."""
    action = request.POST.get("action")
    if action == "generate":
        key_pem, certificate_pem = saml.generate_key_pair(saml.values().get("entity_id") or request.get_host())
        services.save_saml_key_pair(key_pem, certificate_pem, source="generated", user=request.user)
        messages.add_message(request, messages.SUCCESS, _("A new SP key pair was generated. Give the identity "
                                                          "provider the SP metadata again."),
                             extra_tags="alert-success")
    elif action == "upload":
        form = SamlKeyPairForm(request.POST)
        if form.is_valid():
            services.save_saml_key_pair(form.cleaned_data["private_key"], form.cleaned_data["certificate"],
                                        source="uploaded", user=request.user)
            messages.add_message(request, messages.SUCCESS, _("The SP key pair was saved."),
                                 extra_tags="alert-success")
        else:
            errors = " ".join(str(e) for errors in form.errors.values() for e in errors)
            messages.add_message(request, messages.ERROR, _("The key pair was not saved: %(errors)s")
                                 % {"errors": errors}, extra_tags="alert-danger")
    elif action == "remove":
        services.remove_saml_key_pair(user=request.user)
        messages.add_message(request, messages.SUCCESS, _("The SP key pair was removed."), extra_tags="alert-success")
    else:
        messages.add_message(request, messages.ERROR, _("Unknown action."), extra_tags="alert-danger")
    return redirect("pro_sso_saml_settings")


@require_POST
@_superuser_required
def saml_refresh_metadata(request):
    """Fetch the Remote SAML Metadata again, in Celery (never in this request)."""
    if saml.values().get("use_local_metadata") or not saml.values().get("metadata_url"):
        messages.add_message(request, messages.ERROR, _("No Remote SAML Metadata URL is saved."),
                             extra_tags="alert-danger")
    else:
        transaction.on_commit(lambda: dojo_dispatch_task(tasks.refresh_saml_metadata, force_async=True))
        messages.add_message(request, messages.SUCCESS, _("The metadata is being fetched in the background. Refresh "
                                                          "this page in a moment."), extra_tags="alert-success")
    return redirect("pro_sso_saml_settings")


def validate_saml(request):
    """Validate Config for SAML: the posted values, without saving and without fetching anything."""
    run = validate.Run()
    row = saml.saved_row()
    form = SamlSettingsForm(row, request.POST, request.FILES or None)
    form.is_valid()
    data = getattr(form, "cleaned_data", {})
    mappings = SamlAttributeMappingFormSet(request.POST, prefix="claims")
    fields = {m["field"] for m in mappings.mappings()} if mappings.is_valid() else set()
    missing = saml.missing_requirements()
    if missing:
        run.add(_("Libraries"), validate.ERROR, _("Not installed: %(names)s. The image must be rebuilt with the "
                                                  "pinned requirements.") % {"names": ", ".join(missing)})
    else:
        run.add(_("Libraries"), validate.OK, _("pysaml2, djangosaml2 and xmlsec1 are installed."))
    for name, errors in form.errors.items():
        label = form.fields[name].label if name in form.fields else _("Settings")
        run.add(label, validate.ERROR, " ".join(errors))
    if data.get("entity_id"):
        run.add(_("Entity ID"), validate.OK, _("The entity ID is set."))
    if not fields:
        run.add(_("Attribute Mapping"), validate.ERROR, _("At least one mapping is required."))
    else:
        if "email" not in fields:
            run.add(_("Attribute Mapping"), validate.WARNING, _("No attribute is mapped to Email: existing accounts "
                                                                "can never be linked."))
        if data.get("create_unknown_user") and data.get("use_mapped_username") and "username" not in fields:
            run.add(_("Attribute Mapping"), validate.ERROR, _("Use Mapped Username is on, but no attribute is mapped "
                                                              "to Username."))
        if fields - {"email"} or "email" in fields:
            run.add(_("Attribute Mapping"), validate.OK, _("%(n)s attribute(s) mapped.") % {"n": len(fields)})
    if data.get("name_id_format") == saml.NAMEID_TRANSIENT:
        run.add(_("Name ID Format"), validate.ERROR, _("A transient NameID changes at every sign-in: every returning "
                                                       "user would be refused."))
    facts = data["metadata"][1] if data.get("metadata") else None
    if facts is None and not form.errors.get("metadata_xml") and not form.errors.get("metadata_file"):
        facts = saml.values(row).get("idp") or None
        same_source = bool(data.get("use_local_metadata")) == bool(saml.values(row).get("use_local_metadata")) and (
            data.get("use_local_metadata") or data.get("metadata_url") == saml.values(row).get("metadata_url"))
        if not same_source:
            facts = None
            run.add(_("Metadata"), validate.WARNING, _("The remote metadata is fetched in the background after "
                                                       "Submit; it is not fetched here."))
    if facts:
        run.add(_("Metadata"), validate.OK, _("Identity provider %(entity)s.") % {"entity": facts["entity_id"]})
        insecure = [e["location"] for e in facts["sso"] if not e["location"].startswith("https://")]
        if insecure:
            run.add(_("Single Sign-On endpoint"), validate.WARNING, _("Not https: %(urls)s")
                    % {"urls": ", ".join(insecure)})
        else:
            run.add(_("Single Sign-On endpoint"), validate.OK, _("%(n)s endpoint(s).") % {"n": len(facts["sso"])})
        run.add(_("Signing certificate"), validate.OK, _("%(n)s signing certificate(s).")
                % {"n": len(facts["certificates"])})
        if saml_metadata.expired(facts):
            run.add(_("Metadata validity"), validate.ERROR, _("The metadata's validUntil has passed: every sign-in "
                                                              "would be refused."))
    elif not any(c["check"] == str(_("Metadata")) for c in run.checks):
        run.add(_("Metadata"), validate.ERROR, _("No usable identity provider metadata."))
    return JsonResponse({"redirect_uri": saml.sp_urls(request)["acs_url"], "checks": run.checks})
