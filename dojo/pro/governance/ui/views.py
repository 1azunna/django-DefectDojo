"""Governance pages: Audit Logs, Usage Log, Login Settings, Email Settings and Authorization Providers."""
import json
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Q
from django.http import Http404, JsonResponse, StreamingHttpResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.authorization.authorization_decorators import user_is_configuration_authorized
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.governance import audit, mail, services
from dojo.pro.governance.constants import (
    AUDIT_ACTIONS,
    AUDIT_CELL_MAX_CHANGES,
    AUDIT_EXPORT_MAX_ROWS,
    DEFAULT_PAGE_SIZE,
    EMAIL_SETTINGS_FIELDS,
    EMAIL_URL_ENV,
    LOGIN_SETTINGS_FIELDS,
    PAGE_SIZES,
    UsageBucket,
    UsageDimension,
    UsageEventType,
)
from dojo.pro.governance.ui.forms import EmailSettingsForm, LoginSettingsForm, PasswordPolicyForm
from dojo.utils import add_breadcrumb
from dojo.utils_spreadsheet import TextCellWriter

AUDIT_PERMISSION = "pro_governance.view_audit_log"
USAGE_PERMISSION = "pro_governance.view_usagerecord"


def _page_size(request):
    try:
        size = int(request.GET.get("page_size") or DEFAULT_PAGE_SIZE)
    except ValueError:
        return DEFAULT_PAGE_SIZE
    return size if size in PAGE_SIZES else DEFAULT_PAGE_SIZE


def _superuser_required(view):
    def wrapped(request, *args, **kwargs):
        if not request.user.is_superuser:
            raise PermissionDenied
        return view(request, *args, **kwargs)
    wrapped.__name__ = view.__name__
    wrapped.__doc__ = view.__doc__
    return wrapped


# ---------------------------------------------------------------------------
# Audit Logs
# ---------------------------------------------------------------------------

AUDIT_COLUMNS = (
    ("timestamp", gettext_lazy("Timestamp")), ("user", gettext_lazy("User")), ("action", gettext_lazy("Action")),
    ("model", gettext_lazy("Model")), ("object_id", gettext_lazy("Object ID")),
    ("object_name", gettext_lazy("Object Name")), ("changes", gettext_lazy("Changes")), ("data", gettext_lazy("Data")),
    ("context", gettext_lazy("Context")), ("url", gettext_lazy("URL")), ("ip", gettext_lazy("IP Address")),
)


def _sort_state(filters):
    state = {}
    for key in ("timestamp", "action", "model", "object_id"):
        active = filters.sort == key
        descending = active and filters.descending
        state[key] = {"active": active, "descending": descending, "next": key if descending else f"-{key}"}
    return state


@require_GET
@user_is_configuration_authorized(AUDIT_PERMISSION)
def audit_log(request):
    filters = audit.parse_filters(request.GET)
    keys = audit.event_keys(filters)
    page = Paginator(keys if keys is not None else [], _page_size(request)).get_page(request.GET.get("page"))
    rows = audit.hydrate(list(page.object_list))
    for row in rows:
        row.changes_shown = row.changes[:AUDIT_CELL_MAX_CHANGES]
        row.changes_more = max(len(row.changes) - AUDIT_CELL_MAX_CHANGES, 0)
    models = audit.audit_models()
    add_breadcrumb(title=_("All Audit Logs"), top_level=True, request=request)
    return render(request, "pro/governance/audit_log.html", {
        "page": page,
        "rows": rows,
        "total": page.paginator.count,
        "filters": filters,
        "page_size": _page_size(request),
        "page_sizes": PAGE_SIZES,
        "actions": list(AUDIT_ACTIONS),
        "models": [(key, model.label) for key, model in models.items()],
        "model_labels": [models[k].label for k in filters.models],
        "sort": _sort_state(filters),
        "columns": AUDIT_COLUMNS,
        "export_query": urlencode(filters.as_params()),
        "auditlog_enabled": settings.ENABLE_AUDITLOG,
        "export_cap": AUDIT_EXPORT_MAX_ROWS,
        "has_filters": any((filters.actions, filters.models, filters.user, filters.object_id is not None,
                            filters.changed_field, filters.query, "date_from" in request.GET, "date_to" in request.GET)),
    })


@require_GET
@user_is_configuration_authorized(AUDIT_PERMISSION)
def audit_event(request, model_key, pgh_id):
    """The detail drawer of one event (an HTML fragment for DDPro.drawer.open)."""
    row = audit.get_event(model_key, pgh_id)
    if row is None:
        raise Http404
    return render(request, "pro/governance/_audit_event.html", {"row": row, "history_url": audit.history_url(row)})


def _audit_csv_rows(keys):
    yield ["Timestamp", "User", "Action", "Model", "Object ID", "Object Name", "Changes", "Data", "Context", "URL",
           "IP Address"]
    for offset in range(0, AUDIT_EXPORT_MAX_ROWS, 500):
        chunk = list(keys[offset:min(offset + 500, AUDIT_EXPORT_MAX_ROWS)])
        if not chunk:
            return
        for row in audit.hydrate(chunk):
            yield [
                row.timestamp.isoformat(), row.user_display, row.action, row.model_label, row.object_id, row.object_name,
                "\n".join(f"{name}: {old} to {new}" for name, old, new in row.changes),
                json.dumps(row.data, sort_keys=True), json.dumps(row.context, sort_keys=True) if row.context else "",
                row.url, row.remote_addr,
            ]
        if len(chunk) < 500:
            return


class _Echo:
    def write(self, value):
        return value


@require_GET
@user_is_configuration_authorized(AUDIT_PERMISSION)
def audit_export(request):
    """CSV of the filtered audit log (the newest AUDIT_EXPORT_MAX_ROWS events), streamed."""
    keys = audit.event_keys(audit.parse_filters(request.GET))
    writer = TextCellWriter(_Echo())
    rows = _audit_csv_rows(keys) if keys is not None else iter([["Timestamp"]])
    response = StreamingHttpResponse((writer.writerow(row) for row in rows), content_type="text/csv")
    response["Content-Disposition"] = f'attachment; filename="audit-log-{timezone.localdate():%Y-%m-%d}.csv"'
    return response


@require_GET
@user_is_configuration_authorized(AUDIT_PERMISSION)
def audit_model_names(request):
    """Pro's ``audit_log/model_names`` contract."""
    return JsonResponse({"model_names": audit.model_names()})


# ---------------------------------------------------------------------------
# Usage Log
# ---------------------------------------------------------------------------

USAGE_COLUMNS = (
    ("id", gettext_lazy("ID")), ("time", gettext_lazy("Time")), ("event", gettext_lazy("Event")),
    ("subtype", gettext_lazy("Subtype")), ("user", gettext_lazy("User")), ("asset", gettext_lazy("Asset")),
    ("count", gettext_lazy("Count")), ("created", gettext_lazy("Created")), ("closed", gettext_lazy("Closed")),
    ("reactivated", gettext_lazy("Reactivated")), ("untouched", gettext_lazy("Untouched")),
    ("duration", gettext_lazy("Duration (ms)")), ("error", gettext_lazy("Error")), ("metadata", gettext_lazy("Metadata")),
)


def _usage_records(request, filters):
    records = services.filter_usage(services.authorized_usage_records(request.user), filters)
    if filters.query:
        text = filters.query
        q = Q(event_subtype__icontains=text) | Q(event_type__icontains=text) | Q(user__username__icontains=text)
        q |= Q(product__name__icontains=text)
        if text.isdigit():
            q |= Q(id=int(text)) | Q(test_id=int(text)) | Q(product_id=int(text))
        records = records.filter(q)
    return records


@require_GET
@user_is_configuration_authorized(USAGE_PERMISSION)
def usage_log(request):
    filters = services.parse_usage_filters(request.GET)
    scoped = services.authorized_usage_records(request.user)
    summary = services.usage_summary(scoped, filters)
    records = _usage_records(request, filters).select_related("user", "product", "test").order_by("-timestamp", "-id")
    page = Paginator(records, _page_size(request)).get_page(request.GET.get("page"))
    for record in page:
        record.metadata_json = json.dumps(record.metadata, sort_keys=True, separators=(",", ":"))
    add_breadcrumb(title=_("Usage Log"), top_level=True, request=request)
    return render(request, "pro/governance/usage_log.html", {
        "summary": summary,
        "filters": filters,
        "page": page,
        "total": page.paginator.count,
        "page_size": _page_size(request),
        "page_sizes": PAGE_SIZES,
        "buckets": UsageBucket.choices,
        "dimensions": UsageDimension.choices,
        "dimension_label": UsageDimension(filters.dimension).label,
        "columns": USAGE_COLUMNS,
        "event_types": UsageEventType.choices,
        "series_labels": {"created": _("Created"), "closed": _("Closed"), "reactivated": _("Reactivated"),
                          "untouched": _("Untouched"), **{k: str(v) for k, v in UsageEventType.choices}},
    })


@require_GET
@user_is_configuration_authorized(USAGE_PERMISSION)
def usage_summary(request):
    """Pro's ``usage_records/summary`` contract (JSON)."""
    filters = services.parse_usage_filters(request.GET)
    return JsonResponse(services.usage_summary(services.authorized_usage_records(request.user), filters))


@require_GET
@user_is_configuration_authorized(USAGE_PERMISSION)
def usage_records(request):
    """Pro's ``usage_records`` list contract (JSON, limit/offset)."""
    filters = services.parse_usage_filters(request.GET)
    try:
        limit = min(max(int(request.GET.get("limit") or 10), 1), 100)
        offset = max(int(request.GET.get("offset") or 0), 0)
    except ValueError:
        limit, offset = 10, 0
    records = _usage_records(request, filters).order_by("-timestamp", "-id")
    return JsonResponse({
        "count": records.count(),
        "results": [services.usage_record_payload(r) for r in records[offset:offset + limit]],
    })


# ---------------------------------------------------------------------------
# Login Settings
# ---------------------------------------------------------------------------

@require_http_methods(["GET", "POST"])
@_superuser_required
def login_settings(request):
    """Two forms by prefix: ``login`` (the saved Login Settings) and ``policy`` (the password policy)."""
    from dojo.pro.identity.models import LoginAttempt  # noqa: PLC0415 -- lazy import
    from dojo.system_settings.models import System_Settings  # noqa: PLC0415 -- lazy import

    posted = None
    if request.method == "POST":
        posted = "login" if any(key.startswith("login-") for key in request.POST) else "policy"
    login_form = LoginSettingsForm(request.POST if posted == "login" else None, prefix="login")
    form = PasswordPolicyForm(request.POST if posted == "policy" else None,
                              instance=System_Settings.objects.get(no_cache=True), prefix="policy")
    if posted == "login":
        if login_form.is_valid():
            try:
                services.update_login_settings(login_form.cleaned_data, request.user)
            except ValidationError as error:
                login_form.add_error(None, error)
            else:
                messages.add_message(request, messages.SUCCESS, _("Login settings saved."), extra_tags="alert-success")
                return redirect("pro_login_settings")
        messages.add_message(request, messages.ERROR, _("The login settings were not saved. Check the highlighted fields."),
                             extra_tags="alert-danger")
    elif posted == "policy":
        if form.is_valid():
            services.update_password_policy(form.cleaned_data)
            messages.add_message(request, messages.SUCCESS, _("Password policy saved."), extra_tags="alert-success")
            return redirect("pro_login_settings")
        messages.add_message(request, messages.ERROR, _("The password policy was not saved. Check the highlighted fields."),
                             extra_tags="alert-danger")
    add_breadcrumb(title=_("Login Settings"), top_level=True, request=request)
    effective = {s.key: s for s in services.login_settings()}
    return render(request, "pro/governance/login_settings.html", {
        "form": form,
        "length_fields": form.length_fields(),
        "rule_fields": form.rule_fields(),
        "login_form": login_form,
        "login_fields": [(login_form[name], effective[name], login_form.unavailable.get(name, ""))
                         for name in LOGIN_SETTINGS_FIELDS[1:]],
        "session_age": effective["session_age"],
        "forgot_username": effective["forgot_username"],
        "login_policy": services.effective_login_settings(),
        "session_expire_at_browser_close": settings.SESSION_EXPIRE_AT_BROWSER_CLOSE,
        "session_settings": services.session_settings(),
        "protection_settings": services.protection_settings(),
        "api_token_settings": services.api_token_settings(),
        "attempt_kinds": LoginAttempt.KINDS,
    })


@require_GET
@_superuser_required
def login_settings_data(request):
    """Pro's ``login_settings/initial`` contract."""
    return JsonResponse(services.login_settings_contract())


# ---------------------------------------------------------------------------
# Email Settings
# ---------------------------------------------------------------------------

@require_http_methods(["GET", "POST"])
@_superuser_required
def email_settings(request):
    """The saved SMTP server (write-only password). Sends nothing: Test Connection queues a Celery task."""
    saved = mail.saved_email_settings()
    form = EmailSettingsForm(request.POST if request.method == "POST" else None, saved=saved)
    if request.method == "POST":
        if form.is_valid():
            values = {name: form.cleaned_data[name] for name in EMAIL_SETTINGS_FIELDS}
            try:
                mail.update_email_settings(values, request.user, password=form.cleaned_data["password"],
                                           clear_password=form.cleaned_data["clear_password"])
            except ValidationError as error:
                form.add_error(None, error)
            else:
                messages.add_message(request, messages.SUCCESS, _("Email settings updated successfully."),
                                     extra_tags="alert-success")
                return redirect("pro_settings_email")
        messages.add_message(request, messages.ERROR, _("Unable to update Email settings."), extra_tags="alert-danger")
    add_breadcrumb(title=_("Email Settings"), top_level=True, request=request)
    return render(request, "pro/governance/email_settings.html", {
        "form": form,
        "saved": saved,
        "config": mail.email_configuration(),
        "email_url_env": EMAIL_URL_ENV,
        "last_test": mail.last_test_result(),
    })


@require_POST
@_superuser_required
def email_test(request):
    """Test Connection: queue one test email to the requesting superuser's own address (sent by Celery only)."""
    from dojo.pro.governance.tasks import send_test_email  # noqa: PLC0415 -- celery app import order

    if not request.user.email:
        messages.add_message(request, messages.ERROR, _("Add an email address to your profile to send a test."),
                             extra_tags="alert-danger")
        return redirect("pro_settings_email")
    user_id = request.user.id
    transaction.on_commit(lambda: dojo_dispatch_task(send_test_email, user_id, force_async=True))
    messages.add_message(request, messages.INFO,
                         _("Test email queued to %(email)s. Reload this page in a moment to see the result; it is "
                           "also recorded in Diagnostics.") % {"email": request.user.email},
                         extra_tags="alert-info")
    return redirect("pro_settings_email")


@require_POST
@_superuser_required
def email_remove(request):
    """Delete the saved settings: mail goes out with the deployment's settings again."""
    if mail.remove_email_settings():
        messages.add_message(request, messages.SUCCESS,
                             _("Saved email settings removed. Email now goes through the deployment's settings."),
                             extra_tags="alert-success")
    return redirect("pro_settings_email")


# ---------------------------------------------------------------------------
# Authorization Providers
# ---------------------------------------------------------------------------

@require_GET
@_superuser_required
def authorization_providers(request):
    providers = services.provider_catalog()
    add_breadcrumb(title=_("Authorization Connectors"), top_level=True, request=request)
    return render(request, "pro/governance/authorization_providers.html", {
        "configured": [p for p in providers if p.configured],
        "available": [p for p in providers if not p.configured],
        "other_backends": services.other_backends(),
    })


@require_GET
@_superuser_required
def authorization_provider(request, key):
    """The configuration guide / state of one provider (an HTML fragment for DDPro.drawer.open)."""
    provider = services.get_provider(key)
    if provider is None:
        raise Http404
    callback_url = request.build_absolute_uri(provider.callback_path) if provider.callback_path else ""
    return render(request, "pro/governance/_provider.html", {
        "provider": provider,
        "presence": services.provider_settings_presence(provider),
        "callback_url": callback_url,
    })


@require_GET
@_superuser_required
def authorization_providers_data(request):
    """Pro's ``authorization_connections`` contract (JSON). Never contains secrets."""
    return JsonResponse(services.providers_payload())
