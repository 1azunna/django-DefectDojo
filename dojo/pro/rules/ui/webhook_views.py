"""
Webhook Receivers pages and the public receiver URL.

Pages need the ``pro_rules.*_rule`` configuration permission (view, add, change for edit / rotate / replay / sample,
delete), as the Triage Engine pages do. A receiver belongs to its creator: anyone but its owner and superusers gets
the same 404 as for a missing id. GET handlers never write. The receiver URL's token is shown once, in the response
to the POST that created or rotated it; only its digest is stored.

``webhook_receive`` is login- and CSRF-exempt (one ``Pro:`` line in LOGIN_EXEMPT_URLS) and does no work beyond
``webhooks.receive``: authentication, limits and recording the receipt. Its error responses are marked as already
logged, so Django's request logger never writes the URL (and its token) to the log.
"""
import json

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db.models import Q
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.pro.rules import services, webhooks
from dojo.pro.rules.constants import (
    MAX_WEBHOOK_BODY,
    RETENTION_DAYS,
    WEBHOOK_TRIGGER,
    AuthMode,
    Mode,
    ReceiptStatus,
)
from dojo.pro.rules.models import Rule, WebhookReceipt, WebhookReceiver
from dojo.pro.rules.ui.views import PAGE_SIZES, _page, _perms, _require
from dojo.utils import add_breadcrumb

TABS = (("setup", _("Setup")), ("sample", _("Sample Payload")), ("receipts", _("Receipts")), ("rules", _("Rules")),
        ("gateway", _("Gateway")))
FORM_FIELDS = ("name", "auth_mode", "secret", "secret_header", "signature_header", "signature_prefix",
               "basic_username", "dedupe_header")


@csrf_exempt
def webhook_receive(request, public_id, token):
    if request.method != "POST":
        status, body = 405, {"detail": "Use POST."}
    else:
        status, body = webhooks.receive(request, public_id, token)
    response = JsonResponse(body, status=status)
    if status == 429:
        response["Retry-After"] = "60"
    if status == 405:
        response["Allow"] = "POST"
    # Django logs 4xx responses with the request path, which holds the token: this response is never logged.
    response._has_been_logged = True
    return response


def _receiver(request, receiver_id):
    """The receiver if the user may see it, else the same 404 as for a missing id."""
    receiver = webhooks.visible_receivers(request.user).select_related("owner").filter(id=receiver_id).first()
    if receiver is None:
        raise Http404
    return receiver


def _form_data(request):
    data = {key: request.POST.get(key, "") for key in FORM_FIELDS}
    data["enabled"] = request.POST.get("enabled") in {"on", "true", "1"}
    return data


@login_required
@require_GET
def receiver_list(request):
    _require(request, "view")
    query = (request.GET.get("q") or "").strip()
    receivers = webhooks.visible_receivers(request.user).select_related("owner").order_by("name")
    if query:
        receivers = receivers.filter(Q(name__icontains=query))
    page, page_size, total = _page(request, receivers)
    add_breadcrumb(title=_("Webhook Receivers"), top_level=True, request=request)
    return render(request, "pro/rules/webhook_receiver_list.html", {
        "page": page, "page_size": page_size, "page_sizes": PAGE_SIZES, "total": total, "query": query,
        "receivers_on": webhooks.receivers_enabled(), **_perms(request.user),
    })


@login_required
@require_http_methods(["GET", "POST"])
def receiver_add(request):
    _require(request, "add")
    errors, data = {}, {"enabled": True, "auth_mode": AuthMode.TOKEN, "signature_header": "X-Hub-Signature",
                        "signature_prefix": "sha256="}
    if request.method == "POST":
        data = _form_data(request)
        try:
            receiver, token = webhooks.create_receiver(request.user, data)
        except webhooks.ReceiverError as exc:
            errors = exc.errors
        else:
            messages.success(request, _("Webhook receiver created. Copy its URL now: it is not shown again."))
            return _detail(request, receiver, "setup", new_url=webhooks.receiver_url(receiver, token))
    data.pop("secret", None)
    add_breadcrumb(title=_("Webhook Receivers"), top_level=True, request=request, url=reverse("pro_webhook_receivers"))
    add_breadcrumb(title=_("New Custom Webhook Receiver"), top_level=False, request=request)
    return render(request, "pro/rules/webhook_receiver_form.html", {
        "data": data, "errors": errors, "auth_modes": AuthMode.choices, "receiver": None,
        "status": 400 if errors else 200,
    }, status=400 if errors else 200)


def _detail(request, receiver, tab, *, new_url="", errors=None, sample_text=None):
    status = 400 if errors else 200
    data = {key: getattr(receiver, key) for key in FORM_FIELDS if key != "secret"}
    data["enabled"] = receiver.enabled
    context = {"receiver": receiver, "data": data, "tab": tab, "tabs": TABS, "new_url": new_url, "errors": errors or {},
               "receivers_on": webhooks.receivers_enabled(), "auth_modes": AuthMode.choices,
               "max_body": MAX_WEBHOOK_BODY, "retention_days": RETENTION_DAYS, **_perms(request.user)}
    if tab == "sample":
        context["sample_text"] = sample_text if sample_text is not None else (
            json.dumps(receiver.sample_payload, indent=2) if receiver.sample_payload is not None else "")
        context["paths"] = webhooks.sample_paths(receiver.sample_payload) if receiver.sample_payload is not None else []
    elif tab == "receipts":
        receipts = WebhookReceipt.objects.filter(receiver=receiver).select_related("replayed_by").order_by(
            "-received_at", "-id")
        page, page_size, total = _page(request, receipts)
        rows = list(page.object_list)
        names = dict(Rule.objects.filter(id__in={i for r in rows for i in r.rules_dispatched or []})
                     .values_list("id", "name"))
        for receipt in rows:
            receipt.body_text = json.dumps(receipt.body, indent=2, sort_keys=True) if receipt.body is not None else ""
            receipt.rule_names = [names.get(i, f"#{i}") for i in receipt.rules_dispatched or []]
        context.update({"page": page, "rows": rows, "page_size": page_size, "page_sizes": PAGE_SIZES,
                        "total": total})
    elif tab == "rules":
        context["rules"] = list(Rule.objects.filter(trigger_type=WEBHOOK_TRIGGER, trigger_event=str(receiver.id))
                                .select_related("owner", "last_run").order_by("name"))
    add_breadcrumb(title=_("Webhook Receivers"), top_level=True, request=request, url=reverse("pro_webhook_receivers"))
    add_breadcrumb(title=receiver.name, top_level=False, request=request)
    return render(request, "pro/rules/webhook_receiver_detail.html", context, status=status)


@login_required
@require_GET
def receiver_detail(request, receiver_id):
    _require(request, "view")
    receiver = _receiver(request, receiver_id)
    tab = request.GET.get("tab") if request.GET.get("tab") in dict(TABS) else "setup"
    return _detail(request, receiver, tab)


@login_required
@require_POST
def receiver_edit(request, receiver_id):
    _require(request, "change")
    receiver = _receiver(request, receiver_id)
    try:
        webhooks.update_receiver(receiver, _form_data(request))
    except webhooks.ReceiverError as exc:
        receiver.refresh_from_db()
        return _detail(request, receiver, "setup", errors=exc.errors)
    messages.success(request, _("Webhook receiver saved."))
    return redirect("pro_webhook_receiver", receiver_id=receiver.id)


@login_required
@require_POST
def receiver_rotate(request, receiver_id):
    _require(request, "change")
    receiver = _receiver(request, receiver_id)
    token = webhooks.rotate_token(receiver)
    messages.success(request, _("New URL issued; the old one no longer works. Copy it now: it is not shown again."))
    return _detail(request, receiver, "setup", new_url=webhooks.receiver_url(receiver, token))


@login_required
@require_POST
def receiver_delete(request, receiver_id):
    _require(request, "delete")
    receiver = _receiver(request, receiver_id)
    name = receiver.name
    receiver.delete()
    messages.success(request, _("Webhook receiver %(name)s deleted. Its URL no longer works.") % {"name": name})
    return redirect("pro_webhook_receivers")


@login_required
@require_POST
def receiver_sample(request, receiver_id):
    _require(request, "change")
    receiver = _receiver(request, receiver_id)
    if request.POST.get("source") == "last":
        last = (WebhookReceipt.objects.filter(receiver=receiver).exclude(status=ReceiptStatus.REJECTED)
                .exclude(body__isnull=True).order_by("-received_at", "-id").first())
        if last is None:
            return _detail(request, receiver, "sample", errors={"sample": _("This receiver has no receipt yet.")})
        payload = last.body
    else:
        raw = request.POST.get("sample", "").encode("utf-8")
        if len(raw) > MAX_WEBHOOK_BODY:
            return _detail(request, receiver, "sample", errors={"sample": _("The sample is too large.")},
                           sample_text="")
        try:
            payload = webhooks.redact(webhooks.parse_body(raw))
        except webhooks.BodyError as exc:
            return _detail(request, receiver, "sample", errors={"sample": str(exc)},
                           sample_text=raw.decode("utf-8"))
    WebhookReceiver.objects.filter(id=receiver.id).update(sample_payload=payload)
    messages.success(request, _("Sample payload saved."))
    return redirect(reverse("pro_webhook_receiver", args=(receiver.id,)) + "?tab=sample")


@login_required
@require_POST
def receipt_replay(request, receiver_id, receipt_id):
    _require(request, "change")
    receiver = _receiver(request, receiver_id)
    receipt = get_object_or_404(WebhookReceipt, id=receipt_id, receiver=receiver)
    try:
        new = webhooks.replay(receipt, request.user)
    except webhooks.ReceiverError as exc:
        messages.error(request, " ".join(str(v) for v in exc.errors.values()))
    else:
        messages.success(request, _("Receipt #%(old)s replayed as #%(new)s.") % {"old": receipt.id, "new": new.id})
    return redirect(reverse("pro_webhook_receiver", args=(receiver.id,)) + "?tab=receipts")


@login_required
@require_POST
def receiver_new_rule(request, receiver_id):
    """A disabled simulate-mode rule whose trigger is this receiver, opened in the builder."""
    _require(request, "add")
    receiver = _receiver(request, receiver_id)
    base, name, counter = _("Rule for %(name)s") % {"name": receiver.name}, None, 1
    while name is None or Rule.objects.filter(name__iexact=name).exists():
        name = base if counter == 1 else f"{base} ({counter})"
        counter += 1
    graph = {"nodes": [{"id": "n1", "type": WEBHOOK_TRIGGER, "name": "", "position": {"x": 0, "y": 0},
                        "config": {"receiver": receiver.id, "items_from": "", "fields": [], "drop_missing": False}},
                       {"id": "n2", "type": "notify.alert", "name": "", "position": {"x": 0, "y": 0},
                        "config": {"title": "Webhook: {{ webhook.receiver }}",
                                   "description": "{{ ctx.count }} item(s) arrived at {{ webhook.receiver }}.",
                                   "recipients": []}}],
             "edges": [{"id": "e2", "source": "n1", "target": "n2", "sourceHandle": "out"}]}
    try:
        rule = services.save_rule(user=request.user, name=name, mode=Mode.SIMULATE, enabled=False, graph=graph,
                                  note=_("Created from a webhook receiver"))
    except (services.RuleValidationError, PermissionDenied) as exc:
        messages.error(request, "; ".join(getattr(exc, "errors", [str(exc)])))
        return redirect(reverse("pro_webhook_receiver", args=(receiver.id,)) + "?tab=rules")
    messages.success(request, _("Rule created. It is disabled and in simulate mode until you change that."))
    return redirect("pro_rule", rule_id=rule.id)
