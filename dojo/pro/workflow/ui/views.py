"""Mitigation Policies pages, the finding's Mitigation Policy card (Settings > Finding Workflow) and Keyboard Triage."""
from urllib.parse import urlencode

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.authorization.authorization import user_has_configuration_permission, user_has_permission
from dojo.authorization.authorization_decorators import user_is_configuration_authorized
from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.pro.archived import live
from dojo.pro.hierarchy.queries import ReadTimeoutError, statement_timeout
from dojo.pro.workflow import services, triage
from dojo.pro.workflow.models import FindingMitigationPolicy, MitigationPolicy
from dojo.pro.workflow.ui.forms import FindingMitigationPolicyForm, MitigationPolicyForm
from dojo.utils import add_breadcrumb

PAGE_SIZES = (10, 25, 50, 100)
LIST_ORDERING = {"id": "id", "title": "title", "default": "is_default"}
PERM_ADD = "pro_workflow.add_mitigationpolicy"
PERM_CHANGE = "pro_workflow.change_mitigationpolicy"
PERM_DELETE = "pro_workflow.delete_mitigationpolicy"


def _page_size(request):
    try:
        size = int(request.GET.get("page_size", 10))
    except ValueError:
        return 10
    return size if size in PAGE_SIZES else 10


def _visible_finding_count(user, policy):
    """Findings the user may view that use this policy, or None when the count ran past the statement timeout."""
    findings = live(get_authorized_findings(Permissions.Finding_View, user))
    try:
        with statement_timeout():
            return FindingMitigationPolicy.objects.filter(policy=policy, finding__in=findings).count()
    except ReadTimeoutError:
        return None


def _can(user):
    return {
        "add": user_has_configuration_permission(user, PERM_ADD),
        "change": user_has_configuration_permission(user, PERM_CHANGE),
        "delete": user_has_configuration_permission(user, PERM_DELETE),
    }


@require_GET
def policy_list(request):
    query = (request.GET.get("q") or "").strip()
    policies = MitigationPolicy.objects.all()
    if query:
        policies = policies.filter(Q(title__icontains=query) | Q(description__icontains=query))
    order = request.GET.get("o") or "id"
    key = LIST_ORDERING.get(order.lstrip("-"), "id")
    policies = policies.order_by(f"-{key}" if order.startswith("-") else key, "id")
    page_size = _page_size(request)
    page = Paginator(policies.only("id", "title", "description", "is_default"), page_size).get_page(request.GET.get("page"))
    return render(request, "pro/workflow/policy_list.html", {
        "page": page, "query": query, "order": order, "page_size": page_size, "page_sizes": PAGE_SIZES,
        "total": page.paginator.count, "can": _can(request.user),
        "columns": [("id", _("ID")), ("title", _("Title")), ("description", _("Description")),
                    ("default", _("Default"))],
    })


@require_GET
def policy_view(request, policy_id):
    policy = get_object_or_404(MitigationPolicy, id=policy_id)
    return render(request, "pro/workflow/policy_view.html", {
        "policy": policy, "finding_count": _visible_finding_count(request.user, policy), "can": _can(request.user),
    })


def _form_page(request, policy):
    form = MitigationPolicyForm(request.POST or None, instance=policy)
    if request.method == "POST" and form.is_valid():
        saved = form.save(commit=False)
        became_default = services.save_policy(saved)
        messages.success(request, _("Mitigation policy saved."))
        if became_default:
            messages.info(request, _("This is now the default policy. Findings without a policy receive it in the "
                                     "background."))
        return redirect("pro_mitigation_policy", saved.id)
    title = _("Edit Mitigation Policy") if policy else _("New Mitigation Policy")
    return render(request, "pro/workflow/policy_form.html", {"form": form, "policy": policy, "title": title})


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(PERM_ADD)
def policy_add(request):
    return _form_page(request, None)


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(PERM_CHANGE)
def policy_edit(request, policy_id):
    return _form_page(request, get_object_or_404(MitigationPolicy, id=policy_id))


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(PERM_DELETE)
def policy_delete(request, policy_id):
    policy = get_object_or_404(MitigationPolicy, id=policy_id)
    if request.method == "POST":
        services.delete_policy(policy)
        messages.success(request, _("Mitigation policy deleted."))
        return redirect("pro_mitigation_policies")
    return render(request, "pro/workflow/policy_delete.html", {
        "policy": policy, "finding_count": _visible_finding_count(request.user, policy),
    })


@require_POST
def finding_policy(request, finding_id):
    """The finding card's Save: 404 for a finding the user cannot see, 403 without Finding_Edit."""
    finding = live(get_authorized_findings(Permissions.Finding_View, request.user)).filter(id=finding_id).first()
    if finding is None:
        raise Http404
    if not user_has_permission(request.user, finding, Permissions.Finding_Edit):
        raise PermissionDenied
    form = FindingMitigationPolicyForm(request.POST)
    if form.is_valid():
        if services.set_finding_policy(finding, form.cleaned_data["policy"], request.user):
            messages.success(request, _("Mitigation policy updated."))
    else:
        messages.error(request, _("Pick one of the mitigation policies."))
    return redirect(reverse("view_finding", args=(finding.id,)) + "#pro-mitigation-policy")


def _triage_list(request):
    """The findings list named by ?from=, or the Open Findings list when it names none Triage can walk."""
    return triage.resolve_list(request.GET.get("from")) or triage.resolve_list(triage.default_source())


@require_GET
def finding_triage(request):
    """Keyboard Triage: the page shell; the queue and each finding's detail are read from the two JSON views below."""
    triage_list = _triage_list(request)
    add_breadcrumb(title=_("Triage"), top_level=True, request=request)
    return render(request, "pro/workflow/triage.html", {
        "back_url": triage_list.back_url,
        "config": {
            "queue_url": reverse("pro_finding_triage_queue") + "?" + urlencode({"from": triage_list.back_url}),
            "detail_url": reverse("pro_finding_triage_finding", args=(0,)),
            "back_url": triage_list.back_url,
            "page_size": triage.PAGE_SIZE,
        },
    })


@require_GET
def finding_triage_queue(request):
    """One page of the queue (JSON): only findings the user may view, and their count."""
    try:
        offset = int(request.GET.get("offset", 0))
    except ValueError:
        offset = 0
    try:
        page = triage.queue_page(request.user, _triage_list(request), offset)
    except triage.QueueUnavailableError:
        return JsonResponse({"error": _("The queue took too long to load. Narrow the list's filters and try again.")},
                            status=503)
    return JsonResponse(page)


@require_GET
def finding_triage_finding(request, finding_id):
    """One finding's Triage detail (JSON); 404 alike for a missing finding and one the user cannot see."""
    detail = triage.finding_detail(request.user, finding_id)
    if detail is None:
        return JsonResponse({"error": _("This finding is not available.")}, status=404)
    return JsonResponse(detail)
