"""
Settings > Users & Permissions > Unowned Content (R5a, P4 4.3; ``dojo.pro.rbac.ownership``): the content whose owner is
gone, one kind at a time, and Transfer to a group or to the instance. Superusers only (anyone else gets 404); the page
names every item, which a superuser may see anyway. While RBAC mode is off the page says Unowned Content is
unavailable and lists nothing: ownership needs groups. A GET writes nothing; Transfer is a POST.
"""
from django.contrib import messages
from django.core.paginator import Paginator
from django.http import Http404, HttpResponseRedirect
from django.shortcuts import render
from django.urls import NoReverseMatch, reverse
from django.utils.http import urlencode
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_POST

from dojo.pro.rbac import ownership
from dojo.pro.rbac.models import Dojo_Group
from dojo.utils import add_breadcrumb

PAGE_SIZE = 50
INSTANCE = "instance"
EDIT_URLS = {
    "rule": "pro_rule",
    "template": "pro_reporting_template_edit",
    "block": "pro_reporting_block_edit",
    "theme": "pro_reporting_theme_edit",
    "schedule": "pro_reporting_schedule_edit",
    "receiver": "pro_webhook_receiver",
}


def _superuser_or_404(request):
    if not request.user.is_authenticated or not request.user.is_superuser:
        raise Http404


def _kind(value):
    return value if value in ownership.KINDS else next(iter(ownership.KINDS))


def _name(obj):
    return getattr(obj, "display_name", None) or getattr(obj, "name", "") or str(obj)


def _edit_url(key, obj):
    try:
        return reverse(EDIT_URLS[key], args=(obj.pk,))
    except NoReverseMatch:
        return None


@require_GET
def unowned_content(request):
    _superuser_or_404(request)
    key = _kind(request.GET.get("kind"))
    kind = ownership.KINDS[key]
    context = {"available": ownership.available(), "kind": kind, "kinds": list(ownership.KINDS.values())}
    if context["available"]:
        counts = ownership.unowned_counts()
        queryset = ownership.unowned(key).order_by("pk")
        if kind.owner_field:
            queryset = queryset.select_related(kind.owner_field)
        page = Paginator(queryset, PAGE_SIZE).get_page(request.GET.get("page"))
        context.update({
            "counts": counts,
            "kind_options": [(k.key, k.label, counts[k.key]) for k in ownership.KINDS.values()],
            "page": page,
            "rows": [{"obj": obj, "name": _name(obj), "url": _edit_url(key, obj),
                      "reason": ownership.REASONS[obj.unowned_reason],
                      "enabled": getattr(obj, kind.enabled_field) if kind.enabled_field else None}
                     for obj in page.object_list],
            "groups": list(Dojo_Group.objects.order_by("name").only("id", "name")),
        })
    add_breadcrumb(title=_("Unowned Content"), top_level=True, request=request)
    return render(request, "pro/rbac/unowned_content.html", context)


@require_POST
def unowned_content_transfer(request):
    _superuser_or_404(request)
    key = _kind(request.POST.get("kind"))
    back = reverse("pro_unowned_content") + "?" + urlencode({"kind": key})
    target = request.POST.get("target", "")
    group = None
    if target != INSTANCE:
        group = Dojo_Group.objects.filter(pk=int(target)).first() if target.isdigit() else None
        if group is None:
            messages.error(request, _("Choose a group, or the instance."), extra_tags="alert-danger")
            return HttpResponseRedirect(back)
    ids = [int(value) for value in request.POST.getlist("ids") if value.isdigit()]
    try:
        moved = ownership.transfer(request.user, key, ids, group=group)
    except ownership.TransferError as error:
        messages.error(request, str(error), extra_tags="alert-danger")
        return HttpResponseRedirect(back)
    skipped = len(set(ids)) - moved
    owner = group.name if group is not None else _("the instance")
    message = _("%(n)d transferred to %(owner)s.") % {"n": moved, "owner": owner}
    if skipped:
        message += " " + _("%(n)d skipped: no longer unowned.") % {"n": skipped}
    if moved and key in {"rule", "schedule"}:
        message += " " + _("They are turned off; saving one makes you the user it runs as.")
    elif moved and ownership.KINDS[key].enabled_field:
        message += " " + _("They are turned off.")
    messages.success(request, message, extra_tags="alert-success")
    return HttpResponseRedirect(back)
