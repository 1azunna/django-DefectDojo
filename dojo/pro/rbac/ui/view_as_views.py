"""
View As User (R5b, P4 4.5; ``dojo.pro.rbac.view_as``): Start from the OSS user page's Actions menu (one `Pro:` line in
dojo/templates/dojo/view_user.html, owner decision 2026-12-02), Stop from the banner. Both are
POSTs. Start is for superusers in RBAC mode only (anyone else, or RBAC off, gets 404); Stop ends this session's View As
and runs as the real user (ViewAsMiddleware lets only this POST through).
"""
from django.contrib import messages
from django.http import Http404, HttpResponseRedirect
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_POST

from dojo.models import Dojo_User
from dojo.pro.rbac import view_as


@require_POST
def view_as_start(request, uid):
    if view_as.actor_refusal(request.user) is not None:
        raise Http404
    target = get_object_or_404(Dojo_User, pk=uid)
    reason = view_as.start(request, target)
    if reason is not None:
        messages.error(request, reason, extra_tags="alert-danger")
        return HttpResponseRedirect(reverse("pro_user_access", args=(target.pk,)))
    messages.success(request, _("You are viewing as %(user)s, read-only, for at most one hour.") % {
        "user": target.username}, extra_tags="alert-success")
    return HttpResponseRedirect(reverse("home"))


@require_POST
def view_as_stop(request):
    state = view_as.stop(request, view_as.STOPPED)
    if state is None:
        return HttpResponseRedirect(reverse("home"))
    messages.success(request, _("View As stopped."), extra_tags="alert-success")
    if Dojo_User.objects.filter(pk=state.get("target")).exists():
        return HttpResponseRedirect(reverse("pro_user_access", args=(state["target"],)))
    return HttpResponseRedirect(reverse("home"))
