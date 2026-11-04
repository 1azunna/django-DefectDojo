"""
MFAMiddleware: a signed-in session that still owes the second factor reaches nothing but the challenge (or forced
set-up) and logout.

Listed directly before "dojo.middleware.LoginRequiredMiddleware" (one Pro: line in settings.dist.py). Order is
load-bearing: after it, the forced password-reset redirect would loop with the challenge, and a password-only
attacker could change the password first. The allowed views are dispatched here, so the middleware after this one
(LoginRequiredMiddleware included) never runs for them, and neither does CsrfViewMiddleware.process_view: every view
dispatched here is decorated with @csrf_protect.
"""
from urllib.parse import urlencode

from django.conf import settings
from django.http import HttpResponseRedirect, JsonResponse
from django.urls import Resolver404, resolve, reverse

from dojo.pro.identity import mfa
from dojo.pro.identity.constants import CHALLENGE, CHALLENGE_VIEWS, MFA_REQUIRED, SETUP, SETUP_VIEWS


class MFAMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated and hasattr(request, "session"):
            state = mfa.session_state(request)
            if state in {CHALLENGE, SETUP}:
                return self.gate(request, state)
        return self.get_response(request)

    @staticmethod
    def gate(request, state):
        try:
            match = resolve(request.path_info, getattr(request, "urlconf", None))
        except Resolver404:
            match = None
        allowed = CHALLENGE_VIEWS if state == CHALLENGE else SETUP_VIEWS
        if match is not None and not match.namespace and match.url_name in allowed:
            request.resolver_match = match
            response = match.func(request, *match.args, **match.kwargs)
            if callable(getattr(response, "render", None)):
                response = response.render()
            return response
        if request.path_info.lstrip("/").startswith(f"{settings.URL_PREFIX}api/"):
            return JsonResponse({"detail": str(MFA_REQUIRED)}, status=403)
        target = reverse("pro_mfa_challenge" if state == CHALLENGE else "pro_mfa_forced_setup")
        return HttpResponseRedirect(f"{target}?{urlencode({'next': request.get_full_path()})}")
