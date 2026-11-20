"""
Turns a refused ``authorized_users`` write (``mirror.AuthorizedUsersManagedByRbacError``) in a web view into a message
and a redirect back, the way ``dojo.middleware.ReadOnlyModeMiddleware`` refuses a write, instead of a 500. DRF views
answer the error themselves (403 with the message). It only ever raises while RBAC is on, so with RBAC off this
middleware never acts.
"""
from http import HTTPStatus

from django.contrib import messages
from django.http import HttpResponseRedirect, JsonResponse
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme

from dojo.pro.rbac.mirror import AuthorizedUsersManagedByRbacError


class RbacManagedAccessMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_exception(self, request, exception):
        if not isinstance(exception, AuthorizedUsersManagedByRbacError):
            return None
        message = str(exception.detail)
        if request.headers.get("HX-Request") == "true" or request.headers.get("X-Requested-With") == "XMLHttpRequest":
            return JsonResponse({"detail": message}, status=HTTPStatus.FORBIDDEN)
        messages.error(request, message, extra_tags="alert-danger")
        referer = request.headers.get("Referer", "")
        if not url_has_allowed_host_and_scheme(referer, allowed_hosts={request.get_host()},
                                               require_https=request.is_secure()):
            referer = reverse("home")
        return HttpResponseRedirect(referer)
