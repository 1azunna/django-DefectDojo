"""
Pro REST routes served under api/v2/ but outside the OSS v2 router.

The OSS endpoint test (unittests.test_apiv2_methods_and_endpoints.ApiEndpointMethods.test_is_defined) requires every v2
router entry to offer list GET, create, retrieve, PUT, PATCH, DELETE and delete_preview. Pro endpoints with another shape
are mounted from their app's UI urls instead, through a private router: the same paths and route names, the same DRF
authentication and permissions, and the same schema entries (drf-spectacular reads every URL pattern under /api/v2).
The login middleware leaves api/v2/ to DRF.
"""
from django.urls import include, path
from rest_framework.routers import SimpleRouter


def api_v2_routes(prefix, viewset, basename):
    router = SimpleRouter()
    router.register(prefix, viewset, basename=basename)
    return [path("api/v2/", include(router.urls))]


class ProApiErrorsMixin:

    """
    Pro's error contract for a viewset mounted here: an unauthenticated call is a 401 (the first OSS authentication
    class, session, sends no WWW-Authenticate header, so DRF would answer 403), and 401 and 403 bodies are Pro's
    ``{detail, code}`` (the hierarchy API's handler).
    """

    def get_exception_handler(self):
        from dojo.pro.hierarchy.api.views import pro_exception_handler  # noqa: PLC0415 -- lazy import, app registry

        return pro_exception_handler

    def get_authenticate_header(self, request):
        return "Token"


def timeout_response(detail):
    """503 for a read stopped by the statement timeout (an expected, bounded refusal, not a server error)."""
    from rest_framework import status  # noqa: PLC0415 -- kept local: this module is imported by url modules
    from rest_framework.response import Response  # noqa: PLC0415

    response = Response({"detail": str(detail), "code": "timeout"}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
    response._has_been_logged = True
    return response


def bounded_read(detail):
    """A viewset read under the shared Pro statement timeout (``hierarchy.queries``): a 503 when it runs out."""
    from functools import wraps  # noqa: PLC0415

    def decorate(handler):
        @wraps(handler)
        def wrapper(self, request, *args, **kwargs):
            from dojo.pro.hierarchy.queries import ReadTimeoutError, statement_timeout  # noqa: PLC0415 -- app registry

            try:
                with statement_timeout():
                    return handler(self, request, *args, **kwargs)
            except ReadTimeoutError:
                return timeout_response(detail)
        return wrapper
    return decorate
