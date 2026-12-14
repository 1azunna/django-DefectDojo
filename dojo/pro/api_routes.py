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
