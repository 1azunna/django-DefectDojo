from dojo.pro.rbac.api.member_views import ROUTES
from dojo.pro.rbac.api.views import RoleViewSet


def add_urls(router):
    router.register("roles", RoleViewSet, basename="roles")
    for prefix, viewset, basename in ROUTES:
        router.register(prefix, viewset, basename=basename)
    return router
