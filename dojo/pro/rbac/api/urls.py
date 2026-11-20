from dojo.pro.rbac.api.views import RoleViewSet


def add_urls(router):
    router.register("roles", RoleViewSet, basename="roles")
    return router
