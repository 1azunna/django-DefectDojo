from dojo.pro.identity.api.service_users import ServiceUserViewSet


def add_urls(router):
    router.register("service_users", ServiceUserViewSet, basename="service_users")
    return router
