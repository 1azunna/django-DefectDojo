from dojo.pro.connectors.api.views import DownstreamPushViewSet


def add_urls(router):
    router.register("pro_downstream_push", DownstreamPushViewSet, basename="pro_downstream_push")
    return router
