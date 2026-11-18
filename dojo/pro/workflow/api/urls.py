from dojo.pro.workflow.api.views import MitigationPolicyViewSet


def add_urls(router):
    router.register("mitigation_policies", MitigationPolicyViewSet, basename="mitigation_policies")
    return router
