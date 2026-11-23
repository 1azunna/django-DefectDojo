from dojo.pro.supply_chain.api.views import LicensePolicyViewSet


def add_urls(router):
    """
    Pro's /api/v2/supply_chain_license_policies/. The evaluate, malicious-package and feed routes are mounted with
    path() in ui/urls.py (not CRUD resources).
    """
    router.register("supply_chain_license_policies", LicensePolicyViewSet, basename="supply_chain_license_policies")
    return router
