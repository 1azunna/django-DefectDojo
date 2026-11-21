from dojo.pro.compliance.api.views import RegulatoryProfileViewSet


def add_urls(router):
    """Pro's /api/v2/regulatory_profiles/. Scan Cadence has no REST API in the fork yet (Pro's /api/v2/scan_cadence_* are not ported)."""
    router.register("regulatory_profiles", RegulatoryProfileViewSet, basename="regulatory_profiles")
    return router
