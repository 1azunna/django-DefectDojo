from dojo.pro.compliance.api.views import RegulatoryProfileViewSet


def add_urls(router):
    """
    Pro's /api/v2/regulatory_profiles/. Pro's /api/v2/scan_cadence_policies/ and /api/v2/scan_cadence_status/ are
    mounted off this router from ui/urls.py (``dojo.pro.api_routes``): neither offers delete_preview.
    """
    router.register("regulatory_profiles", RegulatoryProfileViewSet, basename="regulatory_profiles")
    return router
