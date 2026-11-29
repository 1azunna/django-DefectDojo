from dojo.pro.ingest.api.views import UniversalParserViewSet


def add_urls(router):
    """Pro's Universal Parser API at /api/v2/pro_universal_parsers/ (list, create, supported_fields, preview, import)."""
    router.register("pro_universal_parsers", UniversalParserViewSet, basename="pro_universal_parsers_api")
    return router
