def add_urls(router):
    """
    Nothing on the OSS v2 router: Pro's read-only /api/v2/ingestion_health/sources/ is mounted from ui/urls.py
    (``dojo.pro.api_routes``), because a router entry needs full CRUD and delete_preview.
    """
    return router
