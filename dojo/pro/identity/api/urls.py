def add_urls(router):
    # ServiceUserViewSet (no PUT) is served at /api/v2/service_users/ by dojo/pro/identity/ui/urls.py, off the v2
    # router (dojo/pro/api_routes.py).
    return router
