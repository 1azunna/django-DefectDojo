def add_urls(router):
    # Push to Connector (DownstreamPushViewSet) is not on the v2 router, whose endpoint tests require list GET and
    # full CRUD for every route: it is served at the same api/v2/pro_downstream_push/ by the connectors UI urls.
    return router
