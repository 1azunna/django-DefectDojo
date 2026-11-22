def add_urls(router):
    """The hook endpoint is mounted with path() in ui/urls.py, never on the v2 router (it is not a CRUD resource)."""
    return router
