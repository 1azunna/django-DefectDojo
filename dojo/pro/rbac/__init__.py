"""
Pro RBAC mode (P4 4.2; build plan dojo/pro/guide/rbac.md).

Off unless ``DD_PRO_RBAC_ENABLED`` is set at start-up (``settings.PRO_RBAC_ENABLED``); unset means OSS authorization
exactly. R1a builds the core only: the adopted role and membership tables, the five built-in roles, the resolver,
the action -> permission mapping, the 30 list implementations and the shadow (``shadow.install()``), which nothing
calls from ``ready()`` yet. ``dojo.pro.rbac.mode.enabled()`` reads the setting.
"""
