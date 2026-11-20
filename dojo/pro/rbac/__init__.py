"""
Pro RBAC mode (P4 4.2; build plan dojo/pro/guide/rbac.md).

Off unless ``DD_PRO_RBAC_ENABLED`` is set at start-up (``settings.PRO_RBAC_ENABLED``); unset means OSS authorization
exactly and installs nothing. When set, ``ready()`` installs the shadow (``shadow.install()``): the RBAC object checks,
the 30 list implementations, the one-way ``authorized_users`` mirror and its write guard (``mirror``). Access fails
closed (superusers only) until ``manage.py pro_rbac_switch_over`` has run (``switch_over``; the initializer runs it
after migrate). ``dojo.pro.rbac.mode.enabled()`` reads the setting.
"""
