"""
Template overlay (R3b): with RBAC on, the asset, organization and user pages show the Pro Members, Groups and Global
Role cards instead of the OSS ``authorized_users`` controls (refused since R1b), with no line in the OSS templates.

Upstream left the hook points: ``{% block authorized_users_panel %}``, ``{% block rbac_members_panel %}`` and
``{% block rbac_groups_panel %}`` in ``dojo/view_product_details.html`` and ``dojo/view_product_type.html``, and
``{% block user_product_types_panel %}`` in ``dojo/view_user.html``. ``install()`` puts ``overlay_templates/`` first on
the filesystem loader's path; each template there has the OSS template's name and extends it (Django's recursive
template loading skips the overlay's own origin), overriding only those blocks. ``uninstall()`` takes it off the path.
Both clear the cached loader, so the next render resolves again. ``shadow.install()`` / ``uninstall()`` call them, so
with RBAC off (the default) the overlay is never on the path and the OSS templates render exactly as upstream.
"""
from pathlib import Path

from django.template import engines
from django.template.loaders import cached, filesystem

OVERLAY_DIR = str(Path(__file__).resolve().parent / "overlay_templates")


def _loaders():
    """The filesystem loaders of the Django engine, and the cached loaders wrapping them."""
    found, caches = [], []
    pending = list(engines["django"].engine.template_loaders)
    while pending:
        loader = pending.pop()
        if isinstance(loader, cached.Loader):
            caches.append(loader)
            pending.extend(loader.loaders)
        elif type(loader) is filesystem.Loader and isinstance(loader.dirs, list):
            # Exactly the filesystem loader with its own directory list (settings' _DOJO_TEMPLATE_DIRS); not its
            # subclass app_directories.Loader, whose directories come from the installed apps.
            found.append(loader)
    return found, caches


def is_installed():
    loaders, _caches = _loaders()
    return any(OVERLAY_DIR in loader.get_dirs() for loader in loaders)


def install():
    loaders, caches = _loaders()
    for loader in loaders:
        dirs = loader.get_dirs()
        if OVERLAY_DIR not in dirs:
            dirs.insert(0, OVERLAY_DIR)
    for loader in caches:
        loader.reset()


def uninstall():
    loaders, caches = _loaders()
    for loader in loaders:
        dirs = loader.get_dirs()
        while OVERLAY_DIR in dirs:
            dirs.remove(OVERLAY_DIR)
    for loader in caches:
        loader.reset()
