"""
The runtime shadow (build plan §1.3): swaps OSS authorization for RBAC in a running process, with no line in
``dojo/authorization/``.

``install()``:

1. For each of the seven functions in ``dojo.authorization.authorization`` named in
   ``authorization.REPLACEMENT_NAMES``, sweeps every loaded ``dojo`` and ``unittests`` module (the source module
   included) and replaces each attribute that *is* the OSS function by the RBAC function of the same name. Matching
   is by identity, so aliases (``as configuration_permission``) and star re-exports (``api_v2.permissions``) are
   covered and a same-named unrelated function is never touched. Modules imported later bind the RBAC function from
   the patched source module. The ``_or_403`` variants, the decorators, the template filters, the middleware and the
   DRF permission classes call the leaves through their module globals, so they follow without being patched.
2. Replaces the 30 ``get_authorized_*`` registry entries with ``queries.REGISTRY`` (``override=True``).
3. Connects the one-way ``authorized_users`` mirror, its write guard and the cache eviction (``mirror.connect()``),
   and swaps the API serializers' ``authorized_users`` validation for the RBAC one, which refuses any change.
4. Puts the template overlay on the loader path (``overlay.install()``, R3b): the asset, organization and user pages
   show the RBAC member, group and global-role cards.

``uninstall()`` restores all of it exactly: every recorded binding, plus any binding of an RBAC function made by a
module imported while installed. Both are idempotent and serialized by a re-entrant module lock. ``ready()`` calls
``install()`` when ``DD_PRO_RBAC_ENABLED`` is set; tests call both.
"""
import sys
import threading

from dojo.authorization import authorization as oss_authorization
from dojo.authorization import query_filters
from dojo.authorization.serializer_guards import AuthorizedUsersMemberGuardMixin
from dojo.pro.rbac import authorization as rbac_authorization
from dojo.pro.rbac import mirror, overlay
from dojo.pro.rbac.queries import REGISTRY

_SWEPT_PREFIXES = ("dojo.", "unittests.")

_ORIGINALS = {}      # (module name, attribute) -> OSS function it held
_REGISTRY_PREV = {}  # registry key -> implementation before install
_state = {"installed": False, "modules_at_install": frozenset()}
# Serializes install() and uninstall(): each reads and rewrites module globals, the registry and the records above in
# several steps, and two threads interleaving them could record an RBAC function as an "original". Re-entrant, so a
# caller already holding it (or a nested call) does not deadlock.
_LOCK = threading.RLock()


def _replacements():
    """{id(OSS function): (OSS function, RBAC function)}."""
    pairs = {}
    for name in rbac_authorization.REPLACEMENT_NAMES:
        original = getattr(oss_authorization, name)
        if original is getattr(rbac_authorization, name):
            # The source module is patched; read the original back from the record.
            original = _ORIGINALS[oss_authorization.__name__, name]
        pairs[id(original)] = (original, getattr(rbac_authorization, name))
    return pairs


def _swept_modules():
    for module_name, module in list(sys.modules.items()):
        if module is None or not (module_name == "dojo" or module_name.startswith(_SWEPT_PREFIXES)):
            continue
        yield module_name, module


def _bindings(targets):
    """(module name, attribute, value) for every swept module attribute that is one of ``targets`` (by identity)."""
    by_id = {id(t): t for t in targets}
    found = []
    for module_name, module in _swept_modules():
        for attribute, value in list(vars(module).items()):
            if id(value) in by_id and by_id[id(value)] is value:
                found.append((module_name, attribute, value))
    return found


def oss_functions():
    """The seven OSS functions the shadow replaces (the originals, whether or not the shadow is installed)."""
    return [original for original, _rbac in _replacements().values()]


def oss_bindings():
    """(module name, attribute) still bound to an OSS function the shadow replaces."""
    return [(m, a) for m, a, _v in _bindings(oss_functions())]


def is_installed():
    return _state["installed"]


def install():
    with _LOCK:
        _install()


def _install():
    if _state["installed"]:
        return
    pairs = _replacements()
    for module_name, attribute, value in _bindings([original for original, _rbac in pairs.values()]):
        _ORIGINALS[module_name, attribute] = value
        setattr(sys.modules[module_name], attribute, pairs[id(value)][1])
    for key, implementation in REGISTRY.items():
        _REGISTRY_PREV[key] = query_filters.get_auth_filter(key)
        query_filters.register_auth_filter(key, implementation, override=True)
    AuthorizedUsersMemberGuardMixin._validate_authorized_users_change = mirror.guard_serializer_validation(
        AuthorizedUsersMemberGuardMixin._validate_authorized_users_change)
    mirror.connect()
    overlay.install()
    _state["modules_at_install"] = frozenset(sys.modules)
    _state["installed"] = True


def uninstall():
    with _LOCK:
        _uninstall()


def _uninstall():
    if not _state["installed"]:
        return
    rbac_to_original = {}
    for (module_name, attribute), original in _ORIGINALS.items():
        rbac_to_original[id(getattr(rbac_authorization, original.__name__))] = original
        module = sys.modules.get(module_name)
        if module is not None:
            setattr(module, attribute, original)
    # Modules imported while installed bound the RBAC function from the patched source module. Modules loaded before
    # install() that import an RBAC function on purpose (this app, its tests) are left alone.
    rbac_functions = [getattr(rbac_authorization, name) for name in rbac_authorization.REPLACEMENT_NAMES]
    for module_name, attribute, value in _bindings(rbac_functions):
        if module_name in _state["modules_at_install"]:
            continue
        setattr(sys.modules[module_name], attribute, rbac_to_original[id(value)])
    for key, previous in _REGISTRY_PREV.items():
        if previous is None:
            query_filters._AUTH_FILTER_REGISTRY.pop(key, None)
        else:
            query_filters.register_auth_filter(key, previous, override=True)
    mirror.disconnect()
    overlay.uninstall()
    AuthorizedUsersMemberGuardMixin._validate_authorized_users_change = (
        AuthorizedUsersMemberGuardMixin._validate_authorized_users_change.pro_rbac_original)
    _ORIGINALS.clear()
    _REGISTRY_PREV.clear()
    _state["modules_at_install"] = frozenset()
    _state["installed"] = False
