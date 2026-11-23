"""
Asset Identity (P8 8.1) and Imports Follow Renames and Moves (P8 8.2): remediation-explorer.md "Asset Identity and
Imports Follow Renames and Moves".

An identity (``AssetAlias``) is an identifier a source knows an asset by, in one namespace and type of ``VOCABULARY``
(Pro's ``asset_aliases/vocabulary``). Its ``value_key`` is ``normalize``'s form of the value, unique per namespace and
type, so an identifier resolves to one asset. ``FormerName`` rows are written by ``signals`` on every rename and move.

``follow_renames_and_moves`` is the importers' one Pro: call (``AutoCreateContextManager.
process_import_meta_data_from_dict``). While the superuser switch ``import_name_tolerance`` is off it reads the switch
(request/task cached) and returns. While it is on it rewrites ``product_name`` / ``product_type_name`` of the import's
dict to the current names; everything after it is the unchanged OSS resolution, so permissions and errors are OSS's
for the current names. A user who cannot view the asset or Organization gets nothing rewritten (the OSS answer for the
name sent). Several candidates: ``AmbiguousNameError`` (a ValueError, which every caller turns into a 400).
"""
import logging
import re
from datetime import timedelta

from crum import get_current_user
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.caching import dojo_settings_cache
from dojo.models import Product, Product_Type
from dojo.pro.hierarchy.models import AliasOrigin, AssetAlias, AssetIdentitySettings, FormerName, FormerNameKind

logger = logging.getLogger(__name__)

FORMER_NAME_DAYS = 180
MAX_VALUE_LENGTH = 500
SETTINGS_CACHE_KEY = "pro_hierarchy:asset_identity_settings"

# Pro's vocabulary (GET /api/vue/asset_aliases/vocabulary/ on the demo): namespace (issuing authority) and its types.
VOCABULARY = (
    ("dns", gettext_lazy("DNS"), (("hostname", gettext_lazy("Hostname")),)),
    ("oci", gettext_lazy("OCI Registry"), (("repository", gettext_lazy("Repository")),
                                          ("image_digest", gettext_lazy("Image Digest")),
                                          ("image_tag", gettext_lazy("Image Tag")))),
    ("purl", gettext_lazy("Package URL"), (("purl", gettext_lazy("Package URL")),)),
    ("git", gettext_lazy("Git"), (("repo_url", gettext_lazy("Repository URL")), ("url", gettext_lazy("URL")))),
    ("hw", gettext_lazy("Hardware"), (("mac_address", gettext_lazy("MAC Address")),
                                      ("hw_uuid", gettext_lazy("Hardware UUID")),
                                      ("serial_number", gettext_lazy("Serial Number")))),
    ("cloud", gettext_lazy("Cloud"), (("cloud_instance_id", gettext_lazy("Cloud Instance ID")),)),
)
KINDS = {(namespace, alias_type) for namespace, _label, types in VOCABULARY for alias_type, _type_label in types}
LOWERED = {"dns", "oci", "git"}
GIT_SSH = re.compile(r"^[\w.-]+@(?P<host>[^:/]+):(?P<path>.+)$")
GIT_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://(?:[^@/]+@)?", re.IGNORECASE)
MAC_SEPARATORS = re.compile(r"[\s:.-]")
MAC = re.compile(r"^[0-9a-f]{12}$")


class AmbiguousNameError(ValueError):
    pass


def vocabulary():
    """Pro's vocabulary payload: ``{"namespaces": [{value, label, types: [{value, label}]}]}``."""
    return {"namespaces": [{"value": namespace, "label": str(label),
                            "types": [{"value": value, "label": str(type_label)} for value, type_label in types]}
                           for namespace, label, types in VOCABULARY]}


def type_label(namespace, alias_type):
    for ns, _label, types in VOCABULARY:
        for value, label in types:
            if (ns, value) == (namespace, alias_type):
                return str(label)
    return alias_type


def namespace_label(namespace):
    return next((str(label) for ns, label, _types in VOCABULARY if ns == namespace), namespace)


def normalize(namespace, alias_type, value):
    """The comparable form of an identifier (remediation-explorer.md, Build step 2); ValidationError when invalid."""
    if (namespace, alias_type) not in KINDS:
        raise ValidationError(_("Choose a namespace and an identifier type from the list."))
    value = (value or "").strip()
    if not value:
        raise ValidationError(_("Enter the identifier."))
    if len(value) > MAX_VALUE_LENGTH:
        raise ValidationError(_("An identifier has at most %(max)s characters.") % {"max": MAX_VALUE_LENGTH})
    if namespace in LOWERED or alias_type == "hw_uuid":
        value = value.lower()
    if alias_type == "hostname":
        value = value.rstrip(".")
    elif namespace == "git":
        if match := GIT_SSH.match(value):
            value = f"{match['host']}/{match['path']}"
        value = GIT_SCHEME.sub("", value).rstrip("/")
        value = value.removesuffix(".git").rstrip("/")
    elif alias_type == "mac_address":
        digits = MAC_SEPARATORS.sub("", value.lower())
        if not MAC.match(digits):
            raise ValidationError(_("A MAC address has 12 hexadecimal digits."))
        value = ":".join(digits[i:i + 2] for i in range(0, 12, 2))
    elif alias_type == "hw_uuid":
        value = value.strip("{}")
    if not value:
        raise ValidationError(_("Enter the identifier."))
    return value


def can_edit(user, product):
    return user_has_permission(user, product, Permissions.Product_Edit)


def add_alias(product, *, namespace, alias_type, value, user, origin=AliasOrigin.USER):
    """Assert one identity of ``product``. ValidationError when invalid or when the identifier is taken."""
    key = normalize(namespace, alias_type, value)
    taken = AssetAlias.objects.filter(namespace=namespace, alias_type=alias_type, value_key=key).values_list(
        "product_id", flat=True).first()
    if taken is not None:
        if taken == product.id:
            raise ValidationError(_("This identifier is already recorded on this asset."))
        raise ValidationError(_("This identifier already belongs to another asset."))
    try:
        with transaction.atomic():
            return AssetAlias.objects.create(product=product, namespace=namespace, alias_type=alias_type,
                                             value=value.strip(), value_key=key, origin=origin, created_by=user)
    except IntegrityError:
        # Asserted concurrently: the constraint decides.
        raise ValidationError(_("This identifier already belongs to another asset.")) from None


def withdraw_alias(alias):
    alias.delete()


def former_name_cutoff():
    return timezone.now() - timedelta(days=FORMER_NAME_DAYS)


@dojo_settings_cache(key=SETTINGS_CACHE_KEY, cache_none=True)
def _saved_switch():
    return AssetIdentitySettings.objects.filter(pk=1).values_list("import_name_tolerance", flat=True).first()


def tolerance_enabled():
    return bool(_saved_switch())


def set_tolerance(enabled, *, user):
    AssetIdentitySettings.objects.update_or_create(pk=1, defaults={"import_name_tolerance": bool(enabled),
                                                                   "updated_by": user})


def _viewable(product_ids, user, permission):
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415 -- lazy import, avoids circular dependency

    return list(get_authorized_products(permission, user).filter(id__in=product_ids)
                .select_related("prod_type").order_by("id"))


def _alias_candidates(name):
    keys = set()
    for namespace, alias_type in KINDS:
        try:
            keys.add((namespace, alias_type, normalize(namespace, alias_type, name)))
        except ValidationError:
            continue
    by_key = {}
    for namespace, alias_type, key, product_id in AssetAlias.objects.filter(
            value_key__in={key for _ns, _type, key in keys}).values_list("namespace", "alias_type", "value_key",
                                                                          "product_id"):
        if (namespace, alias_type, key) in keys:
            by_key.setdefault(product_id, None)
    return list(by_key)


def resolve_asset(name, *, user, permission=Permissions.Product_View):
    """
    The asset ``name`` resolves to when no asset has that name: the one asset that had it as a former name (within
    FORMER_NAME_DAYS), else the one asset with an identity matching it. Assets ``user`` lacks ``permission`` on are
    left out. None when nothing resolves; AmbiguousNameError when several assets do.
    """
    if not name or user is None:
        return None
    former_ids = set(FormerName.objects.filter(kind=FormerNameKind.ASSET_NAME, name=name,
                                               recorded_at__gte=former_name_cutoff()).values_list("product_id", flat=True))
    former_candidates = _viewable(former_ids, user, permission) if former_ids else []
    if len(former_candidates) > 1:
        raise AmbiguousNameError(_("%(name)s was a name of several assets; import by the current name or by id.")
                                 % {"name": name})
    if former_candidates:
        return former_candidates[0]

    alias_ids = set(_alias_candidates(name))
    alias_candidates = _viewable(alias_ids, user, permission) if alias_ids else []
    if len(alias_candidates) > 1:
        raise AmbiguousNameError(_("%(name)s was a name of several assets; import by the current name or by id.")
                                 % {"name": name})
    return alias_candidates[0] if alias_candidates else None


def _organization_followed(product, organization_name):
    """``organization_name`` is an Organization ``product`` left, or a former name of its current one (now free)."""
    recent = FormerName.objects.filter(name=organization_name, recorded_at__gte=former_name_cutoff())
    if recent.filter(kind=FormerNameKind.ASSET_ORGANIZATION, product=product).exists():
        return True
    return (recent.filter(kind=FormerNameKind.ORGANIZATION_NAME, product_type_id=product.prod_type_id).exists()
            and not Product_Type.objects.filter(name=organization_name).exists())


def _resolve_organization(name, user):
    from dojo.authorization.authorization import user_has_permission  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.authorization.query_filters import get_auth_filter  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.product_type.queries import get_authorized_product_types  # noqa: PLC0415 -- lazy import, avoids circular dependency

    ids = set(FormerName.objects.filter(kind=FormerNameKind.ORGANIZATION_NAME, name=name,
                                        recorded_at__gte=former_name_cutoff()).values_list("product_type_id",
                                                                                           flat=True))
    if not ids:
        return None
    auth_filter = get_auth_filter("product_type.get_authorized_product_types")
    if auth_filter:
        candidates = list(auth_filter(Permissions.Product_Type_View, user=user).filter(id__in=ids))
    else:
        candidates = [
            pt for pt in get_authorized_product_types(Permissions.Product_Type_View).filter(id__in=ids)
            if user_has_permission(user, pt, Permissions.Product_Type_View)
        ]
    if len(candidates) > 1:
        raise AmbiguousNameError(_("%(name)s was a name of several organizations; import by the current name.")
                                 % {"name": name})
    return candidates[0] if candidates else None


def follow_renames_and_moves(data):
    """The importers' Pro: call. Rewrites ``data``'s names to current ones while the switch is on (module docstring)."""
    product_name = data.get("product_name")
    organization_name = data.get("product_type_name")
    if not (product_name or organization_name) or not tolerance_enabled():
        return
    user = get_current_user()
    if user is None or not getattr(user, "is_authenticated", False):
        from crum import get_current_request  # noqa: PLC0415
        req = get_current_request()
        if req and getattr(req, "user", None) and getattr(req.user, "is_authenticated", False):
            user = req.user
        else:
            return
    current = Product.objects.select_related("prod_type").filter(name=product_name).first() if product_name else None
    if current is None and product_name:
        current = resolve_asset(product_name, user=user)
        if current is not None:
            logger.info("Imports Follow Renames and Moves: %r is now the asset %r", product_name, current.name)
            data["product_name"] = current.name
    if current is not None:
        if (organization_name and organization_name != current.prod_type.name
                and _viewable([current.id], user, Permissions.Product_View)
                and _organization_followed(current, organization_name)):
            logger.info("Imports Follow Renames and Moves: organization %r is now %r", organization_name,
                        current.prod_type.name)
            data["product_type_name"] = current.prod_type.name
        return
    if organization_name and not Product_Type.objects.filter(name=organization_name).exists():
        organization = _resolve_organization(organization_name, user)
        if organization is not None:
            logger.info("Imports Follow Renames and Moves: organization %r is now %r", organization_name,
                        organization.name)
            data["product_type_name"] = organization.name
