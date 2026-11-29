"""
Upstream connector business logic (no request, form or HTTP concerns).

Every pull goes through the OSS import pipeline, as the user who started it (the connector's creator for scheduled
runs) and only into assets that user may import into: a sync imports each mapped record with
``dojo.importers.services.import_scan`` the first time and reimports into the same test afterwards
(``reimport_scan``), passing the record's ``Product_API_Scan_Configuration`` so the OSS API parser
(``dojo/tools/api_*``) fetches the findings. Deduplication, close-old-findings, Test_Import history,
notifications and the Pro post-import hooks therefore behave exactly as for any other import.
Findings are never constructed here.

Credentials: the OSS ``Tool_Configuration`` keeps API keys in clear text, so a connector never writes one
there. Its secret is stored encrypted (``dojo_crypto_encrypt``) on ``UpstreamConnector`` and decrypted
only inside the Celery task, into an in-memory copy of the Tool_Configuration that refuses to be saved.

External calls (discovery, sync) run only in Celery (``tasks.run_operation``), queued through
``request_operation`` by an explicit admin action or by the scheduler (``dispatch_due``).
"""
import json
import logging
import time
from datetime import datetime, timedelta

import crum
from celery.exceptions import SoftTimeLimitExceeded
from django.core.files.base import ContentFile
from django.db import transaction
from django.db.models import F, Q
from django.utils import timezone
from django.utils.module_loading import import_string
from django.utils.translation import gettext as _

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.importers.services import import_scan, reimport_scan
from dojo.models import (
    Engagement,
    Finding,
    Product,
    Product_API_Scan_Configuration,
    Product_Type,
    Test,
    Tool_Configuration,
    Tool_Type,
)
from dojo.pro import hooks
from dojo.pro.archived import is_live, live, live_q
from dojo.pro.connectors import egress, locations
from dojo.pro.connectors.constants import (
    ATTRIBUTE_VALUE_MAX,
    ATTRIBUTES_MAX_BYTES,
    MANAGED_DESCRIPTION,
    OPERATION_BUDGET,
    STALLED_AFTER,
    UNFINISHED_STATUSES,
    ConnectorType,
    Engine,
    OperationStatus,
    OperationTrigger,
    OperationType,
    RecordKind,
    RecordState,
    RemapMode,
)
from dojo.pro.connectors.fetchers.base import (
    AuthError,
    FeatureDisabled,
    FetchContext,
    RateLimited,
    RecordGone,
    RecordView,
)
from dojo.pro.connectors.importers import ConnectorImporter, ConnectorReImporter
from dojo.pro.connectors.models import (
    UpstreamConnector,
    UpstreamOperation,
    UpstreamOperationImport,
    UpstreamRecord,
    UpstreamRecordTest,
)
from dojo.pro.connectors.registry import ConnectorSpec, get_spec, subtype_on
from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event, redact_text
from dojo.pro.rbac import mode as rbac_mode
from dojo.tool_config.factory import create_API
from dojo.utils import dojo_crypto_encrypt, prepare_for_view
from dojo.utils_ssrf import SSRFError

logger = logging.getLogger(__name__)

MAX_ERROR_LENGTH = 2000


class ConnectorError(Exception):

    """A connector action that cannot be carried out; the message is safe to show to the user."""


def fetch_context(connector: UpstreamConnector, spec: ConnectorSpec) -> FetchContext:
    secret = prepare_for_view(connector.secret) if connector.secret else ""
    session = egress.session(egress.EgressPolicy.from_settings())
    deadline = time.monotonic() + OPERATION_BUDGET.total_seconds()
    return FetchContext(
        connector_id=connector.id,
        label=connector.label,
        location=connector.location,
        secret=secret,
        options=connector.options or {},
        minimum_severity=connector.minimum_severity,
        session=session,
        deadline=deadline,
    )


def clean_attributes(spec: ConnectorSpec, attributes: dict, options: dict,
                     warnings: list | None = None) -> dict:
    if not attributes:
        return {}
    allowed_keys = set(spec.custom_attribute_keys or ())
    if spec.dynamic_attribute_keys:
        fn = import_string(spec.dynamic_attribute_keys)
        allowed_keys.update(fn(options) or ())

    cleaned = {}
    for k, v in attributes.items():
        if k in allowed_keys or k.startswith("_"):
            val = v[:ATTRIBUTE_VALUE_MAX] if isinstance(v, str) and len(v) > ATTRIBUTE_VALUE_MAX else v
            cleaned[k] = val

    try:
        encoded = json.dumps(cleaned)
        if len(encoded) > ATTRIBUTES_MAX_BYTES:
            if warnings is not None:
                warnings.append(_("Attributes exceeded maximum size (16 KB) and were omitted."))
            return {}
    except Exception:
        return {}
    return cleaned


# --------------------------------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------------------------------

def spec_for(connector: UpstreamConnector) -> ConnectorSpec:
    spec = get_spec(connector.connector_key)
    if spec is None:
        raise ConnectorError(_("This connector type is not available in this edition."))
    return spec


@transaction.atomic
def save_connector(spec: ConnectorSpec, data: dict, *, user, connector: UpstreamConnector | None = None,
                   ) -> UpstreamConnector:
    """
    Create or update a connector from validated form data.

    ``data`` keys: label, location, secret (blank keeps the stored secret), minimum_severity, enabled,
    sync_interval_hours, sync_time, discovery_interval_hours, discovery_time, plus the spec's import fields.
    """
    if connector is None:
        tool_type_name = spec.tool_type_name or f"{spec.display_name} Connector"
        tool_type = (Tool_Type.objects.filter(name=tool_type_name).order_by("id").first()
                     or Tool_Type.objects.create(name=tool_type_name,
                                                 description=f"{spec.display_name} (API import)"))
        tool = Tool_Configuration(tool_type=tool_type)
        connector = UpstreamConnector(connector_key=spec.key, created_by=user)
    else:
        tool = connector.tool_configuration

    data = dict(data)
    for f in spec.import_fields:
        if f.name not in data and f.default is not None:
            data[f.name] = f.default

    tool.name = data["label"]
    loc = spec.location_default if spec.location_fixed else data["location"]
    if spec.normalize_location and loc:
        loc = spec.normalize_location(loc)
    tool.url = loc
    tool.authentication_type = "API"
    tool.description = MANAGED_DESCRIPTION
    tool.api_key = None  # the connector holds the secret, encrypted

    if spec.engine in {Engine.FETCH, Engine.ASSETS}:
        opts = spec.options_for(data)
        if connector.pk:
            for f in spec.import_fields:
                if f.immutable and f.name in (connector.options or {}):
                    opts[f.name] = connector.options[f.name]
        connector.options = opts
        tool.extras = None
    else:
        tool.extras = spec.extras_for(data)
        if spec.build_options:
            opts = spec.options_for(data)
            connector.options = opts

    tool.save()
    connector.tool_configuration = tool
    if data.get("secret"):
        connector.secret = dojo_crypto_encrypt(data["secret"])

    for name in ("minimum_severity", "enabled", "sync_interval_hours", "sync_time"):
        if connector.pk and name in spec.immutable_fields:
            continue
        if name in data:
            setattr(connector, name, data[name])
    if "subtype_defaults" in data:
        connector.subtype_defaults = data["subtype_defaults"]
    if spec.supports_discovery:
        for name in ("discovery_interval_hours", "discovery_time"):
            if connector.pk and name in spec.immutable_fields:
                continue
            if name in data:
                setattr(connector, name, data[name])
        if "auto_map" in data:
            connector.auto_map = bool(data["auto_map"])
        if "auto_map_organization" in data:
            org = data["auto_map_organization"]
            if isinstance(org, int):
                connector.auto_map_organization_id = org
            else:
                connector.auto_map_organization = org
    connector.save()
    return connector


@transaction.atomic
def delete_connector(connector: UpstreamConnector) -> None:
    """
    Delete the connector, its records, its API Scan Configurations and its Tool Configuration.

    Imported tests and findings are kept: they are detached from the configuration first, because the OSS
    foreign keys cascade (deleting an API Scan Configuration would delete every test imported through it).
    """
    tool = connector.tool_configuration
    Test.objects.filter(api_scan_configuration__tool_configuration=tool).update(api_scan_configuration=None)
    tool.delete()  # cascades: API Scan Configurations, the connector, its records and operations


# --------------------------------------------------------------------------------------------------
# Records
# --------------------------------------------------------------------------------------------------

def subtype_default(connector: UpstreamConnector, key: str) -> dict:
    """The enabled flag and minimum severity a new subtype row of this connector starts with."""
    default = (connector.subtype_defaults or {}).get(key) or {}
    severity = default.get("minimum_severity") or ""
    return {
        "enabled": default.get("enabled", True) is not False,
        "minimum_severity": severity if severity in Finding.SEVERITIES else "",
    }


@transaction.atomic
def apply_subtype_defaults(connector: UpstreamConnector) -> int:
    """
    Copy the connector's per-subtype defaults onto the subtype rows of its existing records; returns the rows
    changed. A row whose test was deleted keeps its enabled flag, as on the records page: re-mapping re-enables it.
    """
    spec = spec_for(connector)
    changed = 0
    for subtype in spec.effective_subtypes:
        default = subtype_default(connector, subtype.key)
        rows = UpstreamRecordTest.objects.filter(record__connector=connector, subtype=subtype.key)
        changed += rows.exclude(minimum_severity=default["minimum_severity"]).update(
            minimum_severity=default["minimum_severity"])
        changed += (rows.exclude(enabled=default["enabled"])
                    .exclude(imported_at__isnull=False, test__isnull=True)
                    .update(enabled=default["enabled"]))
    return changed


def _detach_configuration(config: Product_API_Scan_Configuration | None) -> None:
    if config is None:
        return
    Test.objects.filter(api_scan_configuration=config).update(api_scan_configuration=None)
    config.delete()


@transaction.atomic
def map_record(record: UpstreamRecord, *, product, engagement=None) -> UpstreamRecord:
    """
    Map a record to an asset (and optionally an engagement of that asset): it becomes GOOD and gets the
    API Scan Configuration the OSS importer reads. The caller has checked Product_Edit on ``product``.
    """
    if engagement is not None and engagement.product_id != product.id:
        raise ConnectorError(_("The engagement does not belong to the selected asset."))
    connector = record.connector
    spec = spec_for(connector)
    if spec.connector_type == ConnectorType.ASSETS or spec.engine == Engine.ASSETS:
        _detach_configuration(record.api_scan_configuration)
        record.api_scan_configuration = None
        record.tests.all().delete()
        engagement = None
    elif spec.engine == Engine.OSS_API:
        config = record.api_scan_configuration
        if record.product_id and record.product_id != product.id and config is not None:
            raise ConnectorError(_("This record is already mapped to another asset. Delete it and map it again."))
        if config is None or config.product_id != product.id:
            config = Product_API_Scan_Configuration.objects.create(
                product=product,
                tool_configuration=connector.tool_configuration,
                service_key_1=record.vendor_id if spec.record_key_is_service_key else None,
                service_key_2=record.vendor_key_2 or None,
            )
        record.api_scan_configuration = config
        for subtype in spec.effective_subtypes:
            UpstreamRecordTest.objects.get_or_create(
                record=record,
                subtype=subtype.key,
                defaults=subtype_default(connector, subtype.key),
            )
    else:
        _detach_configuration(record.api_scan_configuration)
        record.api_scan_configuration = None
        for subtype in spec.effective_subtypes:
            if subtype.attribute is not None:
                val = (record.attributes or {}).get(subtype.attribute)
                if val != subtype.attribute_value:
                    continue
            UpstreamRecordTest.objects.get_or_create(
                record=record,
                subtype=subtype.key,
                defaults=subtype_default(connector, subtype.key),
            )

    # Clears imported_at on rows whose test was deleted
    record.tests.filter(test__isnull=True).update(imported_at=None)

    if record.engagement_id != getattr(engagement, "id", None):
        record.tests.update(test=None, imported_at=None)
    record.product = product
    record.engagement = engagement
    record.state = RecordState.GOOD
    record.mapped_at = timezone.now()
    record.save()
    return record


@transaction.atomic
def add_record(connector: UpstreamConnector, *, vendor_id: str, vendor_key_2: str = "", vendor_name: str = "",
               product, engagement=None) -> UpstreamRecord:
    vendor_id, vendor_key_2 = vendor_id.strip(), (vendor_key_2 or "").strip()
    if connector.records.filter(vendor_id=vendor_id, vendor_key_2=vendor_key_2).exists():
        raise ConnectorError(_("A record with this key already exists for this connector."))
    record = UpstreamRecord.objects.create(connector=connector, vendor_id=vendor_id, vendor_key_2=vendor_key_2,
                                           vendor_name=(vendor_name or "").strip())
    return map_record(record, product=product, engagement=engagement)


def create_asset(*, name: str, organization, user, connector: UpstreamConnector) -> Product:
    """Create a new Product for mapping. Requires Product_Type_Add_Product on the organization."""
    if not user_has_permission(user, organization, Permissions.Product_Type_Add_Product):
        raise ConnectorError(_("You are not allowed to add an asset to this organization."))
    name = name.strip()
    if not name:
        raise ConnectorError(_("Asset name cannot be blank."))
    if Product.objects.filter(name=name).exists():
        raise ConnectorError(_('An asset named "%(name)s" already exists.') % {"name": name})
    spec = spec_for(connector)
    desc = _('Created by the %(tool)s upstream connector "%(label)s".') % {
        "tool": spec.display_name if spec else connector.connector_key,
        "label": connector.label,
    }
    return Product.objects.create(
        name=name,
        prod_type=organization,
        description=desc,
    )


def organization_for(
    record: UpstreamRecord,
    discovered=None,
    *,
    user,
    connector: UpstreamConnector | None = None,
    op: UpstreamOperation | None = None,
) -> Product_Type | None:
    """
    Determine the organization (Product_Type) for auto-creating an asset.
    Order:
    1. Named organization from discovered.organization_name or spec.default_organization.
       Used if exists, or created if user has Product_Type_Add permission.
    2. connector.auto_map_organization.
    """
    if connector is None:
        connector = record.connector
    spec = spec_for(connector)
    named_org = None
    if discovered is not None:
        named_org = getattr(discovered, "organization_name", None)
    if not named_org and spec is not None:
        named_org = getattr(spec, "default_organization", None)

    if named_org:
        named_org = str(named_org).strip()
        pt = Product_Type.objects.filter(name__iexact=named_org).first()
        if pt is not None:
            return pt
        from dojo.authorization.authorization import user_has_global_permission  # noqa: PLC0415
        if user_has_global_permission(user, Permissions.Product_Type_Add):
            return Product_Type.objects.create(name=named_org)
        if op is not None:
            if op.warnings is None:
                op.warnings = []
            op.warnings.append(f"{record.display_name}: {user.username} cannot create the organization {named_org}")
        return None

    return connector.auto_map_organization


def auto_map_record(
    record: UpstreamRecord,
    *,
    user,
    discovered=None,
    op: UpstreamOperation | None = None,
) -> str:
    """
    Attempt to auto-map an unmapped (NEW) record to an existing or new asset.
    Returns 'matched', 'created', or 'skipped'.
    """
    if record.product_id or record.state == RecordState.GOOD:
        return "skipped"

    if discovered is not None and getattr(discovered, "asset_name", None):
        asset_name = str(discovered.asset_name).strip()
    elif record.vendor_name:
        asset_name = str(record.vendor_name).strip()
    else:
        asset_name = str(record.display_name).strip()

    if not asset_name:
        return "skipped"

    fallback = str(getattr(discovered, "fallback_asset_name", "") or "").strip()
    target_name = asset_name

    # An asset already mapped by another record of the same connector is not a match
    if record.connector.records.filter(product__name__iexact=asset_name).exclude(pk=record.pk).exists():
        if fallback and not record.connector.records.filter(product__name__iexact=fallback).exclude(pk=record.pk).exists():
            target_name = fallback
        else:
            if op is not None:
                if op.warnings is None:
                    op.warnings = []
                op.warnings.append(f"{record.display_name}: the asset {asset_name} is already mapped to another record")
            return "skipped"

    from dojo.product.queries import get_authorized_products  # noqa: PLC0415
    candidate = live(get_authorized_products(Permissions.Product_Edit, user)).filter(name__iexact=target_name).first()
    if candidate is not None:
        map_record(record, product=candidate)
        return "matched"

    if Product.objects.filter(name__iexact=target_name).exists():
        if op is not None:
            if op.warnings is None:
                op.warnings = []
            op.warnings.append(f"{record.display_name}: an asset named {target_name} exists but {user.username} cannot edit it")
        return "skipped"

    # Imports Follow Renames and Moves (P8 8.2): a former name or identity of one asset the user may edit.
    from dojo.pro.hierarchy import identity  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if identity.tolerance_enabled():
        warning = None
        try:
            resolved = identity.resolve_asset(target_name, user=user, permission=Permissions.Product_Edit)
        except identity.AmbiguousNameError:
            resolved, warning = None, f"{record.display_name}: {target_name} was a name of several assets"
        if resolved is not None and record.connector.records.filter(product=resolved).exclude(pk=record.pk).exists():
            resolved, warning = None, f"{record.display_name}: the asset {resolved.name} is already mapped to another record"
        if warning is not None:
            if op is not None:
                if op.warnings is None:
                    op.warnings = []
                op.warnings.append(warning)
            return "skipped"
        if resolved is not None:
            map_record(record, product=resolved)
            return "matched"

    org = organization_for(record, discovered, user=user, connector=record.connector, op=op)
    if org is None:
        if op is not None:
            if op.warnings is None:
                op.warnings = []
            warn_msg = f"{record.display_name}: no organization is set for new assets"
            if not any(record.display_name in w for w in op.warnings):
                op.warnings.append(warn_msg)
        return "skipped"

    try:
        product = create_asset(name=target_name, organization=org, user=user, connector=record.connector)
        map_record(record, product=product)
        if op is not None:
            if not isinstance(op.summary, dict):
                op.summary = {}
            op.summary["assets_created"] = op.summary.get("assets_created", 0) + 1
    except ConnectorError as exc:
        if op is not None:
            if op.warnings is None:
                op.warnings = []
            op.warnings.append(f"{record.display_name}: {exc}")
        return "skipped"
    else:
        return "created"


def apply_asset_record(
    record: UpstreamRecord,
    discovered,
    *,
    user,
    op: UpstreamOperation | None = None,
) -> None:
    """
    Update mapped asset metadata from discovered asset record (Celery/sync).
    Requires Product_Edit on record.product.
    When spec.refresh_assets is True:
    - renames asset if not colliding with another asset (or uses fallback if free)
    - updates description
    - adds lowercased spec-prefixed tags (truncated to 255 chars); with spec.prune_tags, removes the spec-prefixed
      tags the discovery no longer gives (authorized users are never removed)
    - updates lifecycle if empty or matching last written value (_lifecycle)
    - adds existing member_emails to product.authorized_users; not while RBAC mode is on, where that list follows the
      memberships and refuses other writes (dojo/pro/rbac/mirror.py): the matching users are counted as members_skipped
    Counts go to op.summary (assets_created, assets_updated, renames_skipped, members_added, members_skipped).
    """
    if not record.product_id or not record.product or not is_live(record.product):
        return  # an archived asset is left as it was (P3 3.7)

    from dojo.authorization.authorization import user_has_permission  # noqa: PLC0415
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415
    from dojo.models import Dojo_User, Product  # noqa: PLC0415
    from dojo.product_attributes.models import Product_Lifecycle  # noqa: PLC0415

    if not user_has_permission(user, record.product, Permissions.Product_Edit):
        if op is not None:
            if op.warnings is None:
                op.warnings = []
            op.warnings.append(f"{record.display_name}: {user.username} cannot edit asset {record.product.name}")
        return

    connector = record.connector
    spec = spec_for(connector)
    if not spec or not spec.refresh_assets:
        return

    product = record.product
    product_dirty = False
    record_dirty = False

    # 1. Rename
    desired_name = str(getattr(discovered, "asset_name", None) or getattr(discovered, "vendor_name", None) or "").strip()
    if desired_name and desired_name != product.name:
        collision = Product.objects.filter(name__iexact=desired_name).exclude(pk=product.pk).exists()
        if collision:
            fallback = str(getattr(discovered, "fallback_asset_name", "") or "").strip()
            if fallback and fallback != product.name and not Product.objects.filter(name__iexact=fallback).exclude(pk=product.pk).exists():
                product.name = fallback
                product_dirty = True
            elif op is not None:
                if op.warnings is None:
                    op.warnings = []
                op.warnings.append(f"{record.display_name}: cannot rename {product.name} to {desired_name}: name is taken")
                if not isinstance(op.summary, dict):
                    op.summary = {}
                op.summary["renames_skipped"] = op.summary.get("renames_skipped", 0) + 1
        else:
            product.name = desired_name
            product_dirty = True

    # 2. Description
    desc = getattr(discovered, "description", "")
    if desc and desc != product.description:
        product.description = desc
        product_dirty = True

    # 3. Tags
    disc_tags = getattr(discovered, "tags", ()) or ()
    prefix = f"{spec.key}:"
    wanted_tags = set()
    for tag in disc_tags:
        tag_str = str(tag).strip().lower()
        if tag_str:
            wanted_tags.add((tag_str if tag_str.startswith(prefix) else f"{prefix}{tag_str}")[:255])
    if wanted_tags or spec.prune_tags:
        current_tags = list(product.tags.all())
        existing_tags = {t.name.lower() for t in current_tags}
        tags_added = False
        for tag_name in sorted(wanted_tags - existing_tags):
            product.tags.add(tag_name)
            tags_added = True
        if tags_added:
            product_dirty = True
        if spec.prune_tags:
            # The vendor's own tags follow the vendor: one it no longer gives (an old owner or system) is removed
            stale = [t for t in current_tags if t.name.lower().startswith(prefix) and t.name.lower() not in wanted_tags]
            if stale:
                product.tags.remove(*stale)
                product_dirty = True

    # 4. Lifecycle
    disc_lifecycle = getattr(discovered, "lifecycle", "")
    if disc_lifecycle:
        lc_value = str(disc_lifecycle).strip().lower()
        if lc_value:
            lc_row = Product_Lifecycle.objects.filter(value=lc_value).first()
            if lc_row is None:
                if op is not None:
                    if op.warnings is None:
                        op.warnings = []
                    op.warnings.append(f"{record.display_name}: lifecycle option with value '{lc_value}' does not exist")
            else:
                last_written = (record.attributes or {}).get("_lifecycle")
                current_lc_val = product.lifecycle.value if product.lifecycle else None
                if product.lifecycle is None or (last_written and current_lc_val == last_written):
                    if product.lifecycle_id != lc_row.id:
                        product.lifecycle = lc_row
                        product_dirty = True
                    if record.attributes is None:
                        record.attributes = {}
                    if record.attributes.get("_lifecycle") != lc_row.value:
                        record.attributes["_lifecycle"] = lc_row.value
                        record_dirty = True

    # 5. Member Emails
    disc_emails = getattr(discovered, "member_emails", ()) or ()
    if disc_emails:
        emails = [str(e).strip().lower() for e in disc_emails if str(e).strip()]
        if emails:
            matching_users = list(Dojo_User.objects.filter(email__in=emails))
            current_user_ids = set(product.authorized_users.values_list("id", flat=True))
            users_to_add = [u for u in matching_users if u.id not in current_user_ids]
            if users_to_add and rbac_mode.enabled():
                if op is not None:
                    if not isinstance(op.summary, dict):
                        op.summary = {}
                    op.summary["members_skipped"] = op.summary.get("members_skipped", 0) + len(users_to_add)
                users_to_add = []
            if users_to_add:
                product.authorized_users.add(*users_to_add)
                product_dirty = True
                if op is not None:
                    if not isinstance(op.summary, dict):
                        op.summary = {}
                    op.summary["members_added"] = op.summary.get("members_added", 0) + len(users_to_add)

    if product_dirty:
        product.save()
        if op is not None:
            if not isinstance(op.summary, dict):
                op.summary = {}
            op.summary["assets_updated"] = op.summary.get("assets_updated", 0) + 1

    if record_dirty:
        record.save(update_fields=["attributes"])


def _record_tests(record: UpstreamRecord) -> list[Test]:
    tests = [row.test for row in record.tests.select_related("test").all() if row.test_id]
    if getattr(record, "test_id", None) and record.test and record.test not in tests:
        tests.append(record.test)
    return tests


def _move_tests_within_asset(record: UpstreamRecord, spec: ConnectorSpec, product, engagement, user) -> None:
    """
    An engagement-only edit (same asset): move the record's tests into the chosen engagement, or into the
    connector engagement when none is chosen, keeping their row links, so the next sync reimports into them.
    Always a Move whatever remap_findings says: nothing is closed and no engagement is deleted. A risk
    acceptance moves with the tests when it covers only their findings; a mixed one refuses the edit.
    """
    tests = _record_tests(record)
    if not tests:
        return
    target = engagement or connector_engagement(record.connector, spec, product, user, create=True)
    moving = [t for t in tests if t.engagement_id != target.id]
    if moving:
        test_ids = {t.id for t in moving}
        risk_acceptances_to_move = []
        for eng in {t.engagement for t in moving}:
            for ra in eng.risk_acceptance.all():
                ra_test_ids = set(ra.accepted_findings.values_list("test_id", flat=True).distinct())
                if ra_test_ids & test_ids:
                    if ra_test_ids - test_ids:
                        raise ConnectorError(_("A risk acceptance covers findings of other records. Split it first, "
                                               "or use Start Fresh."))
                    risk_acceptances_to_move.append((eng, ra))
        for t in moving:
            t.engagement = target
            t.save(update_fields=["engagement"])
        for eng, ra in risk_acceptances_to_move:
            target.risk_acceptance.add(ra)
            eng.risk_acceptance.remove(ra)
    # map_record keeps the row links only while the record's engagement already equals the requested one
    record.engagement = engagement


@transaction.atomic
def remap_record(record: UpstreamRecord, *, product, mode: str = RemapMode.MOVE, user,
                 engagement=None) -> UpstreamRecord:
    """
    Remap a record to another asset: Move findings and tests to the new asset, or Start Fresh
    by closing active findings on the old asset and clearing tests for fresh import.
    """
    if engagement is not None and engagement.product_id != product.id:
        raise ConnectorError(_("The engagement does not belong to the selected asset."))
    if record.connector_id and UpstreamOperation.objects.filter(
        connector_id=record.connector_id,
        operation=OperationType.SYNC,
        status=OperationStatus.RUNNING,
    ).exists():
        msg = _("Cannot remap record while a sync operation is running.")
        raise ConnectorError(msg)
    # A remap re-enables rows whose test was deleted, on every path below
    record.tests.filter(test__isnull=True).update(imported_at=None)
    from dojo.engagement.services import reassign_engagement_product_endpoints  # noqa: PLC0415
    from dojo.pro.connectors import tasks  # noqa: PLC0415
    from dojo.pro.prioritization.tasks import schedule_product_recalculation  # noqa: PLC0415
    from dojo.sla_config.helpers import async_update_sla_expiration_dates_sla_config_sync  # noqa: PLC0415
    from dojo.utils import schedule_product_grade  # noqa: PLC0415

    old = record.product
    spec = spec_for(record.connector) if old is not None else None
    if old is not None and old.id == product.id and spec.engine != Engine.ASSETS:
        _move_tests_within_asset(record, spec, product, engagement, user)
    if old is None or old.id == product.id:
        return map_record(record, product=product, engagement=engagement)

    if spec.engine == Engine.ASSETS:
        return map_record(record, product=product, engagement=engagement)

    tests = _record_tests(record)

    if not tests:
        if spec.engine == Engine.OSS_API:
            _detach_configuration(record.api_scan_configuration)
            new_config = Product_API_Scan_Configuration.objects.create(
                product=product,
                tool_configuration=record.connector.tool_configuration,
                service_key_1=record.vendor_id if spec.record_key_is_service_key else None,
                service_key_2=record.vendor_key_2 or None,
            )
            record.api_scan_configuration = new_config
        record.product = product
        record.engagement = engagement
        record.mapped_at = timezone.now()
        record.state = RecordState.GOOD
        record.save()
        transaction.on_commit(lambda: schedule_product_grade(old.id))
        transaction.on_commit(lambda: schedule_product_grade(product.id))
        transaction.on_commit(lambda: schedule_product_recalculation(old.id))
        transaction.on_commit(lambda: schedule_product_recalculation(product.id))
        if getattr(old, "sla_configuration_id", None) != getattr(product, "sla_configuration_id", None):
            transaction.on_commit(lambda: async_update_sla_expiration_dates_sla_config_sync(product.sla_configuration_id, [product.id]))
        return record

    if mode == RemapMode.START_FRESH:
        finding_ids = list(Finding.objects.filter(test__in=tests, active=True).values_list("id", flat=True))
        if spec.engine == Engine.OSS_API:
            _detach_configuration(record.api_scan_configuration)
            record.api_scan_configuration = None
        record.tests.update(test=None, imported_at=None)
        record.engagement = None
        record.product = None
        record.save(update_fields=["engagement", "product", "api_scan_configuration"])
        record = map_record(record, product=product, engagement=engagement)
        transaction.on_commit(lambda: dojo_dispatch_task(tasks.close_remapped_findings, finding_ids, user.id, record.id))
    else:  # RemapMode.MOVE
        old_engagements = {t.engagement for t in tests if t.engagement_id}
        test_ids = {t.id for t in tests}
        risk_acceptances_to_move = []
        for eng in old_engagements:
            for ra in eng.risk_acceptance.all():
                ra_test_ids = set(ra.accepted_findings.values_list("test_id", flat=True).distinct())
                overlap = ra_test_ids.intersection(test_ids)
                if overlap:
                    diff = ra_test_ids.difference(test_ids)
                    if diff:
                        raise ConnectorError(_("A risk acceptance covers findings of other records. Split it first, or use Start Fresh."))
                    risk_acceptances_to_move.append((eng, ra))

        if spec.engine == Engine.OSS_API:
            old_config = record.api_scan_configuration
            new_config = Product_API_Scan_Configuration.objects.create(
                product=product,
                tool_configuration=record.connector.tool_configuration,
                service_key_1=record.vendor_id if spec.record_key_is_service_key else None,
                service_key_2=record.vendor_key_2 or None,
            )
            record.api_scan_configuration = new_config
            for t in tests:
                t.api_scan_configuration = new_config
                t.save(update_fields=["api_scan_configuration"])
            _detach_configuration(old_config)

        old_eng = tests[0].engagement if len(old_engagements) == 1 else None
        target_connector_eng = engagement or connector_engagement(record.connector, spec, product, user, create=False)

        if old_eng and old_eng.test_set.count() == len(tests) and target_connector_eng is None:
            old_eng.product = product
            old_eng.save(update_fields=["product"])
            reassign_engagement_product_endpoints(old_eng, old, product)
            target_engagement = old_eng
        else:
            staging = Engagement.objects.create(
                name=f"{spec.display_name} Connector - {record.connector.label} (staging)"[:300],
                product=old,
                engagement_type="CI/CD",
                status="In Progress",
                active=True,
                lead=user,
                target_start=timezone.now().date(),
                target_end=(timezone.now() + timedelta(days=365)).date(),
            )
            for t in tests:
                t.engagement = staging
                t.save(update_fields=["engagement"])
            staging.product = product
            staging.save(update_fields=["product"])
            reassign_engagement_product_endpoints(staging, old, product)

            if target_connector_eng is not None:
                for t in tests:
                    t.engagement = target_connector_eng
                    t.save(update_fields=["engagement"])
                staging.delete()
                target_engagement = target_connector_eng
            else:
                staging.name = f"{spec.display_name} Connector - {record.connector.label}"[:300]
                staging.description = _('Findings imported by the %(tool)s upstream connector "%(label)s".') % {
                    "tool": spec.display_name,
                    "label": record.connector.label,
                }
                staging.save(update_fields=["name", "description"])
                target_engagement = staging

        for eng, ra in risk_acceptances_to_move:
            if eng.id != target_engagement.id:
                target_engagement.risk_acceptance.add(ra)
                eng.risk_acceptance.remove(ra)

        for eng in old_engagements:
            if eng.id != target_engagement.id:
                if (not eng.test_set.exists()
                        and not eng.notes.exists()
                        and not eng.files.exists()
                        and not eng.risk_acceptance.exists()):
                    eng.delete()

        record.product = product
        record.engagement = target_engagement
        record.state = RecordState.GOOD
        record.mapped_at = timezone.now()
        record.save(update_fields=["product", "engagement", "state", "mapped_at", "api_scan_configuration"])

    transaction.on_commit(lambda: schedule_product_grade(old.id))
    transaction.on_commit(lambda: schedule_product_grade(product.id))
    transaction.on_commit(lambda: schedule_product_recalculation(old.id))
    transaction.on_commit(lambda: schedule_product_recalculation(product.id))
    if getattr(old, "sla_configuration_id", None) != getattr(product, "sla_configuration_id", None):
        transaction.on_commit(lambda: async_update_sla_expiration_dates_sla_config_sync(product.sla_configuration_id, [product.id]))

    return record


def finalize(record: UpstreamRecord, user) -> UpstreamRecord:
    """Record that a user has finalized the mapping or state of this record."""
    record.finalized_at = timezone.now()
    record.finalized_by = user
    record.save(update_fields=["finalized_at", "finalized_by"])
    return record


def set_record_state(record: UpstreamRecord, state: str, *, user=None) -> UpstreamRecord:
    """Ignore a record, or put an ignored one back: GOOD when it is still mapped, NEW otherwise."""
    if state == RecordState.IGNORED:
        record.state = RecordState.IGNORED
    elif state in {RecordState.GOOD, RecordState.NEW}:
        spec = spec_for(record.connector)
        if spec.engine in {Engine.FETCH, Engine.ASSETS}:
            record.state = RecordState.GOOD if record.product_id else RecordState.NEW
        else:
            record.state = RecordState.GOOD if (record.api_scan_configuration_id and record.product_id) else RecordState.NEW
        if record.state == RecordState.NEW:
            record.mapped_at = None
    else:
        raise ConnectorError(_("This state is set by discovery and syncs, not by hand."))
    if user is not None:
        record.finalized_at = timezone.now()
        record.finalized_by = user
        update_fields = ["state", "finalized_at", "finalized_by"]
        if record.state == RecordState.NEW:
            update_fields.append("mapped_at")
        record.save(update_fields=update_fields)
    else:
        record.save(update_fields=["state", "mapped_at"] if record.state == RecordState.NEW else ["state"])
    return record


@transaction.atomic
def delete_record(record: UpstreamRecord) -> None:
    """Delete the record and its API Scan Configuration; imported tests and findings are kept."""
    _detach_configuration(record.api_scan_configuration)
    record.delete()


# --------------------------------------------------------------------------------------------------
# Operations (queued here, executed by tasks.run_operation in Celery)
# --------------------------------------------------------------------------------------------------

def syncable_records(connector: UpstreamConnector):
    """
    The records a sync imports. Never one whose asset, engagement or test is archived (P3 3.7): a reimport would close
    archived findings, and archiving never changes a finding's state. The first sync after the restore imports them.
    """
    spec = get_spec(connector.connector_key)
    qs = (connector.records.filter(state=RecordState.GOOD, product__isnull=False)
          .filter(live_q(Product, "product__"))
          .filter(Q(engagement__isnull=True) | live_q(Engagement, "engagement__"))
          .exclude(tests__test__in=Test.objects.exclude(live_q(Test)).values("id")))
    if spec and spec.engine == Engine.OSS_API:
        qs = qs.filter(api_scan_configuration__isnull=False)
    return qs


def request_operation(connector: UpstreamConnector, operation: str, *, user=None,
                      trigger: str = OperationTrigger.MANUAL) -> UpstreamOperation:
    from dojo.pro.connectors import tasks  # noqa: PLC0415 -- lazy import, tasks imports this module

    spec = spec_for(connector)
    if operation == OperationType.DISCOVER and not spec.supports_discovery:
        raise ConnectorError(_("Discovery is not available for %(tool)s.") % {"tool": spec.display_name})
    if not connector.has_secret:
        raise ConnectorError(_("No secret is stored for this connector. Edit the configuration to add one."))
    if operation == OperationType.SYNC:
        if spec and (spec.connector_type == ConnectorType.ASSETS or spec.engine == Engine.ASSETS):
            has_records = connector.records.filter(product__isnull=False, state__in=[RecordState.GOOD, RecordState.MISSING]).exists()
        else:
            has_records = syncable_records(connector).exists()
        if not has_records:
            raise ConnectorError(_("There are no mapped records to sync. Map a record to an asset first."))
    # Lock the connector row so two overlapping requests (a beat and a click, or two beats) cannot both pass
    # the "already queued" check and queue the same sync twice.
    with transaction.atomic():
        UpstreamConnector.objects.select_for_update().only("pk").get(pk=connector.pk)
        if connector.operations.filter(operation=operation, status__in=UNFINISHED_STATUSES,
                                       queued_at__gte=timezone.now() - STALLED_AFTER).exists():
            raise ConnectorError(_("A run of this kind is already queued or in progress."))
        op = UpstreamOperation.objects.create(connector=connector, operation=operation, trigger=trigger,
                                              requested_by=user if getattr(user, "pk", None) else None)
    transaction.on_commit(lambda: dojo_dispatch_task(tasks.run_operation, op.id, force_async=True))
    return op


def check_location(connector: UpstreamConnector, policy: egress.EgressPolicy | None = None) -> None:
    """Refuse to contact a location the egress policy does not allow (SSRF)."""
    try:
        egress.check_url(connector.location, policy or egress.EgressPolicy.from_settings())
    except SSRFError as exc:
        raise ConnectorError(_refused(exc)) from exc


def _refused(exc: SSRFError) -> str:
    return _("The location was refused: %(reason)s") % {"reason": exc}


def _runtime_tool_configuration(connector: UpstreamConnector) -> Tool_Configuration:
    """An in-memory copy of the connector's Tool_Configuration carrying the decrypted secret. Never saved."""
    tool = Tool_Configuration.objects.select_related("tool_type").get(pk=connector.tool_configuration_id)
    tool.api_key = prepare_for_view(connector.secret) if connector.secret else None
    tool.authentication_type = "API"

    def refuse_save(*args, **kwargs):
        msg = "A Tool_Configuration carrying a decrypted secret must never be saved."
        raise RuntimeError(msg)

    tool.save = refuse_save
    return tool


def _runtime_api_scan_configuration(record: UpstreamRecord, tool: Tool_Configuration,
                                    ) -> Product_API_Scan_Configuration:
    config = Product_API_Scan_Configuration.objects.select_related("product").get(pk=record.api_scan_configuration_id)
    config.tool_configuration = tool  # cached on the instance: the OSS API client reads the in-memory secret
    return config


def connector_engagement(connector: UpstreamConnector, spec: ConnectorSpec, product, user, *,
                         create: bool = True) -> Engagement | None:
    """Find or create the canonical CI/CD connector engagement on an asset."""
    product_id = product.id if hasattr(product, "id") else product
    name = f"{spec.display_name} Connector - {connector.label}"[:300]
    engagement = Engagement.objects.filter(product_id=product_id, name=name).order_by("-id").first()
    if engagement or not create:
        return engagement
    return Engagement.objects.create(
        name=name, product_id=product_id, engagement_type="CI/CD", status="In Progress",
        active=True, lead=user, target_start=timezone.now().date(),
        target_end=(timezone.now() + timedelta(days=365)).date(),
        description=_('Findings imported by the %(tool)s upstream connector "%(label)s".')
        % {"tool": spec.display_name, "label": connector.label},
    )


def _connector_engagement(connector: UpstreamConnector, spec: ConnectorSpec, record: UpstreamRecord, user,
                          ) -> Engagement:
    if record.engagement_id and record.engagement and record.engagement.product_id == record.product_id:
        return record.engagement
    engagement = connector_engagement(connector, spec, record.product, user, create=True)
    record.engagement = engagement
    record.save(update_fields=["engagement"])
    return engagement


def _preflight(tool: Tool_Configuration, config: Product_API_Scan_Configuration) -> None:
    """
    Check the record against the tool before importing, with the OSS client's own connection test.

    Some OSS API parsers (SonarQube) log a failed request and import nothing instead of raising, which would
    read as a successful sync with zero findings; the connection test raises instead.
    """
    api = create_API(tool)
    if api is not None and hasattr(api, "test_product_connection"):
        api.test_product_connection(config)


def _import_record(connector: UpstreamConnector, spec: ConnectorSpec, record: UpstreamRecord, tool, user):
    config = _runtime_api_scan_configuration(record, tool)
    _preflight(tool, config)
    engagement = _connector_engagement(connector, spec, record, user)
    row, _ = record.tests.get_or_create(subtype="default", defaults={"enabled": True})
    test = row.test if row.test_id and row.test and row.test.engagement_id == engagement.id else None
    # auto_create_context only lets the facade create the "Development" environment when it is missing
    options = {"user": user, "scan_file": None, "scan_type": spec.scan_type, "api_scan_configuration": config,
               "minimum_severity": _minimum_severity(row, connector), "environment": "Development",
               "auto_create_context": True}
    first_subtype = spec.effective_subtypes[0] if spec.effective_subtypes else None
    if first_subtype and first_subtype.parser:
        parser_inst = import_string(first_subtype.parser)(options=connector.options or {})
        options["importer_class"] = ConnectorImporter
        options["reimporter_class"] = ConnectorReImporter
        options["parser"] = parser_inst

    with hooks.strict_api_pull():
        if test is not None:
            test.api_scan_configuration = config  # the reimporter keeps the test's instance when the pks match
            result = reimport_scan(test=test, close_old_findings=True, **options)
        else:
            result = import_scan(engagement=engagement, test_title=record.display_name[:255], **options)
    if row.test_id != result.test.id:
        row.test = result.test
        row.imported_at = timezone.now()
        row.save(update_fields=["test", "imported_at"])
    return result


def _tests_titled(engagement, title: str) -> set[int]:
    """Ids of the engagement's tests with this title, taken before an import so a failure cleans up only its own."""
    if engagement is None or not title:
        return set()
    return set(Test.objects.filter(engagement=engagement, title=title).values_list("id", flat=True))


def _cleanup_empty_test_on_failure(engagement, title: str, existing_ids: set[int]) -> None:
    if engagement is None or not title:
        return
    try:
        qs = Test.objects.filter(engagement=engagement, title=title).exclude(id__in=existing_ids)
        for t in qs:
            if not Finding.objects.filter(test=t).exists():
                t.delete()
    except Exception:
        logger.exception("Failed to clean up empty test after import failure for engagement %s",
                         getattr(engagement, "id", None))


def _minimum_severity(row: UpstreamRecordTest, connector: UpstreamConnector) -> str:
    """The stricter of the row's and the connector's minimum severity: a row never imports below its connector."""
    levels = [level for level in (row.minimum_severity, connector.minimum_severity) if level in Finding.SEVERITIES]
    if not levels:
        return row.minimum_severity or connector.minimum_severity
    return min(levels, key=Finding.SEVERITIES.get)


def _safe_error(exc: BaseException) -> str:
    # A connection the egress policy refused mid-run (a redirect, an OSS client's own request)
    message = _refused(exc) if isinstance(exc, SSRFError) else str(exc) or exc.__class__.__name__
    text, _was_redacted = redact_text(message)
    return text[:MAX_ERROR_LENGTH]


def _sync_locations(op: UpstreamOperation, record: UpstreamRecord, items, *, complete: bool) -> None:
    """
    Connector Location Inventory: reconcile the record's cloud resources after its fetches. A record over the ceiling,
    or whose locations cannot be written, fails loudly (an operation error naming it) and changes nothing; the sync
    goes on with the next record.
    """
    try:
        counts = locations.reconcile(record, items, complete=complete)
    except locations.LocationLimitExceeded as exc:
        op.errors.append(f"{record.display_name}: {exc}")
        return
    except SoftTimeLimitExceeded:
        raise
    except Exception:
        logger.warning("Upstream connector %s: locations of record %s could not be recorded", record.connector_id,
                       record.id, exc_info=True)
        op.errors.append(f"{record.display_name}: "
                         + _("its cloud resources could not be recorded; they were left unchanged."))
        return
    if op.summary is None:
        op.summary = {}
    total = op.summary.setdefault("locations", dict.fromkeys(counts, 0))
    for key, value in counts.items():
        total[key] = total.get(key, 0) + value


def _run_fetch_sync(op: UpstreamOperation, connector: UpstreamConnector, spec: ConnectorSpec) -> None:
    user = op.requested_by or connector.created_by
    if user is None:
        raise ConnectorError(_("No user to attribute the imports to: the connector's creator was deleted."))
    fetcher_cls = import_string(spec.fetcher)
    ctx = fetch_context(connector, spec)
    fetcher = fetcher_cls(ctx)

    records = list(
        syncable_records(connector)
        .order_by(F("last_synced_at").asc(nulls_first=True))
        .select_related("product", "engagement")
        .prefetch_related("tests__test"),
    )
    deferred = []
    skipped_count = 0
    subtype_counts = {}
    subtypes_by_key = {st.key: st for st in spec.effective_subtypes}
    single_subtype = len(spec.effective_subtypes) == 1

    for idx, record in enumerate(records):
        if time.monotonic() > ctx.deadline:
            deferred.extend(records[idx:])
            break

        view = RecordView(
            vendor_id=record.vendor_id,
            vendor_key_2=record.vendor_key_2,
            vendor_name=record.vendor_name,
            kind=record.kind,
            attributes=record.attributes or {},
        )

        if not user_has_permission(user, record.product, Permissions.Import_Scan_Result):
            err_msg = _("%(user)s is not allowed to import findings into %(asset)s.") % {
                "user": user.username, "asset": record.product.name,
            }
            op.errors.append(f"{record.display_name}: {err_msg}")
            continue

        engagement = _connector_engagement(connector, spec, record, user)
        record_failed = False
        rate_limited = False
        # Location inventory is complete only when every enabled subtype of the record was fetched in this run, and
        # it is left unchanged when any subtype's fetch or import failed (what was read is not recorded either)
        wanted_subtypes, fetched_subtypes = set(), set()
        subtype_failed = False

        for row in record.tests.all().order_by("id"):
            subtype = subtypes_by_key.get(row.subtype)
            if not subtype:
                continue

            is_enabled = row.enabled and subtype_on(subtype, connector.options or {})
            if is_enabled:
                wanted_subtypes.add(subtype.key)

            if row.imported_at is not None and not row.test_id:
                reason = "The underlying test was deleted. Re-map this record to re-enable."
                skipped_count += 1
                UpstreamOperationImport.objects.create(
                    operation=op, record=record, record_label=record.display_name[:500],
                    subtype=subtype.key, test=None, test_import=None,
                    reimport=False, succeeded=False, skipped_reason=reason,
                )
                continue

            if not is_enabled:
                if row.test_id and row.test:
                    try:
                        empty_file = ContentFile(subtype.empty_report, name=subtype.file_name)
                        importer_kwargs = {}
                        if subtype.parser:
                            parser_inst = import_string(subtype.parser)(options=connector.options or {})
                            importer_kwargs["reimporter_class"] = ConnectorReImporter
                            importer_kwargs["parser"] = parser_inst

                        with crum.impersonate(user):
                            result = reimport_scan(
                                test=row.test, scan_file=empty_file, scan_type=subtype.scan_type,
                                close_old_findings=True, user=user, auto_create_context=True,
                                minimum_severity=_minimum_severity(row, connector),
                                **importer_kwargs,
                            )
                        op.findings_closed += result.closed
                        UpstreamOperationImport.objects.create(
                            operation=op, record=record, record_label=record.display_name[:500],
                            subtype=subtype.key, test=row.test, test_import=result.test_import,
                            reimport=True, succeeded=True, findings_closed=result.closed,
                        )
                    except SoftTimeLimitExceeded:
                        raise
                    except Exception as exc:
                        logger.warning("Upstream connector %s: close-old failed for record %s subtype %s",
                                       connector.id, record.id, subtype.key, exc_info=True)
                        error = _safe_error(exc)
                        UpstreamOperationImport.objects.create(
                            operation=op, record=record, record_label=record.display_name[:500],
                            subtype=subtype.key, test=row.test, test_import=None,
                            reimport=True, succeeded=False, error=error,
                        )
                        op.errors.append(f"{record.display_name} [{subtype.label}]: {error}")
                        record_failed = True
                        subtype_failed = True
                continue

            outcome = UpstreamOperationImport(
                operation=op, record=record, record_label=record.display_name[:500],
                subtype=subtype.key,
            )
            had_test = bool(row.test_id and row.test and row.test.engagement_id == engagement.id)
            title = record.display_name[:255] if single_subtype else f"{record.display_name} ({subtype.label})"[:255]
            existing_ids = set() if had_test else _tests_titled(engagement, title)
            try:
                report = fetcher.fetch(view, subtype)
                fetched_subtypes.add(subtype.key)
                scan_file = ContentFile(report.content, name=report.file_name)
                min_sev = _minimum_severity(row, connector)

                importer_kwargs = {}
                if subtype.parser:
                    parser_inst = import_string(subtype.parser)(options=connector.options or {})
                    importer_kwargs["importer_class"] = ConnectorImporter
                    importer_kwargs["reimporter_class"] = ConnectorReImporter
                    importer_kwargs["parser"] = parser_inst

                with crum.impersonate(user):
                    if had_test:
                        result = reimport_scan(
                            test=row.test, scan_file=scan_file, scan_type=subtype.scan_type,
                            close_old_findings=True, user=user, auto_create_context=True,
                            minimum_severity=min_sev, **importer_kwargs,
                        )
                        outcome.reimport = True
                    else:
                        result = import_scan(
                            engagement=engagement, scan_file=scan_file, scan_type=subtype.scan_type,
                            test_title=title, user=user, auto_create_context=True,
                            minimum_severity=min_sev, active=True, verified=True,
                            **importer_kwargs,
                        )
                        outcome.reimport = False

                row.test = result.test
                row.imported_at = timezone.now()
                row.save(update_fields=["test", "imported_at"])

                outcome.succeeded = True
                outcome.test = result.test
                outcome.test_import = result.test_import
                outcome.findings_new = result.new
                outcome.findings_closed = result.closed
                outcome.findings_reactivated = result.reactivated
                outcome.findings_untouched = result.untouched
                outcome.save()

                op.findings_new += result.new
                op.findings_closed += result.closed
                op.findings_reactivated += result.reactivated
                op.findings_untouched += result.untouched

                subtype_counts[subtype.key] = subtype_counts.get(subtype.key, 0) + (result.new or 0)
            except FeatureDisabled as exc:
                outcome.succeeded = False
                outcome.skipped_reason = str(exc)
                outcome.save()
                skipped_count += 1
            except RecordGone as exc:
                record.state = RecordState.MISSING
                record.save(update_fields=["state"])
                outcome.succeeded = False
                outcome.error = _safe_error(exc)
                outcome.save()
                op.errors.append(f"{record.display_name}: {outcome.error}")
                record_failed = True
                break
            except RateLimited as exc:
                outcome.succeeded = False
                outcome.error = _safe_error(exc)
                outcome.save()
                op.errors.append(f"{record.display_name}: {outcome.error}")
                rate_limited = True
                record_failed = True
                break
            except (SoftTimeLimitExceeded, AuthError):
                raise
            except Exception as exc:
                logger.warning("Upstream connector %s: import of record %s subtype %s failed",
                               connector.id, record.id, subtype.key, exc_info=True)
                outcome.succeeded = False
                outcome.error = _safe_error(exc)
                outcome.save()
                op.errors.append(f"{record.display_name} [{subtype.label}]: {outcome.error}")
                subtype_failed = True
                if not had_test:
                    _cleanup_empty_test_on_failure(engagement, title, existing_ids)

        found_locations = fetcher.locations(view)
        if found_locations is not None and not record_failed and not subtype_failed:
            _sync_locations(op, record, found_locations,
                            complete=bool(wanted_subtypes) and wanted_subtypes <= fetched_subtypes)

        if rate_limited:
            deferred.extend(records[idx + 1:])
            break

        if not record_failed:
            record.last_synced_at = timezone.now()
            record.save(update_fields=["last_synced_at"])
            op.records_processed += 1

    if op.summary is None:
        op.summary = {}
    if deferred:
        op.summary["deferred"] = len(deferred)
        msg = _("%(count)s record(s) deferred to the next run.") % {"count": len(deferred)}
        op.warnings.append(msg)
    op.summary["skipped"] = skipped_count
    op.summary["subtypes"] = subtype_counts


def _run_asset_sync(op: UpstreamOperation, connector: UpstreamConnector, spec: ConnectorSpec) -> None:
    if op.warnings is None:
        op.warnings = []
    if op.summary is None:
        op.summary = {}

    user = op.requested_by or connector.created_by
    if user is None:
        op.warnings.append(_("No user to attribute asset sync to: the connector's creator was deleted."))
        return

    fetcher = None
    if spec.fetcher:
        fetcher_cls = import_string(spec.fetcher)
        ctx = fetch_context(connector, spec)
        fetcher = fetcher_cls(ctx)
        res = fetcher.check()
        op.summary["visible"] = res.visible
        if res.warnings:
            op.warnings.extend(res.warnings)
        found = fetcher.discover()
    elif spec.discover:
        found = spec.discover(_runtime_tool_configuration(connector))
    else:
        found = []

    now = timezone.now()
    discovered_map = {(item.vendor_id[:200], item.vendor_key_2[:200]): item for item in found}

    records = list(
        connector.records.filter(product__isnull=False)
        .filter(state__in=[RecordState.GOOD, RecordState.MISSING])
        .select_related("product"),
    )

    processed = 0
    for record in records:
        key = (record.vendor_id, record.vendor_key_2)
        if key in discovered_map:
            item = discovered_map[key]
            if record.state == RecordState.MISSING:
                record.state = RecordState.GOOD
            record.last_seen = now
            record.last_synced_at = now
            record.vendor_name = item.vendor_name[:500]
            record.kind = getattr(item, "kind", RecordKind.PROJECT)
            raw_attrs = getattr(item, "attributes", {}) or {}
            cleaned_attrs = clean_attributes(spec, raw_attrs, connector.options or {}, op.warnings)
            for k, v in (record.attributes or {}).items():
                if k.startswith("_") and k not in cleaned_attrs:
                    cleaned_attrs[k] = v
            record.attributes = cleaned_attrs
            record.save(update_fields=["state", "last_seen", "last_synced_at", "vendor_name", "kind", "attributes"])
            apply_asset_record(record, item, user=user, op=op)
            if fetcher is not None:
                found_locations = fetcher.locations(RecordView(
                    vendor_id=record.vendor_id, vendor_key_2=record.vendor_key_2, vendor_name=record.vendor_name,
                    kind=record.kind, attributes=record.attributes or {}))
                if found_locations is not None:  # discovery listed everything: the inventory is complete
                    _sync_locations(op, record, found_locations, complete=True)
            processed += 1
        elif record.state == RecordState.GOOD:
            record.state = RecordState.MISSING
            record.save(update_fields=["state"])
            processed += 1

    op.records_processed = processed


def _run_sync(op: UpstreamOperation, connector: UpstreamConnector, spec: ConnectorSpec) -> None:
    if spec.engine == Engine.ASSETS or spec.connector_type == ConnectorType.ASSETS:
        _run_asset_sync(op, connector, spec)
        return
    if spec.engine == Engine.FETCH:
        _run_fetch_sync(op, connector, spec)
        return

    user = op.requested_by or connector.created_by
    if user is None:
        raise ConnectorError(_("No user to attribute the imports to: the connector's creator was deleted."))
    tool = _runtime_tool_configuration(connector)
    records = list(syncable_records(connector).select_related("product", "engagement").prefetch_related("tests__test"))
    for record in records:
        outcome = UpstreamOperationImport(operation=op, record=record, record_label=record.display_name[:500],
                                          subtype="default")
        engagement = _connector_engagement(connector, spec, record, user)
        row = record.test_for_subtype("default") or record.tests.filter(subtype="default").first()
        had_test = bool(row and row.test_id and row.test and row.test.engagement_id == engagement.id)
        existing_ids = set() if had_test else _tests_titled(engagement, record.display_name[:255])
        try:
            # The import runs as this user: it may only write where they could import by hand
            if not user_has_permission(user, record.product, Permissions.Import_Scan_Result):
                raise ConnectorError(_("%(user)s is not allowed to import findings into %(asset)s.")
                                     % {"user": user.username, "asset": record.product.name})
            with crum.impersonate(user):
                result = _import_record(connector, spec, record, tool, user)
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:
            logger.warning("Upstream connector %s: import of record %s failed", connector.id, record.id,
                           exc_info=True)
            outcome.error = _safe_error(exc)
            op.errors.append(f"{record.display_name}: {outcome.error}")
            if not had_test:
                _cleanup_empty_test_on_failure(engagement, record.display_name[:255], existing_ids)
        else:
            outcome.succeeded = True
            outcome.reimport = result.mode_resolved == "reimport"
            outcome.test = result.test
            outcome.test_import = result.test_import
            outcome.findings_new = result.new
            outcome.findings_closed = result.closed
            outcome.findings_reactivated = result.reactivated
            outcome.findings_untouched = result.untouched
            op.findings_new += result.new
            op.findings_closed += result.closed
            op.findings_reactivated += result.reactivated
            op.findings_untouched += result.untouched
            record.last_synced_at = timezone.now()
            record.save(update_fields=["last_synced_at"])
        outcome.save()
        op.records_processed += 1


def _run_discovery(op: UpstreamOperation, connector: UpstreamConnector, spec: ConnectorSpec) -> None:
    if op.warnings is None:
        op.warnings = []
    if op.summary is None:
        op.summary = {}

    if spec.validate_discovery:
        # Before the fetcher runs, so a refused run changes no record, asset or organization
        import_string(spec.validate_discovery)(connector, op.requested_by or connector.created_by)

    if spec.engine in {Engine.FETCH, Engine.ASSETS}:
        fetcher_cls = import_string(spec.fetcher)
        ctx = fetch_context(connector, spec)
        fetcher = fetcher_cls(ctx)
        res = fetcher.check()
        op.summary["visible"] = res.visible
        if res.warnings:
            op.warnings.extend(res.warnings)
        found = fetcher.discover()
    else:
        found = spec.discover(_runtime_tool_configuration(connector))
    found = list(found)

    now = timezone.now()
    existing = {(r.vendor_id, r.vendor_key_2): r for r in connector.records.all()}
    seen, created, updated = set(), [], []
    for item in found:
        key = (item.vendor_id[:200], item.vendor_key_2[:200])
        if key in seen:
            continue
        seen.add(key)
        kind = getattr(item, "kind", RecordKind.PROJECT)
        raw_attrs = getattr(item, "attributes", {}) or {}
        cleaned_attrs = clean_attributes(spec, raw_attrs, connector.options or {}, op.warnings)
        record = existing.get(key)
        if record is None:
            created.append(UpstreamRecord(
                connector=connector, vendor_id=key[0], vendor_key_2=key[1],
                vendor_name=item.vendor_name[:500], kind=kind, attributes=cleaned_attrs,
                state=RecordState.NEW, first_seen=now, last_seen=now,
            ))
            continue
        record.last_seen = now
        record.vendor_name = item.vendor_name[:500]
        record.kind = kind
        for k, v in (record.attributes or {}).items():
            if k.startswith("_") and k not in cleaned_attrs:
                cleaned_attrs[k] = v
        record.attributes = cleaned_attrs
        if record.state == RecordState.IGNORED:
            pass
        elif (spec.connector_type == ConnectorType.ASSETS or spec.engine == Engine.ASSETS) and not record.product_id:
            record.state = RecordState.NEW
            record.mapped_at = None
        elif record.state == RecordState.MISSING:
            record.state = RecordState.GOOD
        updated.append(record)

    threshold = now - (spec.missing_grace or timedelta(0))
    for key, record in existing.items():
        if key not in seen and record.state == RecordState.GOOD:
            if record.last_seen is None or record.last_seen <= threshold:
                record.state = RecordState.MISSING
                updated.append(record)

    UpstreamRecord.objects.bulk_create(created)
    UpstreamRecord.objects.bulk_update(updated, ["last_seen", "vendor_name", "kind", "attributes", "state", "mapped_at"])
    op.records_processed = len(seen)

    if spec.prune_vanished_new:
        vanished = connector.records.filter(state=RecordState.NEW, mapped_at__isnull=True)
        ids_to_delete = [r.id for r in vanished if (r.vendor_id, r.vendor_key_2) not in seen]
        if ids_to_delete:
            connector.records.filter(id__in=ids_to_delete).delete()

    if connector.auto_map:
        user = op.requested_by or connector.created_by
        if user is not None:
            import crum  # noqa: PLC0415
            discovered_map = {(item.vendor_id[:200], item.vendor_key_2[:200]): item for item in found}
            records_to_automap = list(
                connector.records.filter(state=RecordState.NEW, mapped_at__isnull=True).order_by("id"),
            )
            matched_count = 0
            created_count = 0
            mapped_kinds = set()
            # The tenant record imports every project's findings: when discovery found projects, auto-map them and
            # leave the tenant unmapped, so auto-map never imports the same findings twice. A tenant with no
            # projects relies on its tenant record alone, so it is still mapped.
            skip_tenants = spec.tenant_covers_projects and any(
                getattr(item, "kind", RecordKind.PROJECT) == RecordKind.PROJECT for item in found)
            with crum.impersonate(user):
                for rec in records_to_automap:
                    if skip_tenants and rec.kind == RecordKind.TENANT:
                        continue
                    disc = discovered_map.get((rec.vendor_id, rec.vendor_key_2))
                    outcome = auto_map_record(rec, user=user, discovered=disc, op=op)
                    if outcome == "matched":
                        matched_count += 1
                    elif outcome == "created":
                        created_count += 1
                    if outcome in {"matched", "created"}:
                        mapped_kinds.add(rec.kind)
            op.summary["matched"] = matched_count
            op.summary["created"] = created_count
            if spec.tenant_covers_projects and mapped_kinds & {RecordKind.TENANT, RecordKind.PROJECT}:
                # Auto-map no longer maps both, but a tenant (or a project) mapped by hand or before still can be
                mapped = connector.records.filter(product__isnull=False, state=RecordState.GOOD)
                if ((RecordKind.TENANT in mapped_kinds and mapped.filter(kind=RecordKind.PROJECT).exists())
                        or (RecordKind.PROJECT in mapped_kinds and mapped.filter(kind=RecordKind.TENANT).exists())):
                    op.warnings.append(_("The tenant record also imports the findings of every project; "
                                         "mapping both imports them twice."))
        else:
            op.warnings.append(_("No user to attribute auto-mapping to: the connector's creator was deleted."))


def refused_credential(exc: BaseException) -> bool:
    """
    The tool refused the credential: an AuthError, or an error (or its cause) carrying HTTP 401 or 403. Not when the
    error or its cause is a RateLimited: an exhausted quota answers 403 too, so the 403 it was raised from is no refusal.
    """
    cause, seen = exc, set()
    while cause is not None and id(cause) not in seen:
        if isinstance(cause, RateLimited):
            return False
        seen.add(id(cause))
        cause = cause.__cause__
    for error in (exc, exc.__cause__):
        if error is None:
            continue
        if isinstance(error, AuthError):
            return True
        status = getattr(error, "status", None)
        if status is None:
            status = getattr(getattr(error, "response", None), "status_code", None)
        if status in {401, 403}:
            return True
    return False


def execute_operation(operation_or_id: int | UpstreamOperation) -> UpstreamOperation | None:
    """Run a queued operation (Celery). Idempotent: an operation that is no longer queued is left alone."""
    operation_id = operation_or_id.id if isinstance(operation_or_id, UpstreamOperation) else int(operation_or_id)
    claimed = UpstreamOperation.objects.filter(pk=operation_id, status=OperationStatus.QUEUED).update(
        status=OperationStatus.RUNNING, start_time=timezone.now())
    if not claimed:
        return None
    op = UpstreamOperation.objects.select_related("connector__tool_configuration", "requested_by",
                                                  "connector__created_by").get(pk=operation_id)
    connector = op.connector
    try:
        spec = spec_for(connector)
        policy = egress.EgressPolicy.from_settings()
        check_location(connector, policy)
        # Every session created in the block, the OSS clients' included, is pinned to an address the policy allows
        with egress.enforce(policy):
            if op.operation == OperationType.DISCOVER:
                _run_discovery(op, connector, spec)
            else:
                _run_sync(op, connector, spec)
        op.status = OperationStatus.FAILED if op.errors else OperationStatus.SUCCESS
    except SoftTimeLimitExceeded:
        op.status = OperationStatus.TIMEOUT
        op.errors.append(_("The run exceeded the worker's time limit."))
    except Exception as exc:
        logger.warning("Upstream connector %s: %s failed", connector.id, op.operation, exc_info=True)
        op.status = OperationStatus.FAILED
        op.errors.append(_safe_error(exc))
        if refused_credential(exc):  # Ingestion Health's Auth Failed anomaly reads this marker
            op.summary = {**(op.summary or {}), "auth_refused": True}
    op.end_time = timezone.now()
    op.save()
    _record_diagnostic(op, connector)
    return op


def _record_diagnostic(op: UpstreamOperation, connector: UpstreamConnector) -> None:
    spec = get_spec(connector.connector_key)
    tool = spec.display_name if spec else connector.connector_key
    noun = "Sync" if op.operation == OperationType.SYNC else "Discovery"
    if op.status == OperationStatus.SUCCESS:
        if op.operation == OperationType.SYNC:
            summary = (f"{noun} completed: {op.records_processed} record(s), {op.findings_new} created, "
                       f"{op.findings_closed} closed, {op.findings_reactivated} reactivated, "
                       f"{op.findings_untouched} untouched")
        else:
            matched = (op.summary or {}).get("matched", 0)
            created = (op.summary or {}).get("created", 0)
            if "matched" in (op.summary or {}) or "created" in (op.summary or {}):
                summary = (f"{noun} completed: {op.records_processed} record(s) found, "
                           f"{matched} mapped, {created} assets created")
            else:
                summary = f"{noun} completed: {op.records_processed} record(s) found"
    else:
        summary = f"{noun} failed: {op.errors[0] if op.errors else op.status}"

    summary_extras = []
    skipped = (op.summary or {}).get("skipped", 0)
    deferred = (op.summary or {}).get("deferred", 0)
    if skipped:
        summary_extras.append(f"; {skipped} skipped")
    if deferred:
        summary_extras.append(f"; {deferred} deferred")
    if summary_extras:
        summary += "".join(summary_extras)

    status = {OperationStatus.SUCCESS: Status.SUCCESS, OperationStatus.TIMEOUT: Status.TIMEOUT}.get(op.status,
                                                                                                    Status.FAILED)
    record_event(
        source=Source.CONNECTOR, operation=op.operation.lower(), status=status, summary=summary, provider=tool,
        trigger=Trigger.SCHEDULED if op.trigger == OperationTrigger.SCHEDULED else Trigger.UI,
        detail={
            "operation_id": op.id,
            "records": op.records_processed,
            "errors": op.errors[:20],
            "visible": (op.summary or {}).get("visible", 0),
            "subtypes": (op.summary or {}).get("subtypes", {}),
            "skipped": skipped,
            "deferred": deferred,
            "matched": (op.summary or {}).get("matched", 0),
            "created": (op.summary or {}).get("created", 0),
            "warnings": (op.warnings or [])[:20],
        },
        actor=op.requested_by, config_label=connector.label, config_id=connector.id, related_object=connector,
        origin=op, started_at=op.start_time, finished_at=op.end_time,
    )


# --------------------------------------------------------------------------------------------------
# Scheduling
# --------------------------------------------------------------------------------------------------

def last_slot(now: datetime, at, interval_hours: int) -> datetime:
    """The most recent scheduled time at or before ``now``: ``at`` (local time) then every ``interval_hours``."""
    local = timezone.localtime(now)
    anchor = local.replace(hour=at.hour, minute=at.minute, second=0, microsecond=0)
    if anchor > local:
        anchor -= timedelta(days=1)
    step = timedelta(hours=interval_hours)
    return anchor + step * int((local - anchor) / step)


def dispatch_due(now: datetime | None = None) -> list[UpstreamOperation]:
    """Queue the scheduled syncs and discoveries whose slot has passed (Celery beat, every few minutes)."""
    now = now or timezone.now()
    queued = []
    for connector in UpstreamConnector.objects.filter(enabled=True).exclude(secret="").select_related(
            "tool_configuration", "created_by"):
        spec = get_spec(connector.connector_key)
        if spec is None:
            continue
        plans = [(OperationType.SYNC, connector.sync_interval_hours, connector.sync_time)]
        if spec.supports_discovery:
            plans.append((OperationType.DISCOVER, connector.discovery_interval_hours, connector.discovery_time))
        for operation, interval, at in plans:
            slot = last_slot(now, at, interval)
            if slot < connector.created:
                continue
            if connector.operations.filter(operation=operation, trigger=OperationTrigger.SCHEDULED,
                                           queued_at__gte=slot).exists():
                continue
            try:
                queued.append(request_operation(connector, operation, user=connector.created_by,
                                                trigger=OperationTrigger.SCHEDULED))
            except ConnectorError:
                continue  # nothing mapped yet, or a run is still in progress
    return queued
