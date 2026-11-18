"""
Change Plans (Pro's ``/api/v2/hierarchy/plans/``): a named list of hierarchy operations that is dry-run into a diff
when it is created, reviewed, then applied as a whole.

Operations (Q5): ``create_organization`` (name only), ``create_asset``, ``set_organization``, ``set_parent`` and
``set_fields`` (no ``asset_type``). Pro's other operations are reported with code ``unsupported``.

Dry run (``dry_run``): nothing is written. References are resolved against what the caller may view, then the
operations run in Pro's fixed order (organizations created, assets created, moves, parents, fields; list order within
each) over an in-memory copy of the affected part of the hierarchy, so a later operation sees the effect of an
earlier one (an asset or Organization the plan creates is referenced by its name, a move takes its subtree before
the parents are checked against the new Organization). Each operation is checked against the services' rules (same
Organization, no loop, Product_Edit on every asset involved, Product_Type_Add_Product on a destination, D2) with the
services' own messages; an operation the caller may not perform is ``forbidden`` and its effects are still shown.

Apply (``apply``, then ``execute`` in the background): refused (400) when the stored diff or a new dry run as the
applier has an error, held (409 ``locked``) while an asset's SLA recalculation runs, ``stale`` (409) when the new dry
run no longer matches the recorded diff. ``execute`` locks every Organization involved before it reads a link, dry-runs
again under the locks, and writes through ``services`` in one savepoint under ``pghistory.context(change_plan=id)``:
all or nothing (Pro commits batch by batch; see PROGRESS.md).

Visibility (D3): a plan is visible to its author, its applier and superusers (Pro adds global owners, which this
fork's authorization does not have). The stored diff names only assets and Organizations its author could view
during the dry run (a hidden descendant a move carries is left out, and the move is ``forbidden``), and every read
is redacted again for the viewer (``redact``).
"""
from __future__ import annotations

import contextlib
import csv
import io
import json
import logging
import operator
import time
from dataclasses import dataclass, field
from datetime import timedelta
from decimal import Decimal, InvalidOperation

import pghistory
from crum import impersonate
from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.serializers.json import DjangoJSONEncoder
from django.db import IntegrityError, connection, transaction
from django.db.models import Q
from django.db.models.functions import Lower
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.authorization.authorization import user_has_global_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.models import Dojo_User, Product, Product_Type, SLA_Configuration
from dojo.pro.archived import live
from dojo.pro.hierarchy import queries, services
from dojo.pro.hierarchy.models import AssetLink, ChangePlan, PlanSource, PlanStatus, Relationship
from dojo.product.queries import get_authorized_products
from dojo.product_attributes.models import Product_Lifecycle
from dojo.product_type.queries import get_authorized_product_types

logger = logging.getLogger(__name__)

OPS = ("create_organization", "create_asset", "set_organization", "set_parent", "set_fields")
# Pro's other operations: valid in Pro, not built here (Q5).
PRO_ONLY_OPS = ("add_membership", "remove_membership", "rename_asset", "rename_organization", "update_organization",
                "move_findings", "unlink_host", "link_host", "add_to_dedupe_pool", "merge_assets")
PHASE = {op: index for index, op in enumerate(OPS)}  # Pro's fixed apply order
MAX_OPS = 10_000  # Pro's PlanCreateRequest.ops maxItems
MAX_CSV_ROWS = 10_000  # Pro: "At most 10000 rows"
# Operations one dry run takes: a JSON plan has at most MAX_OPS (Pro's maxItems, checked by the serializer); a CSV row
# makes at most one set_organization, one set_parent and one set_fields, so an upload makes at most 3 x MAX_CSV_ROWS.
MAX_DRY_RUN_OPS = 3 * MAX_CSV_ROWS
# Rows one dry run may read, every read charged, all operations together: the references it resolves (assets,
# Organizations, people, engines, SLA configurations, lifecycles), the assets and Organizations it loads with their
# visibility and edit checks, tags and engines of the assets it sets fields on, the parent chains and subtrees it walks
# and the links of the assets that move. Every read is LIMITed to what is left plus one, so one dry run reads at most
# MAX_PLAN_ROWS + 1 rows (plus the caller's own permission rows, which Django reads once and caches). 100,000 is Pro's
# 10,000 operations at ten rows each (a reference or two, the asset, its visibility and edit rows, its Organization,
# a parent chain); a plan past it fails with code too_large and is split, as Pro advises for larger reorganizations.
MAX_PLAN_ROWS = 100_000
# Hard bounds of one dry run besides MAX_PLAN_ROWS: the database statements it may run (every statement counts, also one
# that returns nothing; past it the operation, and every later one that needs a statement, fails too_large), and its
# wall time (settings.PRO_HIERARCHY_DRY_RUN_DEADLINE_S overrides; checked before every statement, and each statement
# runs with a statement_timeout of at most the time left, so none outlives the deadline; past it the dry run stops with
# queries.ReadTimeoutError: 503 timeout for a request, a failed plan in the background, nothing written either way).
# References are read in chunks of LOAD_CHUNK ids (assets, their visibility and Product_Edit, Organizations, parent
# chains, subtrees, links), so a plan of 30,000 operations needs a few hundred statements at most.
MAX_DRY_RUN_QUERIES = 1_000
DRY_RUN_DEADLINE_S = 60
# The statement_timeout of a dry run's statements is lowered in steps of this many milliseconds and never below one
# step: with less than a step left the deadline counts as passed. A timeout of a few milliseconds would also cancel the
# savepoint ROLLBACK / RELEASE Django runs after an error, leaving the request's transaction broken.
DEADLINE_STEP_MS = 250
LOAD_CHUNK = 1_000
# An asset CSV upload: bytes (checked before the file is read, and again on a read of at most this plus one) and the
# characters of one cell.
MAX_CSV_BYTES = 10 * 1024 * 1024
MAX_CSV_CELL = 4000

PRIORITY_FIELDS = ("business_criticality", "user_records", "revenue", "external_audience", "internet_accessible",
                   "prioritization_engine")
CONTACT_FIELDS = ("technical_contact", "team_manager", "product_manager")
FIELDS = (*PRIORITY_FIELDS, "sla_configuration", "lifecycle", *CONTACT_FIELDS, "tags_add", "tags_remove")
UNSUPPORTED_FIELDS = ("asset_type",)
# The diff's ``field`` for a field change (tags_add / tags_remove both change ``tags``).
DIFF_FIELD = {"tags_add": "tags", "tags_remove": "tags"}

SUMMARY_KEYS = ("ops", "errors", "carried", "warnings", "assets_kept", "assets_moved", "assets_created",
                "assets_removed", "assets_renamed", "fields_changed", "ops_not_allowed", "parents_changed",
                "ops_with_changes", "memberships_added", "memberships_removed", "ops_without_changes",
                "memberships_promoted", "parent_links_removed", "organizations_created", "organizations_renamed",
                "organizations_updated", "organizations_recalculated")

ASSET_ROW = ("id", "name", "prod_type_id", "business_criticality", "user_records", "revenue", "external_audience",
             "internet_accessible", "sla_configuration_id", "lifecycle_id", "technical_contact_id", "team_manager_id",
             "product_manager_id", "async_updating")


class PlanError(Exception):

    """A plan request the state machine refuses (400, Pro's PlanRefused): ``detail``, plus ``errors`` when any."""

    status = 400

    def __init__(self, detail, *, errors=None, code=None):
        super().__init__(detail)
        self.detail = detail
        self.errors = errors or []
        self.code = code


class PlanStaleError(PlanError):

    """409 PlanStale: the current state no longer matches the recorded diff; the plan is now stale."""

    status = 409

    def __init__(self, drift):
        super().__init__(_("The hierarchy changed after this dry run, so the plan no longer matches it. Run a new "
                           "dry run to review the changes again."))
        self.drift = drift


class PlanLockedError(PlanError):

    """409 PlanLocked: assets still recalculating; the plan stays a draft."""

    status = 409

    def __init__(self, locked):
        super().__init__(_("Some assets are still recalculating an earlier change. Apply the plan when it finishes, "
                           "or rebuild it without them."))
        self.locked = locked


class _OpError(Exception):
    def __init__(self, *, code, field, message):
        super().__init__(message)
        self.code, self.field, self.message = code, field, message


def ref_help(key="name"):
    return _('Use an id, or {"match": {"%(key)s": "..."}} when the id is not known.') % {"key": key}


def required_message():
    return _("This field may not be null.")


def forbidden_organization_message():
    return _("No permission to add assets to this organization.")


def _now():
    """The dry run's clock (time.monotonic), one name for tests to drive."""
    return time.monotonic()


def too_many_queries_message():
    return _("This plan needs more than %(max)s database queries to check. Split it into smaller plans.") % {
        "max": MAX_DRY_RUN_QUERIES}


def chunks(ids):
    ids = list(ids)
    for start in range(0, len(ids), LOAD_CHUNK):
        yield ids[start:start + LOAD_CHUNK]


def too_large_message():
    return _("This plan reads more than %(max)s rows (what it names, the parent chains it checks, the subtrees its "
             "moves take along and their links). Split it into smaller plans.") % {"max": MAX_PLAN_ROWS}


def ops_help():
    return _("Unknown operation. Use one of: %(ops)s.") % {"ops": ", ".join(OPS)}


# --------------------------------------------------------------------------------------------------
# References
# --------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Ref:
    kind: str  # "id" | "name"
    value: object

    def text(self):
        return str(self.value)

    def as_json(self, key="name"):
        return {"id": self.value} if self.kind == "id" else {"match": {key: self.value}}


def parse_ref(value, key="name"):
    """12, {"id": 12} or {"match": {key: "..."}}; anything else is None (invalid)."""
    if isinstance(value, int) and not isinstance(value, bool):
        return Ref("id", value)
    if isinstance(value, dict):
        if set(value) == {"id"} and isinstance(value["id"], int) and not isinstance(value["id"], bool):
            return Ref("id", value["id"])
        match = value.get("match")
        if set(value) == {"match"} and isinstance(match, dict) and set(match) == {key}:
            name = match[key]
            if isinstance(name, str) and name.strip():
                return Ref("name", name)
    return None


# Keys of the objects a dry run tracks: an existing asset is its id; one the plan creates is ("new", name). An
# existing Organization is its id; one the plan creates is ("org", name).
def new_asset(name):
    return ("new", name)


def new_organization(name):
    return ("org", name)


@dataclass
class Op:
    index: int
    raw: object
    name: str | None = None  # the "op" value, when it is a string
    refs: dict = field(default_factory=dict)  # argument -> Ref | None (None: given as null)
    values: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)  # (code, field, message)
    asset: object = None  # the resolved asset key
    resolved: dict = field(default_factory=dict)  # argument -> key / object id
    allowed: bool = True
    changed: bool = False


def parse(raw_ops):
    """Shape checks that need no database: one Op per raw operation, in the plan's order."""
    ops = []
    for index, raw in enumerate(raw_ops):
        op = Op(index=index, raw=raw)
        ops.append(op)
        name = raw.get("op") if isinstance(raw, dict) else None
        op.name = name if isinstance(name, str) else None
        if op.name in PRO_ONLY_OPS:
            op.errors.append(("unsupported", "op", _("'%(op)s' is not supported here. Use one of: %(ops)s.")
                              % {"op": op.name, "ops": ", ".join(OPS)}))
            continue
        if op.name not in OPS:
            op.errors.append(("invalid", "op", ops_help()))
            continue
        _PARSERS[op.name](op, raw)
    return ops


def _need_ref(op, raw, argument, *, key="name", nullable=False, optional=False, missing=None):
    if argument not in raw:
        if optional:
            return
        if missing is not None:
            op.errors.append(("invalid", argument, missing))
        elif not nullable:
            op.errors.append(("invalid", argument, required_message()))
        return
    value = raw[argument]
    if value is None:
        if nullable:
            op.refs[argument] = None
        else:
            op.errors.append(("invalid", argument, required_message()))
        return
    ref = parse_ref(value, key)
    if ref is None:
        op.errors.append(("invalid", argument, ref_help(key)))
    else:
        op.refs[argument] = ref


def _need_name(op, raw, argument="name"):
    name = raw.get(argument)
    if not isinstance(name, str) or not name.strip():
        op.errors.append(("invalid", argument, required_message() if name is None else _("Enter a name.")))
        return None
    name = name.strip()
    if len(name) > 255:
        op.errors.append(("invalid", argument, _("Ensure this field has no more than 255 characters.")))
        return None
    op.values[argument] = name
    return name


def _parse_create_organization(op, raw):
    _need_name(op, raw)
    if raw.get("org_type") not in {None, "", "custom"}:
        op.errors.append(("unsupported", "org_type", _("Organization types are not supported here.")))
    if raw.get("parent") is not None:
        op.errors.append(("unsupported", "parent", _("Nested organizations are not supported here.")))


def _parse_create_asset(op, raw):
    _need_name(op, raw)
    _need_ref(op, raw, "organization")
    _need_ref(op, raw, "parent", nullable=True, optional=True)
    # An asset's description is required (the model validates every save), although Pro's create_asset defaults it.
    description = raw.get("description")
    if not isinstance(description, str) or not description.strip():
        op.errors.append(("invalid", "description", required_message() if description is None else
                          _("This field may not be blank.")))
    else:
        op.values["description"] = description[:4000]


def _parse_set_organization(op, raw):
    _need_ref(op, raw, "asset")
    _need_ref(op, raw, "organization")
    move_children = raw.get("move_children", True)
    if not isinstance(move_children, bool):
        op.errors.append(("invalid", "move_children", _("Must be a valid boolean.")))
    op.values["move_children"] = move_children is not False


def _parse_set_parent(op, raw):
    _need_ref(op, raw, "asset")
    _need_ref(op, raw, "parent", nullable=True, missing=_("Name the parent, or null to detach."))


def _parse_set_fields(op, raw):
    _need_ref(op, raw, "asset")
    fields = raw.get("fields")
    if not isinstance(fields, dict) or not fields:
        op.errors.append(("invalid", "fields", _("Name at least one field to set.")))
        return
    for name, value in fields.items():
        if name in UNSUPPORTED_FIELDS:
            op.errors.append(("unsupported", name, _("Asset types are not supported here.")))
        elif name not in FIELDS:
            op.errors.append(("invalid", name, _("Unknown field. Use any of: %(fields)s.")
                              % {"fields": ", ".join(FIELDS)}))
        else:
            try:
                op.values[name] = _clean_field(op, name, value)
            except _OpError as error:
                op.errors.append((error.code, error.field, error.message))


def _clean_field(op, name, value):
    """A field value as stored in the diff; references are recorded in ``op.refs`` and resolved later."""
    if name == "business_criticality":
        choices = dict(Product.BUSINESS_CRITICALITY_CHOICES)
        if value in {None, ""}:
            return None
        if value not in choices:
            raise _OpError(code="invalid", field=name, message=_('"%(value)s" is not a valid choice.') % {"value": value})
        return value
    if name == "user_records":
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise _OpError(code="invalid", field=name, message=_("Ensure this value is a whole number of 0 or more."))
        return value
    if name == "revenue":
        if value is None:
            return None
        try:
            amount = Decimal(str(value)).quantize(Decimal("0.01"))
        except (InvalidOperation, ValueError):
            raise _OpError(code="invalid", field=name, message=_("A valid number is required.")) from None
        if isinstance(value, bool) or amount < 0 or amount >= Decimal("1e13"):
            raise _OpError(code="invalid", field=name, message=_("Ensure this value is a number of 0 or more."))
        return str(amount)
    if name in {"external_audience", "internet_accessible"}:
        if not isinstance(value, bool):
            raise _OpError(code="invalid", field=name, message=required_message() if value is None else _("Must be a valid boolean."))
        return value
    if name == "lifecycle":
        if value is None:
            return None
        if isinstance(value, int) and not isinstance(value, bool):
            op.refs[name] = Ref("id", value)
        elif isinstance(value, str) and value.strip():
            op.refs[name] = Ref("name", value.strip())
        else:
            raise _OpError(code="invalid", field=name, message=_("Use the lifecycle's value, such as retirement, or its id."))
        return value
    if name in {"tags_add", "tags_remove"}:
        if not isinstance(value, list) or not all(isinstance(tag, str) and tag.strip() for tag in value):
            raise _OpError(code="invalid", field=name, message=_("Use a list of tags."))
        return sorted({tag.strip()[:255] for tag in value})
    # References: prioritization_engine, sla_configuration and the contacts.
    key = "username" if name in CONTACT_FIELDS else "name"
    if value is None:
        if name in {"prioritization_engine", "sla_configuration"}:
            raise _OpError(code="invalid", field=name, message=required_message())
        op.refs[name] = None
        return None
    ref = parse_ref(value, key)
    if ref is None:
        raise _OpError(code="invalid", field=name, message=ref_help(key))
    op.refs[name] = ref
    return value


_PARSERS = {
    "create_organization": _parse_create_organization,
    "create_asset": _parse_create_asset,
    "set_organization": _parse_set_organization,
    "set_parent": _parse_set_parent,
    "set_fields": _parse_set_fields,
}


# --------------------------------------------------------------------------------------------------
# Dry run
# --------------------------------------------------------------------------------------------------

def empty_diff():
    return {"version": 1, "ops": [], "changes": [], "errors": [], "warnings": [], "organizations_created": [],
            "organization_changes": [], "assets_created": [], "assets_removed": [], "assets_kept": [],
            "parent_links_removed": [], "memberships": [],
            "recalculation": {"organizations": [], "sla_recalculated": 0, "assets_reprioritized": 0},
            "summary": dict.fromkeys(SUMMARY_KEYS, 0)}


def summarize(diff):
    changes = diff["changes"]
    ops = diff["ops"]
    summary = dict.fromkeys(SUMMARY_KEYS, 0)
    summary.update({
        "ops": len(ops), "errors": len(diff["errors"]), "warnings": len(diff["warnings"]),
        "carried": sum(1 for c in changes if c["field"] == "organization" and c.get("via_asset_id") is not None),
        "assets_moved": sum(1 for c in changes if c["field"] == "organization"),
        "assets_created": len(diff["assets_created"]), "assets_kept": len(diff["assets_kept"]),
        "fields_changed": sum(1 for c in changes if c["field"] not in {"organization", "parent"}),
        "parents_changed": sum(1 for c in changes if c["field"] == "parent"),
        "ops_not_allowed": sum(1 for o in ops if not o["allowed"]),
        "ops_with_changes": sum(1 for o in ops if o["status"] == "change"),
        "ops_without_changes": sum(1 for o in ops if o["status"] == "unchanged"),
        "parent_links_removed": len(diff["parent_links_removed"]),
        "organizations_created": len(diff["organizations_created"]),
        "organizations_recalculated": len(diff["recalculation"]["organizations"]),
    })
    return summary


class DryRun:

    """
    One dry run of ``raw_ops`` as ``user``. ``run()`` returns the diff; ``ops`` keeps each operation's resolved
    references for ``execute``. Reads only: the visible assets and Organizations named, the ancestor chains and
    subtrees of the assets involved (``queries.parent_edges``), and the links of the assets a move takes along.
    """

    def __init__(self, user):
        self.user = user
        self.diff = empty_diff()
        self.rows: dict[int, dict] = {}  # Product rows (any asset the plan reaches, visible or not)
        self.visible: dict[int, bool] = {}
        self.editable: dict[int, bool] = {}
        self.org_names: dict[int, str] = {}
        self.visible_orgs: set[int] = set()
        self.org: dict = {}  # asset key -> Organization key (overlay)
        self.parent: dict = {}  # asset key -> parent key | None (the plan's changes)
        self.db_parent: dict[int, int] = {}  # parents in the database, for the chains and subtrees loaded
        self.children: dict[int, set[int]] = {}  # DB children of the loaded subtrees
        self.loaded_up: set[int] = set()
        self.loaded_down: set[int] = set()
        self.links_removed: set[int] = set()
        self.created_assets: dict[str, Op] = {}
        self.created_orgs: dict[str, Op] = {}
        self.fields: dict = {}  # asset key -> {field: current value} (overlay)
        self.tags: dict[int, set[str]] = {}
        self.engines: dict[int, int] = {}
        self.default_engine = None
        self.lookups: dict = {}
        self.recalculated_orgs: set = set()
        self.reprioritized: set = set()
        self.sla_recalculated: set = set()
        self.ops: list[Op] = []
        self.steps: list[tuple[Op, str]] = []  # (operation, step) in the order they ran
        self.rows_read = 0  # rows read so far, every read charged (MAX_PLAN_ROWS)
        self.queries = 0  # statements run so far (MAX_DRY_RUN_QUERIES)
        self.deadline = None  # _now() past which no statement starts (DRY_RUN_DEADLINE_S)
        self.timeout_ms = None  # the statement_timeout set for the time left, when it was lowered
        self.links: dict[int, dict] = {}  # AssetLink rows read, by id
        self.node_links: dict[int, set[int]] = {}  # asset id -> ids of its links (both ends), once read
        self.addable: dict[int, bool] = {}  # Organization id -> Product_Type_Add_Product
        self.existing_names: dict[str, set[str]] = {"asset": set(), "organization": set()}
        self.exhausted = False  # the budget ran out: nothing more is read

    # ---- loading -----------------------------------------------------------------------------

    def _load(self, ids):
        """
        The rows of ``ids`` not read yet, with the user's view and Product_Edit rights on them: four statements per
        LOAD_CHUNK ids (assets, visible, editable, Organizations), however many operations name them.
        """
        missing = sorted({i for i in ids if isinstance(i, int) and not isinstance(i, bool) and i not in self.rows
                          and i not in self.editable})
        for chunk in chunks(missing):
            for row in self._fetch(live(Product.objects.filter(id__in=chunk)).order_by("id").values(*ASSET_ROW)):
                self.rows[row["id"]] = row
            found = [i for i in chunk if i in self.rows]
            visible = set(self._fetch(queries.viewable_products(self.user).filter(id__in=found).order_by("id")
                                      .values_list("id", flat=True))) if found else set()
            editable = set(self._fetch(live(get_authorized_products(Permissions.Product_Edit, self.user))
                                       .filter(id__in=found).order_by("id").values_list("id", flat=True))) if found else set()
            for i in chunk:
                self.visible[i] = i in visible
                self.editable[i] = i in editable
            self._load_orgs({self.rows[i]["prod_type_id"] for i in found})

    def _load_orgs(self, ids):
        missing = [i for i in ids if i not in self.org_names]
        if not missing:
            return
        self.org_names.update(self._fetch(live(Product_Type.objects.filter(id__in=missing)).order_by("id")
                                          .values_list("id", "name")))
        with impersonate(self.user):
            self.visible_orgs |= set(self._fetch(live(get_authorized_product_types(Permissions.Product_Type_View))
                                                 .filter(id__in=missing).order_by("id").values_list("id", flat=True)))

    def _can_edit(self, keys):
        """
        Product_Edit on every existing asset in ``keys`` (an asset the plan creates is the applier's own), read with
        the asset by ``_load`` (in chunks, preloaded for every asset the plan reaches before the operations run).
        """
        ids = [k for k in keys if isinstance(k, int)]
        self._load(ids)
        return all(self.editable.get(i, False) for i in ids)

    # ---- the row budget: every row the dry run reads is charged to MAX_PLAN_ROWS ------------------

    def _left(self):
        """Rows a read may return: what is left of MAX_PLAN_ROWS plus one (the row that shows the cap is passed)."""
        return MAX_PLAN_ROWS - self.rows_read + 1

    def _count(self, rows):
        if self.exhausted:
            raise _OpError(code="too_large", field="asset", message=too_large_message())
        self.rows_read += len(rows)
        if self.rows_read > MAX_PLAN_ROWS:
            self.exhausted = True
            raise _OpError(code="too_large", field="asset", message=too_large_message())
        return rows

    def _fetch(self, queryset):
        """The rows of ``queryset``, at most what is left of the budget plus one, charged to it."""
        return self._count(list(queryset[:max(self._left(), 0)]))

    def _charge(self, rows=1):
        """Charge a read of at most ``rows`` rows (an EXISTS, a first(), one label)."""
        self._count(range(rows))

    def _load_parents_up(self, ids):
        missing = sorted({i for i in ids if isinstance(i, int) and i not in self.loaded_up})
        for chunk in chunks(missing):
            edges = self._count(queries.parent_edges(chunk, up=True, limit=self._left()))
            for parent, child in edges:
                self.db_parent[child] = parent
            # Every node of a chain now has its parent loaded (the top of each chain has none).
            self.loaded_up |= set(chunk) | {p for p, _c in edges} | {c for _p, c in edges}

    def _load_subtrees(self, ids):
        """
        The subtrees below ``ids`` (one walk per LOAD_CHUNK roots), their rows and their links: what a move with
        move_children takes along. The roots' own parents are not read: a move removes that link from the links.
        """
        roots = sorted({i for i in ids if isinstance(i, int) and i not in self.loaded_down})
        if not roots:
            return
        nodes = set(roots)
        for chunk in chunks(roots):
            edges = self._count(queries.parent_edges(chunk, up=False, limit=self._left()))
            for parent, child in edges:
                self.children.setdefault(parent, set()).add(child)
                self.db_parent[child] = parent  # one parent per asset: the subtree's edges are its children's parents
                self.loaded_up.add(child)
                nodes.add(child)
        self.loaded_down |= nodes
        self._load(nodes)
        self._load_links(nodes)

    def _load_subtree(self, asset_id):
        self._load_subtrees([asset_id])

    def _load_links(self, ids):
        """Every link of ``ids`` not read yet (one statement per LOAD_CHUNK assets), and the rows at their other end."""
        missing = sorted({i for i in ids if isinstance(i, int) and i not in self.node_links})
        others = set()
        for chunk in chunks(missing):
            for i in chunk:
                self.node_links.setdefault(i, set())
            rows = self._fetch(AssetLink.objects.filter(Q(source_id__in=chunk) | Q(target_id__in=chunk)).order_by("id")
                               .values("id", "source_id", "target_id", "relationship"))
            for row in rows:
                self.links[row["id"]] = row
                for end in (row["source_id"], row["target_id"]):
                    if end in self.node_links:
                        self.node_links[end].add(row["id"])
                others |= {row["source_id"], row["target_id"]}
        self._load(others)

    # ---- current state (DB overlaid with the plan's earlier operations) --------------------------

    def org_of(self, key):
        if key in self.org:
            return self.org[key]
        return self.rows[key]["prod_type_id"]

    def parent_of(self, key):
        if key in self.parent:
            return self.parent[key]
        if not isinstance(key, int):
            return None
        self._load_parents_up([key])
        return self.db_parent.get(key)

    def name_of(self, key):
        return key[1] if isinstance(key, tuple) else self.rows[key]["name"]

    def org_label(self, key):
        if isinstance(key, tuple):
            return key[1]
        return self.org_names.get(key, "") if key in self.visible_orgs else ""

    def asset_label(self, key):
        if key is None:
            return ""
        if isinstance(key, tuple):
            return key[1]
        with contextlib.suppress(_OpError):  # past the budget an unread asset has no label
            self._load([key])
        return self.rows[key]["name"] if self.visible.get(key) else ""

    def descendants(self, key):
        """The asset's subtree now: DB children, minus links the plan removed or re-pointed."""
        if not isinstance(key, int):
            return []
        self._load_subtree(key)
        found, stack = [], [key]
        seen = {key}
        while stack:
            node = stack.pop()
            for child in sorted(self.children.get(node, ())):
                if child not in seen and self.parent_of(child) == node:
                    seen.add(child)
                    found.append(child)
                    stack.append(child)
        return found

    # ---- resolution ------------------------------------------------------------------------------

    def resolve(self, ops):
        asset_ids, asset_names, org_ids, org_names = set(), set(), set(), set()
        users, engines, slas, lifecycles = (set(), set()), (set(), set()), (set(), set()), (set(), set())
        buckets = {"technical_contact": users, "team_manager": users, "product_manager": users,
                   "prioritization_engine": engines, "sla_configuration": slas, "lifecycle": lifecycles}
        for op in ops:
            for argument, ref in op.refs.items():
                if ref is None:
                    continue
                if argument in {"asset", "parent"}:
                    (asset_ids if ref.kind == "id" else asset_names).add(ref.value)
                elif argument == "organization":
                    (org_ids if ref.kind == "id" else org_names).add(ref.value)
                else:
                    buckets[argument][0 if ref.kind == "id" else 1].add(ref.value)
        visible = queries.viewable_products(self.user)
        self.lookups["asset_id"] = set(self._fetch(visible.filter(id__in=asset_ids).order_by("id")
                                                   .values_list("id", flat=True)))
        self.lookups["asset_name"] = self._names(visible, asset_names)
        self._load([*self.lookups["asset_id"], *(i for i in self.lookups["asset_name"].values() if isinstance(i, int))])
        with impersonate(self.user):
            orgs = live(get_authorized_product_types(Permissions.Product_Type_View))
            self.lookups["org_id"] = set(self._fetch(orgs.filter(id__in=org_ids).order_by("id")
                                                     .values_list("id", flat=True)))
            self.lookups["org_name"] = self._names(orgs, org_names)
        self._load_orgs({*self.lookups["org_id"], *(i for i in self.lookups["org_name"].values()
                                                    if isinstance(i, int))})
        self.visible_orgs |= self.lookups["org_id"] | {i for i in self.lookups["org_name"].values()
                                                       if isinstance(i, int)}
        from dojo.pro.prioritization.models import PrioritizationEngine  # noqa: PLC0415 -- app registry
        from dojo.pro.prioritization.services import get_default_engine  # noqa: PLC0415 -- app registry

        self._charge()
        self.default_engine = get_default_engine()
        self.lookups["user"] = self._lookup(Dojo_User.objects.exclude(is_active=False), users, "username", "username")
        self.lookups["engine"] = self._lookup(PrioritizationEngine.objects.all(), engines, "name", "name")
        self.lookups["sla"] = self._lookup(SLA_Configuration.objects.all(), slas, "name", "name")
        self.lookups["lifecycle"] = self._lookup(Product_Lifecycle.objects.all(), lifecycles, "value", "name")
        self._preload_hierarchy(ops)
        self._preload_fields(ops)

    def _referenced(self, ops, argument, names=None):
        """The existing asset ids the operations' ``argument`` references resolve to (no statement)."""
        found = set()
        for op in ops:
            if op.errors or (names is not None and op.name not in names):
                continue
            ref = op.refs.get(argument)
            if ref is None:
                continue
            key = ref.value if ref.kind == "id" else self.lookups["asset_name"].get(ref.value)
            if isinstance(key, int) and not isinstance(key, bool) and (
                    key in self.lookups["asset_id"] or ref.kind == "name"):
                found.add(key)
        return found

    def _stays(self, op):
        """
        Whether a set_organization names its asset's current Organization (a no-op), in the database state the
        preload sees: nothing of it is preloaded then. An earlier move of the same plan may still change the asset's
        Organization first (a move of the asset itself, or of an ancestor that carries it); the operation then reads
        its subtree or links itself when it runs, so the preload only saves statements and never decides a result.
        """
        asset = self._referenced([op], "asset")
        ref = op.refs.get("organization")
        if len(asset) != 1 or ref is None:
            return False
        if ref.kind == "id":
            organization = ref.value if ref.value in self.lookups["org_id"] else None
        else:
            organization = None if ref.value in {o.values.get("name") for o in self.ops
                                                 if o.name == "create_organization"} else (
                self.lookups["org_name"].get(ref.value))
        row = self.rows.get(next(iter(asset)))
        return row is not None and isinstance(organization, int) and row["prod_type_id"] == organization

    def _preload_hierarchy(self, ops):
        """
        Before any operation runs, what the operations read, in set-based statements by LOAD_CHUNK ids, and nothing
        they do not read:

        * every asset named (asset and parent of any operation), with its view and Product_Edit rights: each
          operation checks them;
        * the parent chains of set_parent's assets and parents and of create_asset's parents (the current parent and
          the loop check walk them), and the rows of those assets' current parents (their Product_Edit and label);
        * for set_organization with move_children (the default), the subtree it takes along with its rows and
          links; without move_children, only the asset's own links and the assets at their other end (the links the
          move removes, and Product_Edit on those assets);
        * Product_Type_Add_Product on the Organizations named (create_asset and set_organization);
        * the names create_organization and create_asset would create that exist already.

        The operations then read nothing, or almost nothing, more.
        """
        named = self._referenced(ops, "asset") | self._referenced(ops, "parent")
        self._load(named)
        nested = self._referenced(ops, "asset", {"set_parent"})
        self._load_parents_up(nested | self._referenced(ops, "parent", {"set_parent", "create_asset"}))
        self._load({self.db_parent[i] for i in nested if i in self.db_parent})
        moves = [op for op in ops if op.name == "set_organization" and not op.errors and not self._stays(op)]
        self._load_subtrees(self._referenced([op for op in moves if op.values.get("move_children", True)], "asset"))
        self._load_links(self._referenced([op for op in moves if not op.values.get("move_children", True)], "asset"))
        organizations = sorted({i for i in (*self.lookups["org_id"], *self.lookups["org_name"].values())
                                if isinstance(i, int)})
        with impersonate(self.user):
            for chunk in chunks(organizations):
                granted = set(self._fetch(live(get_authorized_product_types(Permissions.Product_Type_Add_Product))
                                          .filter(id__in=chunk).order_by("id").values_list("id", flat=True)))
                self.addable.update({i: i in granted for i in chunk})
        for kind, model, op_name in (("asset", Product, "create_asset"),
                                     ("organization", Product_Type, "create_organization")):
            names = sorted({op.values["name"] for op in ops if op.name == op_name and "name" in op.values})
            for chunk in chunks(names):
                self.existing_names[kind] |= set(self._fetch(model.objects.filter(name__in=chunk).order_by("id")
                                                             .values_list("name", flat=True)))

    def _names(self, queryset, names):
        """Names to ids (or "ambiguous"; absent when not found): exact first, then ignoring case (one match only)."""
        if not names:
            return {}
        found = dict(self._fetch(queryset.filter(name__in=names).order_by("id").values_list("name", "id")))
        rest = {n.lower(): n for n in names if n not in found}
        if rest:
            rows = self._fetch(queryset.annotate(lname=Lower("name")).filter(lname__in=list(rest)).order_by("id")
                               .values_list("lname", "id"))
            by_lower: dict[str, list[int]] = {}
            for lname, pk in rows:
                by_lower.setdefault(lname, []).append(pk)
            for lname, ids in by_lower.items():
                found[rest[lname]] = ids[0] if len(ids) == 1 else "ambiguous"
        return found

    def _lookup(self, queryset, refs, key, label):
        """``{"id": {pk: pk}, "key": {value: pk}, "label": {pk: text}}`` for the ids and keys named (one query)."""
        ids, keys = refs
        table = {"id": {}, "key": {}, "label": {}}
        if ids or keys:
            rows = self._fetch(queryset.filter(Q(id__in=ids) | Q(**{f"{key}__in": keys})).order_by("id")
                               .values_list("id", key, label))
            for pk, value, text in rows:
                table["id"][pk] = pk
                table["key"][value] = pk
                table["label"][pk] = text
        return table

    def _preload_fields(self, ops):
        """The current tags and engines of every existing asset a set_fields names (two queries in all)."""
        from dojo.pro.prioritization.models import ProductPrioritization  # noqa: PLC0415 -- app registry

        ids = set()
        for op in ops:
            ref = op.refs.get("asset") if op.name == "set_fields" and not op.errors else None
            if ref is None:
                continue
            found = ref.value if ref.kind == "id" else self.lookups["asset_name"].get(ref.value)
            if isinstance(found, int) and found in self.rows and self.visible.get(found):
                ids.add(found)
        if not ids:
            return
        self.engines.update(self._fetch(ProductPrioritization.objects.filter(product_id__in=ids).order_by("product_id")
                                        .values_list("product_id", "engine_id")))
        for product_id, tag in self._fetch(Product.tags.through.objects.filter(product_id__in=ids).order_by("id")
                                           .values_list("product_id", "tagulous_product_tags__name")):
            self.tags.setdefault(product_id, set()).add(tag)
        # The labels of their current values (the diff's "before"), one statement per kind.
        from dojo.pro.prioritization.models import PrioritizationEngine  # noqa: PLC0415 -- app registry

        current = {"user": {self.rows[i][f"{c}_id"] for i in ids for c in CONTACT_FIELDS},
                   "sla": {self.rows[i]["sla_configuration_id"] for i in ids},
                   "lifecycle": {self.rows[i]["lifecycle_id"] for i in ids},
                   "engine": {self.engines.get(i, getattr(self.default_engine, "id", None)) for i in ids}}
        for bucket, model, key in (("user", Dojo_User, "username"), ("sla", SLA_Configuration, "name"),
                                   ("lifecycle", Product_Lifecycle, "name"), ("engine", PrioritizationEngine, "name")):
            labels = self.lookups[bucket]["label"]
            wanted = sorted(v for v in current[bucket] if v is not None and v not in labels)
            for chunk in chunks(wanted):
                labels.update(self._fetch(model.objects.filter(id__in=chunk).order_by("id").values_list("id", key)))

    def find_asset(self, op, argument):
        """The asset key a reference names (raises _OpError), recorded on the operation for ``execute``."""
        key = op.resolved[argument] = self._find_asset(op, argument)
        return key

    def find_organization(self, op, argument="organization"):
        key = op.resolved[argument] = self._find_organization(op, argument)
        return key

    def find_value(self, op, name):
        value = op.resolved[name] = self._find_value(op, name)
        return value

    def _find_asset(self, op, argument):
        ref = op.refs.get(argument)
        if ref is None:
            return None
        if ref.kind == "name" and ref.value in self.created_assets:
            return new_asset(ref.value)
        if ref.kind == "id":
            if ref.value in self.lookups["asset_id"]:
                return ref.value
        else:
            found = self.lookups["asset_name"].get(ref.value)
            if found == "ambiguous":
                raise _OpError(code="ambiguous", field=argument, message=_("'%(name)s' matches more than one asset when case is ignored. "
                                                        "Use its id.") % {"name": ref.value})
            if found is not None:
                return found
        raise _OpError(code="not_found", field=argument, message=services.not_found_message(ref.text()))

    def _find_organization(self, op, argument):
        ref = op.refs.get(argument)
        if ref.kind == "name" and ref.value in self.created_orgs:
            return new_organization(ref.value)
        if ref.kind == "id":
            if ref.value in self.lookups["org_id"]:
                return ref.value
        else:
            found = self.lookups["org_name"].get(ref.value)
            if found == "ambiguous":
                raise _OpError(code="ambiguous", field=argument, message=_("'%(name)s' matches more than one organization when case is "
                                                        "ignored. Use its id.") % {"name": ref.value})
            if found is not None:
                return found
        raise _OpError(code="not_found", field=argument, message=services.not_found_message(ref.text()))

    def _find_value(self, op, name):
        ref = op.refs.get(name)
        if ref is None:
            return None
        bucket = {"prioritization_engine": "engine", "sla_configuration": "sla", "lifecycle": "lifecycle"}.get(name,
                                                                                                                "user")
        table = self.lookups[bucket]
        found = table["id"].get(ref.value) if ref.kind == "id" else table["key"].get(ref.value)
        if found is None:
            raise _OpError(code="not_found", field=name, message=services.not_found_message(ref.text()))
        return found

    # ---- running ---------------------------------------------------------------------------------

    def _guard(self, execute, sql, params, many, context):
        """
        Every statement of the dry run: counted against MAX_DRY_RUN_QUERIES (too_large past it), refused once less
        than DEADLINE_STEP_MS is left before the deadline (queries.ReadTimeoutError), and inside a transaction run
        with a statement_timeout of at most the time left (lowered in DEADLINE_STEP_MS steps, never above what is
        left, never below one step), so no statement outlives the deadline.
        """
        self.queries += 1
        if self.queries > MAX_DRY_RUN_QUERIES:
            self.exhausted = True
            raise _OpError(code="too_large", field="asset", message=too_many_queries_message())
        left_ms = int((self.deadline - _now()) * 1000)
        if left_ms < DEADLINE_STEP_MS:
            raise queries.ReadTimeoutError
        if connection.in_atomic_block:
            step = left_ms // DEADLINE_STEP_MS * DEADLINE_STEP_MS
            if self.timeout_ms is None or step < self.timeout_ms:
                context["cursor"].cursor.execute(f"SET LOCAL statement_timeout = {step:d}")
                self.timeout_ms = step
        return execute(sql, params, many, context)

    def run(self, raw_ops):
        """
        The diff of ``raw_ops``, within MAX_DRY_RUN_OPS, MAX_PLAN_ROWS, MAX_DRY_RUN_QUERIES and the deadline. Raises
        PlanError (too many operations) or queries.ReadTimeoutError (out of time).
        """
        if len(raw_ops) > MAX_DRY_RUN_OPS:
            raise PlanError(_("A plan holds at most %(max)s operations. Split it into smaller plans.")
                            % {"max": MAX_DRY_RUN_OPS})
        self.deadline = _now() + float(getattr(settings, "PRO_HIERARCHY_DRY_RUN_DEADLINE_S",
                                                         DRY_RUN_DEADLINE_S))
        timeout = int(getattr(settings, "PRO_HIERARCHY_STATEMENT_TIMEOUT_MS", queries.STATEMENT_TIMEOUT_MS))
        self.timeout_ms = timeout if connection.in_atomic_block else None
        with connection.execute_wrapper(self._guard):
            diff = self._run(raw_ops)
        if connection.in_atomic_block and self.timeout_ms is not None and self.timeout_ms < timeout:
            with connection.cursor() as cursor:  # the writes that may follow get the hierarchy timeout back
                cursor.execute(f"SET LOCAL statement_timeout = {timeout:d}")
        return diff

    def _run(self, raw_ops):
        self.ops = parse(raw_ops)
        try:
            self.resolve(self.ops)
        except _OpError as error:
            # The references alone pass the budget: no operation can be checked, so each is too_large.
            for op in self.ops:
                if not op.errors:
                    op.errors.append((error.code, error.field, error.message))
            self._finish()
            return self.diff
        # Names the plan creates, so that any operation may reference them whatever its position.
        for op in self.ops:
            if op.name == "create_organization" and "name" in op.values:
                self.created_orgs.setdefault(op.values["name"], op)
        for op in self.ops:
            if op.name == "create_asset" and "name" in op.values:
                self.created_assets.setdefault(op.values["name"], op)
        steps = []
        for op in self.ops:
            if op.errors:
                continue
            steps.append((PHASE[op.name], op.index, op, getattr(self, f"_{op.name}")))
            if op.name == "create_asset" and op.refs.get("parent") is not None:
                # The new asset's parent is set with the parents (Pro's order), as a set_parent of it.
                steps.append((PHASE["set_parent"], op.index, op, self._set_parent))
        for _phase, _index, op, step in sorted(steps, key=operator.itemgetter(0, 1)):
            if any(code != "forbidden" for code, _f, _m in op.errors):
                continue  # a refused create_asset sets no parent
            try:
                step(op)
            except _OpError as error:
                op.errors.append((error.code, error.field, error.message))
            else:
                self.steps.append((op, step.__name__.lstrip("_")))
        self._finish()
        return self.diff

    def _error_entry(self, op, code, argument, message):
        # Pro leaves the asset out of every error of an operation whose references did not all resolve.
        unresolved = any(c in {"invalid", "not_found", "ambiguous", "unsupported"} for c, _f, _m in op.errors)
        key = None if unresolved else op.asset
        return {"op": op.name, "code": code, "field": argument, "message": str(message),
                "asset_id": key if isinstance(key, int) else None, "op_index": op.index,
                "asset_name": self.asset_label(key) if key is not None else ""}

    def _forbid(self, op, argument, message):
        op.allowed = False
        op.errors.append(("forbidden", argument, message))

    def _change(self, op, key, field_name, before, after, before_label, after_label, **extra):
        entry = {"kind": "field", "op_index": op.index, "asset_id": key if isinstance(key, int) else None,
                 "asset_name": self.asset_label(key), "field": field_name, "from": before, "to": after,
                 "from_label": str(before_label), "to_label": str(after_label), **extra}
        self.diff["changes"].append(entry)
        op.changed = True

    # ---- operations (each mirrors the service that applies it) ------------------------------------

    def _create_organization(self, op):
        name = op.values["name"]
        if self.created_orgs.get(name) is not op:
            raise _OpError(code="invalid", field="name", message=_("This plan already creates an organization with this name."))
        if name in self.existing_names["organization"]:
            raise _OpError(code="invalid", field="name", message=_("An organization with this name already exists."))
        if not user_has_global_permission(self.user, Permissions.Product_Type_Add):
            self._forbid(op, "name", _("No permission to create organizations."))
        self.diff["organizations_created"].append({"op_index": op.index, "name": name})
        op.changed = True

    def _create_asset(self, op):
        name = op.values["name"]
        key = new_asset(name)
        op.asset = key
        if self.created_assets.get(name) is not op:
            raise _OpError(code="invalid", field="name", message=_("This plan already creates an asset with this name."))
        if name in self.existing_names["asset"]:
            raise _OpError(code="invalid", field="name", message=_("An asset with this name already exists."))
        organization = self.find_organization(op)
        op.resolved["organization"] = organization
        if not self._may_add(organization):
            self._forbid(op, "organization", forbidden_organization_message())
        self.org[key] = organization
        self.parent[key] = None
        self.diff["assets_created"].append({"op_index": op.index, "name": name,
                                            "organization_id": organization if isinstance(organization, int) else None,
                                            "organization_name": self.org_label(organization)})
        op.changed = True

    def _may_add(self, organization):
        if isinstance(organization, tuple):
            # An Organization the plan creates has no members yet: only a global permission adds to it.
            return user_has_global_permission(self.user, Permissions.Product_Type_Add_Product)
        if organization not in self.addable:
            self._charge()
            self.addable[organization] = queries.can_add_to_organization(self.user, organization)
        return self.addable[organization]

    def _set_organization(self, op):
        asset = op.asset = self.find_asset(op, "asset")
        organization = self.find_organization(op)
        op.resolved.update(asset=asset, organization=organization)
        move_children = op.values["move_children"]
        current = self.org_of(asset)
        if current == organization:
            if not self._can_edit([asset]):
                self._forbid(op, "asset", services.HierarchyPermissionError().detail)
            return
        moving = [asset, *(self.descendants(asset) if move_children else ())]
        self._load(moving)
        moving_set = set(moving)
        crossing = self._crossing(moving_set, organization)
        others = sorted({link["other"] for link in crossing})
        self._load(others)
        if not self._may_add(organization):
            self._forbid(op, "organization", forbidden_organization_message())
        elif not self._can_edit([*moving, *others]):
            self._forbid(op, "asset", services.HierarchyPermissionError().detail)
        for link in crossing:
            self.links_removed.add(link["id"])
            if link["relationship"] == Relationship.PARENT:
                # A parent link the plan has not removed yet is its target's parent until phase 3 (parents are set
                # after every move), so removing it leaves the target without one.
                self.parent[link["target_id"]] = None
            if self.visible.get(link["source_id"]) and self.visible.get(link["target_id"]):
                self.diff["parent_links_removed"].append({
                    "op_index": op.index, "relationship": link["relationship"],
                    "source_id": link["source_id"], "source_name": self.rows[link["source_id"]]["name"],
                    "target_id": link["target_id"], "target_name": self.rows[link["target_id"]]["name"]})
        before_label = self.org_label(current)
        after_label = self.org_label(organization)
        for key in moving:
            if self.org_of(key) == organization:
                continue
            before = self.org_of(key)
            self.org[key] = organization
            if key != asset and not self.visible.get(key):
                continue  # a hidden descendant moves too; the diff does not name it (D3)
            extra = {} if key == asset else {"via_asset_id": asset, "via_asset_name": self.asset_label(asset)}
            self._change(op, key, "organization", before if isinstance(before, int) else None,
                         organization if isinstance(organization, int) else None,
                         before_label if key == asset else self.org_label(before), after_label, **extra)
        self.recalculated_orgs |= {current, organization}

    def _crossing(self, moving, organization):
        """As ``services.crossing_links``, over the plan's current state (links its earlier moves removed are gone)."""
        ids = [i for i in moving if isinstance(i, int)]
        self._load_links(ids)
        link_ids = sorted({link for i in ids for link in self.node_links.get(i, ())} - self.links_removed)
        rows = [self.links[link] for link in link_ids]
        crossing = []
        for row in rows:
            if (row["source_id"] in moving) == (row["target_id"] in moving):
                continue
            other = row["target_id"] if row["source_id"] in moving else row["source_id"]
            if self.org_of(other) != organization:
                crossing.append({**row, "other": other})
        return crossing

    def _set_parent(self, op):
        if op.name == "create_asset":
            child = op.asset
        else:
            child = op.asset = self.find_asset(op, "asset")
        parent = self.find_asset(op, "parent")
        op.resolved.update(asset=child, parent=parent)
        current = self.parent_of(child)
        if parent is None:
            if current is None:
                return  # as services.set_parent: nothing to detach
            if not self._can_edit([child, current]):
                self._forbid(op, "asset", services.HierarchyPermissionError().detail)
        else:
            if not self._can_edit([child, parent, current]):
                self._forbid(op, "parent", services.HierarchyPermissionError().detail)
            if current == parent:
                return
            if self.org_of(parent) != self.org_of(child):
                raise _OpError(code="cross_organization", field="parent",
                               message=services.cross_organization_message(Relationship.PARENT))
            if self._reaches(parent, child):
                raise _OpError(code="cycle", field="parent", message=services.cycle_message(Relationship.PARENT))
        self.parent[child] = parent
        self._change(op, child, "parent", current if isinstance(current, int) else None,
                     parent if isinstance(parent, int) else None, self.asset_label(current), self.asset_label(parent))

    def _reaches(self, start, target):
        """Whether ``target`` is ``start`` or one of its ancestors now (the loop rule, plan state included)."""
        seen = set()
        node = start
        while node is not None and node not in seen:
            if node == target:
                return True
            seen.add(node)
            node = self.parent_of(node)
        return False

    def _set_fields(self, op):
        asset = op.asset = self.find_asset(op, "asset")
        op.resolved["asset"] = asset
        if not self._can_edit([asset]):
            self._forbid(op, "asset", services.HierarchyPermissionError().detail)
        current = self._fields(asset)
        for name, value in op.values.items():
            if name in {"tags_add", "tags_remove"}:
                tags = set(current["tags"])
                after = sorted(tags | set(value)) if name == "tags_add" else sorted(tags - set(value))
                if after != current["tags"]:
                    self._change(op, asset, "tags", current["tags"], after, ", ".join(current["tags"]),
                                 ", ".join(after))
                    current["tags"] = after
                continue
            resolved = self.find_value(op, name) if name in op.refs else value
            before = current[name]
            if before == resolved:
                continue
            op.resolved[name] = resolved
            if name == "sla_configuration" and isinstance(asset, int) and self.rows[asset]["async_updating"]:
                self.diff["warnings"].append({"op": op.name, "code": "locked", "field": name, "op_index": op.index,
                                              "asset_id": asset, "asset_name": self.asset_label(asset),
                                              "message": _("This asset is still recalculating an earlier SLA "
                                                           "change.")})
            self._change(op, asset, name, before, resolved, self.field_label(name, before),
                         self.field_label(name, resolved))
            current[name] = resolved
            if name in PRIORITY_FIELDS:
                self.reprioritized.add(asset)
            if name == "sla_configuration":
                self.sla_recalculated.add(asset)

    def _fields(self, key):
        if key in self.fields:
            return self.fields[key]
        if isinstance(key, tuple):
            values = {"business_criticality": None, "user_records": None, "revenue": None,
                      "external_audience": False, "internet_accessible": False,
                      "prioritization_engine": getattr(self.default_engine, "id", None), "sla_configuration": 1,
                      "lifecycle": None, "technical_contact": None, "team_manager": None, "product_manager": None,
                      "tags": []}
        else:
            row = self.rows[key]
            engine = self.engines.get(key) or getattr(self.default_engine, "id", None)
            values = {"business_criticality": row["business_criticality"] or None,
                      "user_records": row["user_records"],
                      "revenue": str(row["revenue"]) if row["revenue"] is not None else None,
                      "external_audience": row["external_audience"],
                      "internet_accessible": row["internet_accessible"],
                      "prioritization_engine": engine, "sla_configuration": row["sla_configuration_id"],
                      "lifecycle": row["lifecycle_id"], "technical_contact": row["technical_contact_id"],
                      "team_manager": row["team_manager_id"], "product_manager": row["product_manager_id"],
                      "tags": sorted(self.tags.get(key, ()))}
        self.fields[key] = values
        return values

    def field_label(self, name, value):
        if value is None:
            return ""
        if name == "business_criticality":
            return str(dict(Product.BUSINESS_CRITICALITY_CHOICES).get(value, value))
        if name in {"external_audience", "internet_accessible"}:
            return _("Yes") if value else _("No")
        if name in {"user_records", "revenue"}:
            return str(value)
        bucket = {"prioritization_engine": "engine", "sla_configuration": "sla", "lifecycle": "lifecycle"}.get(name,
                                                                                                                "user")
        labels = self.lookups[bucket]["label"]
        if value not in labels:
            with contextlib.suppress(_OpError):  # past the budget the value has no label
                self._charge()
                labels.update(_LABEL_QUERIES[bucket](value))
        return str(labels.get(value, ""))

    # ---- the diff --------------------------------------------------------------------------------

    def _finish(self):
        diff = self.diff
        for op in self.ops:
            for code, argument, message in op.errors:
                diff["errors"].append(self._error_entry(op, code, argument, message))
            key = op.asset if not any(c in {"invalid", "not_found", "ambiguous", "unsupported"}
                                      for c, _f, _m in op.errors) else None
            status = "error" if op.errors else "change" if op.changed else "unchanged"
            diff["ops"].append({"op": op.name, "index": op.index, "status": status, "allowed": op.allowed,
                                "asset_id": key if isinstance(key, int) else None,
                                "asset_name": self.asset_label(key) if key is not None else ""})
        diff["errors"].sort(key=operator.itemgetter("op_index"))
        orgs = sorted((o for o in self.recalculated_orgs if isinstance(o, tuple) or o in self.visible_orgs),
                      key=lambda o: (isinstance(o, tuple), str(o)))
        # The assets behind the two figures are kept (ids, and the names of assets the plan creates), so the figures
        # are counted again for each viewer over what they can see (_Redaction.view).
        diff["recalculation"] = {
            "organizations": [{"id": o if isinstance(o, int) else None, "name": self.org_label(o)} for o in orgs],
            "sla_recalculated": len(self.sla_recalculated), "assets_reprioritized": len(self.reprioritized),
            "sla_recalculated_assets": _asset_keys(self.sla_recalculated),
            "assets_reprioritized_assets": _asset_keys(self.reprioritized)}
        diff["summary"] = summarize(diff)


def _asset_keys(keys):
    """Asset keys as JSON: ``{"ids": [existing ids], "created": [names of assets the plan creates]}``."""
    return {"ids": sorted(k for k in keys if isinstance(k, int)),
            "created": sorted(k[1] for k in keys if isinstance(k, tuple))}


def _label_query(model, key):
    def query(value):
        return dict(model.objects.filter(id=value).values_list("id", key))
    return query


def _engine_labels(value):
    from dojo.pro.prioritization.models import PrioritizationEngine  # noqa: PLC0415 -- app registry

    return dict(PrioritizationEngine.objects.filter(id=value).values_list("id", "name"))


_LABEL_QUERIES = {"user": _label_query(Dojo_User, "username"), "sla": _label_query(SLA_Configuration, "name"),
                  "lifecycle": _label_query(Product_Lifecycle, "name"), "engine": _engine_labels}


# --------------------------------------------------------------------------------------------------
# Who sees and creates plans
# --------------------------------------------------------------------------------------------------

def visible_plans(user):
    """Pro: the author's and the applier's plans; every plan for superusers (this fork has no global owners)."""
    if user is None or not getattr(user, "is_authenticated", False):
        return ChangePlan.objects.none()
    if user.is_superuser:
        return ChangePlan.objects.all()
    return ChangePlan.objects.filter(Q(created_by=user) | Q(applied_by=user))


def can_create(user) -> bool:
    """Pro: anyone who can edit at least one asset (D2: Product_Edit)."""
    if user is None or not getattr(user, "is_authenticated", False):
        return False
    return user.is_superuser or live(get_authorized_products(Permissions.Product_Edit, user)).exists()


def stored_ops(run: DryRun):
    """The operations as given, with every reference the dry run resolved to an existing object turned into an id."""
    stored = []
    for op in run.ops:
        if not isinstance(op.raw, dict):
            stored.append(op.raw)
            continue
        raw = dict(op.raw)
        fields = dict(raw["fields"]) if isinstance(raw.get("fields"), dict) else None
        for argument, key in op.resolved.items():
            if not isinstance(key, int) or isinstance(key, bool) or argument not in op.refs:
                continue
            if fields is not None and argument in fields:
                fields[argument] = key if argument == "lifecycle" else {"id": key}  # lifecycle: a value or an id
            elif argument in raw:
                raw[argument] = {"id": key}
        if fields is not None:
            raw["fields"] = fields
        stored.append(raw)
    return stored


def bounded_dry_run(user, ops):
    """
    A dry run under the hierarchy statement timeout (``queries.ReadTimeoutError`` when a statement runs past it; the
    callers answer 503) and within MAX_PLAN_ROWS. Returns ``(run, diff)``.
    """
    run = DryRun(user)
    with queries.statement_timeout():
        diff = run.run(ops)
    return run, diff


def create_plan(user, name, ops, *, source=PlanSource.API, inverse_of=None, notes=(), suggestion=None):
    """
    Dry-run ``ops`` as ``user`` and save the draft (the only write). Raises PermissionDenied for a caller who cannot
    edit any asset. ``suggestion``: the hierarchy suggestion the plan fixes (an advisor plan) or undoes.
    """
    if not can_create(user):
        raise PermissionDenied(_("You need permission to edit at least one asset to create a change plan."))
    run, diff = bounded_dry_run(user, ops)
    if notes:
        diff["warnings"].extend(notes)
        diff["summary"] = summarize(diff)
    return ChangePlan.objects.create(name=name, ops=stored_ops(run), diff=diff, summary=diff["summary"],
                                     source=source, inverse_of=inverse_of, created_by=user, suggestion=suggestion)


# --------------------------------------------------------------------------------------------------
# Redaction (D3): what a viewer may see of a stored plan
# --------------------------------------------------------------------------------------------------

UNRESOLVED_CODES = frozenset({"invalid", "not_found", "ambiguous", "unsupported"})
ASSET_ARGUMENTS = ("asset", "parent")
REF_ARGUMENTS = (*ASSET_ARGUMENTS, "organization")


def _ids(*values):
    return {v for v in values if isinstance(v, int) and not isinstance(v, bool)}


class _Redaction:

    """
    What one viewer may see of a stored plan (D3), computed against what they can view now:

    * an operation is left out when a reference its dry run resolved names an asset or Organization they cannot view
      (a reference that never resolved, "not found", stays, shown blank: a hidden object reads like a missing one);
    * every diff and result entry of a left-out operation, and every entry about an asset or Organization they cannot
      view (a change, a carried descendant, a removed link, an error, a warning, a kept or created asset, a
      recalculated Organization, a drift entry), is left out, never blanked;
    * the operations they see are numbered again from 0 in the plan's order (``index`` and every ``op_index``, the
      result's operation lists), so no number counts what is left out;
    * the summary is counted from what is left, and ``touches_hidden_assets`` (no count) says whether anything was.
    """

    def __init__(self, plan, user, visibility=None):
        self.plan, self.user = plan, user
        self.diff, self.result = plan.diff or empty_diff(), plan.result or {}
        self.ops = plan.ops or []
        unresolved: dict[int, set] = {}
        for entry in self.diff.get("errors", []):
            if entry.get("code") in UNRESOLVED_CODES and isinstance(entry.get("op_index"), int):
                unresolved.setdefault(entry["op_index"], set()).add(entry.get("field"))
        self.unresolved = unresolved
        self.created = _created(self.ops)
        self.seen, self.seen_orgs, self.seen_names = visibility or _visibility(user, [plan])
        self.hidden_ops = {index for index, op in enumerate(self.ops) if self._op_hidden(index, op)}
        for entry in self.diff.get("ops", []):  # an operation whose asset resolved by name to one now hidden
            if self.hidden_asset(entry.get("asset_id")) and isinstance(entry.get("index"), int):
                self.hidden_ops.add(entry["index"])
        self.mapping = {stored: shown for shown, stored in
                        enumerate(i for i in range(len(self.ops)) if i not in self.hidden_ops)}
        self.dropped = bool(self.hidden_ops)

    def hidden_asset(self, value):
        return isinstance(value, int) and not isinstance(value, bool) and value not in self.seen

    def hidden_org(self, value):
        return isinstance(value, int) and not isinstance(value, bool) and value not in self.seen_orgs

    def _op_hidden(self, index, op):
        """Whether a reference the dry run resolved (not one it reported unresolved) names what the viewer cannot see."""
        if not isinstance(op, dict):
            return False
        for argument in REF_ARGUMENTS:
            if argument in self.unresolved.get(index, ()):
                continue
            ref = parse_ref(op.get(argument))
            if ref is None or ref.kind != "id":
                continue
            if (self.hidden_org if argument == "organization" else self.hidden_asset)(ref.value):
                return True
        return False

    def entry_hidden(self, entry):
        """Whether an entry names an asset or Organization the viewer cannot see (in any of its id fields)."""
        if entry.get("code") == "link_not_restored" and "source_id" not in entry:
            return True  # an undo note stored before notes carried the source's id: its message names the source
        return any(self.hidden_asset(entry.get(name)) for name in ENTRY_ASSETS) or self.hidden_org(
            entry.get("organization_id"))

    def op_left_out(self, index):
        return isinstance(index, int) and index in self.hidden_ops

    def renumber(self, entry, key="op_index"):
        index = entry.get(key)
        return {**entry, key: self.mapping[index]} if isinstance(index, int) and index in self.mapping else entry

    def keep(self, entries, hidden, key="op_index"):
        kept = []
        for entry in entries:
            if self.op_left_out(entry.get(key)) or hidden(entry):
                self.dropped = True
                continue
            kept.append(self.renumber(entry, key))
        return kept

    def change_hidden(self, change):
        if self.hidden_asset(change.get("asset_id")) or self.hidden_asset(change.get("via_asset_id")):
            return True
        if change.get("field") == "parent":
            return self.hidden_asset(change.get("from")) or self.hidden_asset(change.get("to"))
        if change.get("field") == "organization":
            return self.hidden_org(change.get("from")) or self.hidden_org(change.get("to"))
        return False

    def view(self):
        diff, result = self.diff, self.result
        clean = {**diff}
        clean["changes"] = self.keep(diff.get("changes", []), self.change_hidden)
        clean["parent_links_removed"] = self.keep(diff.get("parent_links_removed", []), self.entry_hidden)
        for key in ("errors", "warnings"):
            clean[key] = self.keep(diff.get(key, []), self.entry_hidden)
        clean["ops"] = self.keep(diff.get("ops", []), self.entry_hidden, key="index")
        clean["assets_kept"] = self.keep(diff.get("assets_kept", []), self.entry_hidden)
        clean["assets_created"] = self.keep(diff.get("assets_created", []),
                                            lambda entry: self.hidden_org(entry.get("organization_id")))
        clean["organizations_created"] = self.keep(diff.get("organizations_created", []), lambda _entry: False)
        recalculation = dict(diff.get("recalculation", {}))
        organizations = recalculation.get("organizations", [])
        recalculation["organizations"] = [entry for entry in organizations if not self.hidden_org(entry.get("id"))]
        self.dropped |= len(recalculation["organizations"]) != len(organizations)
        created = {entry.get("name") for entry in clean["assets_created"]}
        for figure, key in (("sla_recalculated", "sla_recalculated_assets"),
                            ("assets_reprioritized", "assets_reprioritized_assets")):
            stored = recalculation.pop(key, None)
            if stored is None:
                recalculation[figure] = None  # a plan stored before the assets were kept: no count for this viewer
                continue
            counted = (sum(1 for i in stored.get("ids", []) if i in self.seen)
                       + sum(1 for name in stored.get("created", []) if name in created))
            self.dropped |= counted != len(stored.get("ids", [])) + len(stored.get("created", []))
            recalculation[figure] = counted
        clean["recalculation"] = recalculation
        clean_result = dict(result)
        if "drift" in result:
            clean_result["drift"] = self.keep(result["drift"], self.entry_hidden)
        if "errors" in result:
            clean_result["errors"] = self.keep(result["errors"], self.entry_hidden)
        for key in ("applied_ops", "failed_ops", "not_applied_ops"):
            if key in result:
                clean_result[key] = [self.mapping[i] for i in result[key] if i in self.mapping]
        for key, hidden in (("assets_created", self.hidden_asset), ("organizations_created", self.hidden_org)):
            if key in result:
                kept = [entry for entry in result[key] if not hidden(entry.get("id"))]
                self.dropped |= len(kept) != len(result[key])
                clean_result[key] = kept
        if diff:
            clean["summary"] = summarize({**empty_diff(), **clean})
        clean["touches_hidden_assets"] = self.dropped
        return clean, clean_result

    def ops_view(self):
        """The stored operations the viewer sees, in order; a reference that never resolved is shown blank."""
        def clean(value, kind):
            ref = parse_ref(value)
            if ref is None:
                return value
            if ref.kind == "id" and ref.value not in (self.seen_orgs if kind == "organization" else self.seen):
                return {"id": None}
            if ref.kind == "name" and ref.value not in self.created[f"create_{kind}"] \
                    and ref.value not in self.seen_names[kind]:
                return {"match": {"name": ""}}
            return value

        shown = []
        for index, op in enumerate(self.ops):
            if index in self.hidden_ops:
                continue
            if isinstance(op, dict):
                shown.append({**op, **{a: clean(op[a], "asset") for a in ASSET_ARGUMENTS if a in op},
                              **({"organization": clean(op["organization"], "organization")}
                                 if "organization" in op else {})})
            else:
                shown.append(op)
        return shown


# The id fields an entry (error, warning, note, drift, kept asset) may name an asset in; ``organization_id`` names an
# Organization. An entry naming anything the viewer cannot see is left out.
ENTRY_ASSETS = ("asset_id", "source_id", "target_id", "via_asset_id")
RECALCULATED = ("sla_recalculated_assets", "assets_reprioritized_assets")


def _created(ops):
    return {kind: {op.get("name") for op in ops if isinstance(op, dict) and op.get("op") == kind}
            for kind in ("create_asset", "create_organization")}


def _mentioned(diff, result):
    """The asset and Organization ids a stored diff and apply record name."""
    assets, organizations = set(), set()
    for change in diff.get("changes", []):
        assets |= _ids(change.get("asset_id"), change.get("via_asset_id"))
        if change.get("field") == "parent":
            assets |= _ids(change.get("from"), change.get("to"))
        if change.get("field") == "organization":
            organizations |= _ids(change.get("from"), change.get("to"))
    for link in diff.get("parent_links_removed", []):
        assets |= _ids(link.get("source_id"), link.get("target_id"))
    for key in ("errors", "warnings", "ops", "assets_kept"):
        for entry in diff.get(key, []):
            assets |= _ids(*(entry.get(name) for name in ENTRY_ASSETS))
            organizations |= _ids(entry.get("organization_id"))
    for entry in [*result.get("drift", []), *result.get("errors", [])]:
        assets |= _ids(*(entry.get(name) for name in ENTRY_ASSETS))
    for figure in RECALCULATED:
        assets |= _ids(*((diff.get("recalculation", {}).get(figure) or {}).get("ids", [])))
    assets |= _ids(*(entry.get("id") for entry in result.get("assets_created", [])))
    organizations |= _ids(*(entry.get("id") for entry in result.get("organizations_created", [])))
    organizations |= _ids(*(entry.get("organization_id") for entry in diff.get("assets_created", [])))
    organizations |= _ids(*(entry.get("id") for entry in diff.get("recalculation", {}).get("organizations", [])))
    return assets, organizations


def _wanted(plan):
    """The asset ids, Organization ids and names (assets, Organizations) whose visibility a plan's redaction needs."""
    ops = plan.ops or []
    assets, organizations = _mentioned(plan.diff or {}, plan.result or {})
    created = _created(ops)
    names = {"asset": set(), "organization": set()}
    for op in ops:
        if not isinstance(op, dict):
            continue
        for argument in REF_ARGUMENTS:
            ref = parse_ref(op.get(argument))
            if ref is None:
                continue
            kind = "organization" if argument == "organization" else "asset"
            if ref.kind == "id":
                (organizations if kind == "organization" else assets).update(_ids(ref.value))
            elif ref.value not in created[f"create_{kind}"]:
                names[kind].add(ref.value)
    return assets, organizations, names


def _visibility(user, plan_list):
    """
    What ``user`` can view among everything ``plan_list`` needs, in four queries however many plans: visible asset
    ids, Organization ids, and asset and Organization names.
    """
    assets, organizations, names = set(), set(), {"asset": set(), "organization": set()}
    for plan in plan_list:
        a, o, n = _wanted(plan)
        assets |= a
        organizations |= o
        names["asset"] |= n["asset"]
        names["organization"] |= n["organization"]
    visible_assets = queries.viewable_products(user)
    with impersonate(user):
        visible_orgs = live(get_authorized_product_types(Permissions.Product_Type_View))
    return (set(visible_assets.filter(id__in=sorted(assets)).values_list("id", flat=True)),
            set(visible_orgs.filter(id__in=sorted(organizations)).values_list("id", flat=True)),
            {"asset": set(visible_assets.filter(name__in=sorted(names["asset"])).values_list("name", flat=True)),
             "organization": set(visible_orgs.filter(name__in=sorted(names["organization"]))
                                 .values_list("name", flat=True))})


def redact(plan, user):
    """
    ``(diff, result)`` of ``plan`` as ``user`` may see them (``_Redaction``): what concerns an asset or Organization
    they cannot view now is left out, never blanked, the operations they see are numbered again, and the summary is
    counted from what is left. Superusers see the stored plan.
    """
    if user.is_superuser:
        diff = plan.diff or empty_diff()
        recalculation = {k: v for k, v in diff.get("recalculation", {}).items() if k not in RECALCULATED}
        return {**diff, "recalculation": recalculation, "touches_hidden_assets": False}, plan.result or {}
    return _Redaction(plan, user).view()


def redact_ops(plan, user):
    """
    ``plan.ops`` as ``user`` may see them (``_Redaction``): an operation whose resolved reference names an asset or
    Organization they cannot view now is left out; a reference that never resolved is shown without its id or name
    ({"id": null} or {"match": {"name": ""}}), whether it exists or not, so the answer never tells a hidden object
    from a missing one. Names of what the plan itself creates are kept.
    """
    if user.is_superuser:
        return plan.ops or []
    return _Redaction(plan, user).ops_view()


def summary_for(plan, user):
    """The plan's summary as ``user`` may see it: the stored one for superusers, else counted from ``redact``."""
    return summaries_for([plan], user)[plan.id]


def summaries_for(plan_list, user):
    """
    ``{plan id: summary}`` as ``user`` may see them (a page of a list): the stored summaries for superusers, else
    each counted from its redacted diff, with one visibility lookup for the whole page (``_visibility``).
    """
    plan_list = list(plan_list)
    if user.is_superuser:
        return {plan.id: plan.summary or {} for plan in plan_list}
    visibility = _visibility(user, plan_list)
    return {plan.id: _Redaction(plan, user, visibility).view()[0].get("summary", {}) for plan in plan_list}


def viewer_op_indexes(plan, user):
    """The stored indexes of the operations ``user`` sees, in their numbering (``rebuild``'s exclude_ops)."""
    if user.is_superuser:
        return list(range(len(plan.ops or [])))
    redaction = _Redaction(plan, user)
    return [i for i in range(len(redaction.ops)) if i not in redaction.hidden_ops]


# --------------------------------------------------------------------------------------------------
# Applying
# --------------------------------------------------------------------------------------------------

def _change_key(change):
    return (change["op_index"], change.get("asset_id") or change.get("asset_name"), change["field"])


def drift(recorded, current):
    """The entries of the recorded diff the current state no longer matches, and effects not reviewed."""
    found = []
    before = {_change_key(c): c for c in recorded.get("changes", [])}
    now = {_change_key(c): c for c in current.get("changes", [])}
    for key in sorted(before.keys() | now.keys(), key=lambda k: (k[0], str(k[1]), k[2])):
        old, new = before.get(key), now.get(key)
        if old and new and old["from"] == new["from"] and old["to"] == new["to"]:
            continue
        entry = old or new
        found.append({"kind": "change", "op_index": entry["op_index"], "asset_id": entry.get("asset_id"),
                      "asset_name": entry.get("asset_name", ""), "field": entry["field"],
                      "recorded_from": old["from"] if old else None, "current_from": new["from"] if new else None,
                      "recorded_to": old["to"] if old else None, "current_to": new["to"] if new else None})

    def links(diff):
        return {(link["source_id"], link["target_id"], link["relationship"]): link
                for link in diff.get("parent_links_removed", [])}

    old_links, new_links = links(recorded), links(current)
    for key in sorted(old_links.keys() ^ new_links.keys()):
        link = old_links.get(key) or new_links.get(key)
        found.append({"kind": "link", "op_index": link["op_index"], "asset_id": link["target_id"],
                      "source_id": link["source_id"], "asset_name": link["target_name"],
                      "key": [link["source_name"], link["target_name"]],
                      "recorded": key in old_links, "current": key in new_links})
    for kind, section in (("organization", "organizations_created"), ("asset", "assets_created")):
        old_names = {entry["name"] for entry in recorded.get(section, [])}
        new_names = {entry["name"] for entry in current.get(section, [])}
        found.extend({"kind": kind, "key": [name], "asset_id": None, "asset_name": name if kind == "asset" else "",
                      "recorded": name in old_names, "current": name in new_names}
                     for name in sorted(old_names ^ new_names))
    return found


def hidden_refusal_message():
    return _("This plan concerns assets or organizations you cannot see, so you cannot apply it.")


def _refusal(plan, user, detail, entries=(), *, error=PlanError):
    """
    A refusal of ``plan`` for ``user`` (``error``: PlanError or PlanLockedError) whose entries come from the stored
    diff or a fresh dry run over the stored operations (stored op_index). A superuser gets them as they are. Anyone
    else gets them redacted and numbered as in ``redact``, unless the plan concerns anything they cannot see: then the
    refusal says only that (code hidden_assets), with no entry and no count.
    """
    entries = list(entries)
    if not user.is_superuser:
        redaction = _Redaction(plan, user)
        entries = redaction.keep(entries, redaction.entry_hidden)
        redaction.view()  # every entry of the plan itself counts too
        if redaction.dropped:
            return PlanError(hidden_refusal_message(), code="hidden_assets")
    if error is PlanLockedError:
        return PlanLockedError(entries)
    return PlanError(detail, errors=entries)


def _locked(diff):
    return [{"op_index": w["op_index"], "op": w["op"], "asset_id": w["asset_id"], "asset_name": w["asset_name"],
             "message": w["message"]} for w in diff.get("warnings", []) if w.get("code") == "locked"]


def _refuse_source(plan):
    if plan.source == PlanSource.ADVISOR:
        raise PlanError(_("This plan belongs to a hierarchy suggestion: act on it from there."), code="advisor_plan")


def apply(plan, user, *, from_suggestion=False):
    """
    Pro's apply: refuse (400) a plan that is not a draft or has errors (stored, or in a new dry run as ``user``);
    hold (409 locked) while an asset recalculates; mark it stale (409) when the new dry run no longer matches the
    recorded diff; else mark it applying and write it in the background (``execute``). Returns the plan. An advisor
    plan is applied only from its suggestion (``suggestions.apply``, ``from_suggestion``).
    """
    stale = None
    with transaction.atomic():
        plan = ChangePlan.objects.select_for_update().get(pk=plan.pk)
        if not from_suggestion:
            _refuse_source(plan)
        if plan.status != PlanStatus.DRAFT:
            raise PlanError(_("Only a draft plan can be applied."))
        if plan.diff.get("errors"):
            raise _refusal(plan, user, _("This plan has errors, so it cannot be applied. Fix the operations and "
                                         "create a new plan."), plan.diff["errors"])
        current = bounded_dry_run(user, plan.ops)[1]
        if current["errors"]:
            raise _refusal(plan, user, _("Some operations are refused now, so nothing was applied."),
                           current["errors"])
        locked = _locked(current)
        if locked:
            raise _refusal(plan, user, "", locked, error=PlanLockedError)
        found = drift(plan.diff, current)
        if found:
            plan.status = PlanStatus.STALE
            plan.result = {"drift": found}
            plan.save(update_fields=["status", "result", "updated_at"])
            stale = PlanStaleError(found)
        else:
            plan.status = PlanStatus.APPLYING
            plan.applied_by = user
            plan.apply_started_at = timezone.now()
            plan.save(update_fields=["status", "applied_by", "apply_started_at", "updated_at"])
            plan_id, user_id = plan.id, user.id
            transaction.on_commit(lambda: _dispatch(plan_id, user_id), robust=True)
    if stale is not None:
        stale.drift = redact(plan, user)[1]["drift"]
        raise stale
    return plan


def _dispatch(plan_id, user_id):
    """Queue the background half; a plan whose task cannot be queued is failed, never left applying."""
    from dojo.pro.hierarchy.tasks import apply_change_plan  # noqa: PLC0415 -- celery app import order

    try:
        dojo_dispatch_task(apply_change_plan, plan_id, user_id)
    except Exception:
        logger.exception("Change plan %s: the apply could not be queued", plan_id)
        fail_applying(plan_id, _("The plan could not be queued for applying, so nothing was changed. Rebuild it to "
                                 "try again."))


# An applying plan whose background write has not finished after this long is failed by the beat sweep
# (fail_stalled): the write is one transaction, so a worker that died left nothing behind.
APPLY_STALL_MINUTES = 30


def unexpected_message():
    return _("The plan could not be applied because of an unexpected error, so nothing was changed. Rebuild it to "
             "try again.")


def fail_applying(plan_id, message):
    """Mark a plan that is still applying failed with ``message`` (nothing of it was written). Returns the plan."""
    with transaction.atomic():
        plan = ChangePlan.objects.select_for_update().filter(pk=plan_id).first()
        if plan is None or plan.status != PlanStatus.APPLYING:
            return plan
        _failed(plan, message)
        plan.save(update_fields=["status", "result", "applied_at", "updated_at"])
    _finished(plan, plan.applied_by)
    return plan


def _failed(plan, message, *, errors=None, failed_ops=()):
    every = list(range(len(plan.ops)))
    plan.status = PlanStatus.FAILED
    plan.result = {"error": str(message), **({"errors": errors} if errors is not None else {}), "applied_ops": [],
                   "failed_ops": sorted(failed_ops), "not_applied_ops": [i for i in every if i not in set(failed_ops)]}
    plan.applied_at = timezone.now()


def fail_stalled(now=None):
    """
    The beat sweep: fail every plan applying for more than APPLY_STALL_MINUTES. A plan whose write is running holds
    its row lock and is skipped (SKIP LOCKED); a queued task that starts later finds the plan no longer applying.
    """
    cutoff = (now or timezone.now()) - timedelta(minutes=APPLY_STALL_MINUTES)
    with transaction.atomic():
        stalled = list(ChangePlan.objects.select_for_update(skip_locked=True)
                       .filter(status=PlanStatus.APPLYING, apply_started_at__lt=cutoff))
        for plan in stalled:
            _failed(plan, _("The plan stopped applying (its background write did not finish), so nothing was "
                            "changed. Rebuild it to try again."))
            plan.save(update_fields=["status", "result", "applied_at", "updated_at"])
    for plan in stalled:
        _finished(plan, plan.applied_by)
    return len(stalled)


def involved(ops):
    """Existing assets and Organizations the stored operations name by id (what ``execute`` locks)."""
    assets, organizations = set(), set()
    for raw in ops:
        if not isinstance(raw, dict):
            continue
        for argument in ("asset", "parent"):
            ref = parse_ref(raw.get(argument))
            if ref is not None and ref.kind == "id":
                assets.add(ref.value)
        ref = parse_ref(raw.get("organization"))
        if ref is not None and ref.kind == "id":
            organizations.add(ref.value)
    return sorted(assets), sorted(organizations)


class _ApplyFailedError(Exception):
    def __init__(self, op, message):
        super().__init__(message)
        self.op, self.message = op, message


def execute(plan_id, user_id):
    """
    The background half of apply, in one transaction: lock the plan, then every Organization the plan touches
    (``services._lock_for``: ascending ids, read again until no asset moved in between) before any link is read;
    dry-run again under the locks; write every operation through ``services`` in one savepoint under
    ``pghistory.context(change_plan=id)``. The dry run and the writes run under the hierarchy statement timeout and
    within MAX_PLAN_ROWS. Any refusal, timeout or unexpected error rolls every write back: the plan is ``stale``
    (drift) or ``failed``, and nothing it lists has changed. A plan no longer applying (already applied, failed or
    swept) is left as it is, so a retried task never applies twice.
    """
    try:
        return _execute(plan_id, user_id)
    except Exception:
        logger.exception("Change plan %s: the apply failed", plan_id)
        return fail_applying(plan_id, unexpected_message())


def _execute(plan_id, user_id):
    user = Dojo_User.objects.filter(id=user_id).first()
    with transaction.atomic():
        plan = ChangePlan.objects.select_for_update().filter(pk=plan_id).first()
        if plan is None or plan.status != PlanStatus.APPLYING:
            return plan
        assets, organizations = involved(plan.ops)
        services._lock_for(*assets, organizations=organizations)  # the services' own lock
        if user is None:
            _failed(plan, _("The person who applied the plan no longer exists, so nothing was changed."))
        else:
            try:
                with queries.statement_timeout():
                    _check_and_write(plan, user)
            except queries.ReadTimeoutError:
                _failed(plan, _("Checking or writing the plan took too long and was stopped, so nothing was changed. "
                                "Split it into smaller plans."))
        plan.save(update_fields=["status", "result", "applied_at", "updated_at"])
    _finished(plan, user)
    return plan


def _check_and_write(plan, user):
    """Under the locks and the timeout: dry-run again, then write all or nothing; sets the plan's outcome."""
    run = DryRun(user)
    current = run.run(plan.ops)
    every = [op.index for op in run.ops]
    if current["errors"]:
        _failed(plan, _("Some operations were refused when the plan was applied, so nothing was changed."),
                errors=current["errors"], failed_ops={e["op_index"] for e in current["errors"]})
        return
    if found := drift(plan.diff, current):
        plan.status = PlanStatus.STALE
        plan.result = {"drift": found}
        plan.applied_at = timezone.now()
        return
    try:
        with transaction.atomic(), pghistory.context(change_plan=plan.id):
            created = _write(run, user)
    except _ApplyFailedError as error:
        _failed(plan, error.message, failed_ops={error.op.index})
        return
    plan.status = PlanStatus.APPLIED
    plan.result = {"applied_ops": every, "failed_ops": [], "not_applied_ops": [], **created}
    plan.applied_at = timezone.now()


def _finished(plan, user):
    """A plan stopped applying (applied, failed or stale): record it, and tell its hierarchy suggestion."""
    _record(plan, user)
    if plan.suggestion_id is not None:
        from dojo.pro.hierarchy import suggestions  # noqa: PLC0415 -- suggestions imports this module

        suggestions.on_plan_finished(plan)


def _record(plan, user):
    from dojo.pro.diagnostics.constants import Source, Status  # noqa: PLC0415 -- app registry
    from dojo.pro.diagnostics.services import record_event  # noqa: PLC0415 -- app registry

    applied = plan.status == PlanStatus.APPLIED
    record_event(source=Source.SYSTEM, operation="hierarchy.apply_change_plan",
                 status=Status.SUCCESS if applied else Status.FAILED, actor=user,
                 summary=(_("Change plan %(id)s applied") if applied else _("Change plan %(id)s not applied: %(status)s"))
                 % {"id": plan.id, "status": plan.status},
                 detail={"plan": plan.id, "status": plan.status}, related_object=plan)


def _write(run, user):
    """Every step of the dry run, through the services that own its rules (they check ``user`` again)."""
    organizations, assets = {}, {}

    def organization(key):
        return organizations[key[1]] if isinstance(key, tuple) else Product_Type.objects.get(id=key)

    def asset(key):
        return assets[key[1]] if isinstance(key, tuple) else Product.objects.get(id=key)

    for op, step in run.steps:
        try:
            if step == "create_organization":
                if not user_has_global_permission(user, Permissions.Product_Type_Add):
                    raise PermissionDenied(_("No permission to create organizations."))
                organizations[op.values["name"]] = Product_Type.objects.create(name=op.values["name"])
            elif step == "create_asset":
                target = organization(op.resolved["organization"])
                if not queries.can_add_to_organization(user, target.id):
                    raise PermissionDenied(forbidden_organization_message())
                assets[op.values["name"]] = Product.objects.create(name=op.values["name"], prod_type=target,
                                                                   description=op.values["description"])
            elif step == "set_organization":
                services.move_to_organization(asset(op.resolved["asset"]), organization(op.resolved["organization"]),
                                              move_children=op.values["move_children"], user=user)
            elif step == "set_parent":
                parent = op.resolved.get("parent")
                services.set_parent(asset(op.resolved["asset"]), asset(parent) if parent is not None else None,
                                    user=user)
            else:
                _write_fields(asset(op.resolved["asset"]), op, user)
        except (services.HierarchyError, PermissionDenied, IntegrityError, ValidationError) as error:
            detail = getattr(error, "detail", None) or "; ".join(getattr(error, "messages", [])) or str(error)
            raise _ApplyFailedError(op, detail) from None
    return {"organizations_created": [{"id": o.id, "name": name} for name, o in organizations.items()],
            "assets_created": [{"id": a.id, "name": name} for name, a in assets.items()]}


def _write_fields(product, op, user):
    from dojo.pro.prioritization.models import ProductPrioritization  # noqa: PLC0415 -- app registry
    from dojo.pro.prioritization.services import get_default_engine  # noqa: PLC0415 -- app registry
    from dojo.pro.prioritization.tasks import recalculate_product_task  # noqa: PLC0415 -- celery app import order

    services.require_edit(user, [product.id])
    save = False
    for name, value in op.values.items():
        if name in {"tags_add", "tags_remove"}:
            continue
        target = op.resolved.get(name, value)
        if name == "prioritization_engine":
            engine_id = target
            current = ProductPrioritization.objects.filter(product=product).values_list("engine_id", flat=True).first()
            default = getattr(get_default_engine(), "id", None)
            if engine_id == default:
                ProductPrioritization.objects.filter(product=product).delete()
            else:
                ProductPrioritization.objects.update_or_create(product=product, defaults={"engine_id": engine_id})
            if (current or default) != engine_id:
                transaction.on_commit(lambda product_id=product.id: dojo_dispatch_task(
                    recalculate_product_task, product_id, force_async=True), robust=True)
        elif name in {"sla_configuration", "lifecycle", *CONTACT_FIELDS}:
            setattr(product, f"{name}_id", target)
            save = True
        else:
            setattr(product, name, Decimal(value) if name == "revenue" and value is not None else value)
            save = True
    if save:
        product.save()  # every value was checked by the dry run
    if op.values.get("tags_add"):
        product.tags.add(*op.values["tags_add"])
    if op.values.get("tags_remove"):
        product.tags.remove(*op.values["tags_remove"])


# --------------------------------------------------------------------------------------------------
# Discard, rebuild, undo
# --------------------------------------------------------------------------------------------------

def discard(plan, user):
    with transaction.atomic():
        plan = ChangePlan.objects.select_for_update().get(pk=plan.pk)
        if plan.status not in {PlanStatus.DRAFT, PlanStatus.STALE}:
            raise PlanError(_("Only a draft or stale plan can be discarded."))
        plan.status = PlanStatus.DISCARDED
        plan.save(update_fields=["status", "updated_at"])
    return plan


def rebuild(plan, user, exclude_ops=()):
    """
    A new draft from the plan's operations (minus ``exclude_ops``), dry-run as ``user`` against the hierarchy as it
    is now. A draft or stale plan is then discarded; a failed plan is rebuilt from what it did not apply and keeps
    its record. ``exclude_ops`` are in ``user``'s numbering (``redact``), and the operations they can no longer see
    (``viewer_op_indexes``) are left out of the new draft: they could not review them.
    """
    with transaction.atomic():
        plan = ChangePlan.objects.select_for_update().get(pk=plan.pk)
        _refuse_source(plan)
        if plan.status in {PlanStatus.DRAFT, PlanStatus.STALE}:
            keep = range(len(plan.ops))
        elif plan.status == PlanStatus.FAILED:
            keep = sorted(set(plan.result.get("failed_ops", [])) | set(plan.result.get("not_applied_ops", [])))
        else:
            raise PlanError(_("Only a draft, stale or failed plan can be rebuilt."))
        visible = viewer_op_indexes(plan, user)
        excluded = {visible[i] for i in exclude_ops if 0 <= i < len(visible)}
        ops = [plan.ops[i] for i in keep if i not in excluded and i in set(visible)]
        rebuilt = create_plan(user, plan.name, ops, source=plan.source, inverse_of=plan.inverse_of)
        if plan.status != PlanStatus.FAILED:
            plan.status = PlanStatus.DISCARDED
            plan.save(update_fields=["status", "updated_at"])
    return rebuilt


def undo(plan, user, *, from_suggestion=False):
    """
    A new draft (source undo) that reverses what ``plan`` applied: every asset that changed Organization moves back
    on its own, removed parent links and changed parents are restored, fields return to their recorded values.
    Organizations and assets the plan created are kept (listed in the notes): plans here never delete. An advisor
    plan is undone only from its suggestion (``from_suggestion``); the undo plan then names the suggestion.
    """
    if not from_suggestion:
        _refuse_source(plan)
    if plan.status not in {PlanStatus.APPLIED, PlanStatus.FAILED}:
        raise PlanError(_("Only an applied or failed plan can be undone."))
    applied = set(plan.result.get("applied_ops", []))
    if not applied:
        raise PlanError(_("Nothing of this plan was applied, so there is nothing to undo."))
    diff = plan.diff
    # Only what ``user`` may see is reversed: an undo built from what concerns a hidden asset would name it.
    redaction = None if user.is_superuser else _Redaction(plan, user)
    ops, notes = [], []
    for change in diff.get("changes", []):
        if change["op_index"] not in applied or change.get("asset_id") is None:
            continue
        if redaction is not None and (redaction.op_left_out(change["op_index"]) or redaction.change_hidden(change)):
            continue
        asset = {"id": change["asset_id"]}
        if change["field"] == "organization":
            # The moved asset goes back with the subtree it took along (its carried descendants are not moved one by
            # one: moving a parent alone would cut the link to each child still in the other Organization).
            original = plan.ops[change["op_index"]] if change["op_index"] < len(plan.ops) else {}
            if change.get("via_asset_id") is None and change["from"] is not None:
                ops.append({"op": "set_organization", "asset": asset, "organization": {"id": change["from"]},
                            "move_children": original.get("move_children", True) is not False})
        elif change["field"] == "parent":
            ops.append({"op": "set_parent", "asset": asset,
                        "parent": {"id": change["from"]} if change["from"] is not None else None})
        elif change["field"] == "tags":
            before, after = set(change["from"] or []), set(change["to"] or [])
            fields = {key: sorted(tags) for key, tags in (("tags_add", before - after), ("tags_remove", after - before))
                      if tags}
            ops.append({"op": "set_fields", "asset": asset, "fields": fields})
        elif change["field"] not in {"organization", "parent"}:
            value = change["from"]
            if change["field"] in {"prioritization_engine", "sla_configuration", *CONTACT_FIELDS} and value is not None:
                value = {"id": value}
            ops.append({"op": "set_fields", "asset": asset, "fields": {change["field"]: value}})
    for link in diff.get("parent_links_removed", []):
        if link["op_index"] not in applied:
            continue
        if redaction is not None and (redaction.op_left_out(link["op_index"]) or redaction.entry_hidden(link)):
            continue
        if link["relationship"] == Relationship.PARENT:
            ops.append({"op": "set_parent", "asset": {"id": link["target_id"]}, "parent": {"id": link["source_id"]}})
        else:
            # Every asset a note mentions is an id field (the redaction drops the note when any is hidden); the
            # message names none of them.
            notes.append({"op": "set_organization", "code": "link_not_restored", "field": "relationship",
                          "op_index": None, "asset_id": link["target_id"], "asset_name": link["target_name"],
                          "source_id": link["source_id"], "source_name": link["source_name"],
                          "relationship": link["relationship"],
                          "message": _("This %(relationship)s link is not restored: only connectors and suggestions "
                                       "create it.") % {"relationship": link["relationship"]}})
    notes.extend({"op": "create_organization", "code": "organization_kept", "field": "name", "op_index": None,
                  "asset_id": None, "asset_name": "", "organization_id": e["id"], "organization_name": e["name"],
                  "message": _("This organization, which the plan created, is left in place.")}
                 for e in plan.result.get("organizations_created", [])
                 if redaction is None or not redaction.hidden_org(e["id"]))
    rebuilt = create_plan(user, (_("Undo %(name)s") % {"name": plan.name})[:255], ops, source=PlanSource.UNDO,
                          inverse_of=plan, notes=notes, suggestion=plan.suggestion if from_suggestion else None)
    kept = [{"asset_id": entry["id"], "asset_name": entry["name"],
             "reasons": [_("Change plans here never delete an asset. Delete it from its page if it is not needed.")]}
            for entry in plan.result.get("assets_created", [])
            if redaction is None or not redaction.hidden_asset(entry["id"])]
    if kept:
        rebuilt.diff["assets_kept"] = kept
        rebuilt.diff["summary"] = rebuilt.summary = summarize(rebuilt.diff)
        rebuilt.save(update_fields=["diff", "summary", "updated_at"])
    return rebuilt


# --------------------------------------------------------------------------------------------------
# Bulk update dry run (Pro's bulk_update ``dry_run: true``)
# --------------------------------------------------------------------------------------------------

BULK_DRY_RUN_KEYS = ("summary", "organizations_created", "changes", "parent_links_removed", "memberships",
                     "recalculation", "errors", "ops")


def bulk_dry_run(product_ids, *, user, parent=services.UNSET, organization_id=None, move_children=True):
    """The plan diff of a bulk update, written nowhere: one set_organization and / or set_parent per asset."""
    ops = []
    for pid in dict.fromkeys(product_ids):
        if organization_id is not None:
            ops.append({"op": "set_organization", "asset": pid, "organization": organization_id,
                        "move_children": move_children})
        if parent is not services.UNSET:
            ops.append({"op": "set_parent", "asset": pid, "parent": parent})
    diff = bounded_dry_run(user, ops)[1]
    return {key: diff[key] for key in BULK_DRY_RUN_KEYS}


# --------------------------------------------------------------------------------------------------
# CSV (Pro's assets.csv, a plan's export.csv, and the import)
# --------------------------------------------------------------------------------------------------

ASSET_COLUMNS = ("asset_id", "asset_name", "organization", "parent_id", "parent_name", "asset_type",
                 "business_criticality", "user_records", "revenue", "external_audience", "internet_accessible",
                 "prioritization_engine", "sla_configuration", "technical_contact", "team_manager", "product_manager",
                 "tags_add", "tags_remove")
EXPORT_COLUMNS = ("kind", "op_index", "asset_id", "asset_name", "field", "from", "to", "from_value", "to_value",
                  "via_asset_id", "via_asset_name", "code", "message")
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
CSV_CHUNK = 1000


def _is_number(text):
    try:
        float(text)
    except ValueError:
        return False
    return True


def escape(value):
    """A cell a spreadsheet would run as a formula gets a leading apostrophe (a plain number does not)."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        value = ", ".join(str(v) for v in value)
    text = str(value)
    if text.startswith(FORMULA_START) and not _is_number(text):
        return "'" + text
    return text


def unescape(text):
    return text[1:] if len(text) > 1 and text[0] == "'" and text[1:].startswith(FORMULA_START) else text


def write_csv(columns, rows):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([escape(row.get(column)) for column in columns])
    return out.getvalue()


def iter_asset_rows(user, organization_ids=()):
    """
    Pro's current-state rows, one per asset ``user`` may view (the parent only when they may view it too), in id
    order, CSV_CHUNK assets at a time: each chunk is one keyset read (id > the last id, LIMIT CSV_CHUNK) and its
    columns, under its own statement timeout, so nothing holds every asset and no statement runs unbounded. A chunk
    that runs past the timeout ends the rows with ``{"truncated": message}`` (the response has started, so its
    status cannot change any more).
    """
    from dojo.pro.prioritization.models import ProductPrioritization  # noqa: PLC0415 -- app registry
    from dojo.pro.prioritization.services import get_default_engine  # noqa: PLC0415 -- app registry

    default_name = getattr(get_default_engine(), "name", "")
    last = 0
    while True:
        try:
            with queries.statement_timeout():
                products = queries.viewable_products(user).filter(id__gt=last).order_by("id")
                if organization_ids:
                    products = products.filter(prod_type_id__in=list(organization_ids))
                chunk = list(products.values_list("id", flat=True)[:CSV_CHUNK])
                if not chunk:
                    return
                columns = queries.list_columns(user, chunk)
                engines = dict(ProductPrioritization.objects.filter(product_id__in=chunk)
                               .values_list("product_id", "engine__name"))
                by_id = {row["id"]: row for row in live(Product.objects.filter(id__in=chunk)).values(
                    "id", "name", "prod_type__name", "business_criticality", "user_records", "revenue",
                    "external_audience", "internet_accessible", "sla_configuration__name",
                    "technical_contact__username", "team_manager__username", "product_manager__username")}
        except queries.ReadTimeoutError:
            yield {"truncated": _("The read took too long and was stopped, so the file is incomplete. Download it "
                                  "again, or for fewer organizations with ?organization=.")}
            return
        for pid in chunk:
            row = by_id[pid]
            parent = columns[pid]["parent"] or (None, "")
            yield {"asset_id": pid, "asset_name": row["name"], "organization": row["prod_type__name"],
                   "parent_id": parent[0], "parent_name": parent[1], "asset_type": "",
                   "business_criticality": row["business_criticality"] or "",
                   "user_records": row["user_records"], "revenue": row["revenue"],
                   "external_audience": row["external_audience"], "internet_accessible": row["internet_accessible"],
                   "prioritization_engine": engines.get(pid) or default_name,
                   "sla_configuration": row["sla_configuration__name"],
                   "technical_contact": row["technical_contact__username"],
                   "team_manager": row["team_manager__username"],
                   "product_manager": row["product_manager__username"], "tags_add": "", "tags_remove": ""}
        last = chunk[-1]


def stream_csv(columns, rows):
    """CSV text, one chunk per row (header first); a ``{"truncated": message}`` row becomes a last ``# `` line."""
    yield write_csv(columns, [])
    for row in rows:
        if "truncated" in row:
            yield write_csv([f"# {row['truncated']}"], [])
            return
        out = io.StringIO()
        csv.writer(out).writerow([escape(row.get(column)) for column in columns])
        yield out.getvalue()


def stream_json(rows):
    """A JSON array, one element per row (a truncation marker is the last element)."""
    yield "["
    for index, row in enumerate(rows):
        yield ("," if index else "") + json.dumps(row, cls=DjangoJSONEncoder)
    yield "]"


def export_rows(plan, user):
    """The plan's diff, as ``user`` may see it, one row per effect (Pro's export.csv kinds)."""
    diff, _result = redact(plan, user)
    rows = [{"kind": "create_organization", "op_index": e["op_index"], "field": "name", "to": e["name"],
             "to_value": e["name"]} for e in diff.get("organizations_created", [])]
    rows += [{"kind": "create_asset", "op_index": e["op_index"], "asset_name": e["name"], "field": "organization",
              "to": e["organization_name"], "to_value": e["organization_id"]} for e in diff.get("assets_created", [])]
    for change in diff.get("changes", []):
        rows.append({"kind": "carried" if change.get("via_asset_id") else "field", "op_index": change["op_index"],
                     "asset_id": change["asset_id"], "asset_name": change["asset_name"], "field": change["field"],
                     "from": change["from_label"], "to": change["to_label"], "from_value": change["from"],
                     "to_value": change["to"], "via_asset_id": change.get("via_asset_id"),
                     "via_asset_name": change.get("via_asset_name")})
    rows += [{"kind": "parent_link_removed", "op_index": e["op_index"], "asset_id": e["target_id"],
              "asset_name": e["target_name"], "field": e["relationship"], "from": e["source_name"],
              "from_value": e["source_id"]} for e in diff.get("parent_links_removed", [])]
    rows += [{"kind": "keep_asset", "asset_id": e["asset_id"], "asset_name": e["asset_name"],
              "message": " ".join(e.get("reasons", []))} for e in diff.get("assets_kept", [])]
    rows += [{"kind": "recalculation", "field": "organization", "to": e["name"], "to_value": e["id"]}
             for e in diff.get("recalculation", {}).get("organizations", [])]
    rows += [{"kind": "warning", "op_index": e["op_index"], "asset_id": e["asset_id"], "asset_name": e["asset_name"],
              "field": e["field"], "code": e["code"], "message": e["message"]} for e in diff.get("warnings", [])]
    rows += [{"kind": "error", "op_index": e["op_index"], "asset_id": e["asset_id"],
              "asset_name": e["asset_name"] or e["op"] or "", "field": e["field"], "code": e["code"],
              "message": e["message"]} for e in diff.get("errors", [])]
    return rows


CSV_TRUE, CSV_FALSE = {"true", "yes", "1"}, {"false", "no", "0"}


def _csv_cell(row, column):
    cell = row.get(column)
    return unescape(cell.strip()) if isinstance(cell, str) else ""


def _csv_field(name, text):
    """A CSV cell as a set_fields value (``null`` clears)."""
    if text.lower() == "null":
        return None
    if name == "business_criticality":
        labels = {str(label).lower(): code for code, label in Product.BUSINESS_CRITICALITY_CHOICES}
        return labels.get(text.lower(), text.lower())
    if name == "user_records":
        return int(text) if text.isdigit() else text
    if name in {"external_audience", "internet_accessible"}:
        lowered = text.lower()
        return True if lowered in CSV_TRUE else False if lowered in CSV_FALSE else text
    if name in CONTACT_FIELDS:
        return {"match": {"username": text}}
    if name in {"prioritization_engine", "sla_configuration"}:
        return {"match": {"name": text}}
    if name in {"tags_add", "tags_remove"}:
        return [tag.strip() for tag in text.split(",") if tag.strip()]
    return text


class CsvRejectedError(Exception):

    """An upload that cannot be read: ``messages`` (the v2 400 field map puts them under ``file``)."""

    def __init__(self, messages):
        super().__init__(messages[0])
        self.messages = messages


def read_upload(upload):
    """
    The bytes of an uploaded CSV, refused before it is read when its size is over MAX_CSV_BYTES, and read at most
    MAX_CSV_BYTES + 1 bytes so an upload whose size was not declared truthfully is refused too.
    """
    too_big = _("The file is larger than %(max)s bytes. Split it into several files.") % {"max": MAX_CSV_BYTES}
    if getattr(upload, "size", None) is not None and upload.size > MAX_CSV_BYTES:
        raise CsvRejectedError([too_big])
    data = upload.read(MAX_CSV_BYTES + 1)
    if len(data) > MAX_CSV_BYTES:
        raise CsvRejectedError([too_big])
    return data


def _csv_rows(data):
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise CsvRejectedError([_("The file is not UTF-8 text.")]) from None
    reader = csv.DictReader(io.StringIO(text))
    try:
        header = set(reader.fieldnames or ())
        if not header & {"asset_id", "asset_name"}:
            raise CsvRejectedError([_("The file needs an asset_id or asset_name column.")])
        rows, errors = [], []
        for number, row in enumerate(reader, start=2):
            if number - 1 > MAX_CSV_ROWS:
                raise CsvRejectedError([_("The file has more than %(max)s rows.") % {"max": MAX_CSV_ROWS}])
            long_cells = sorted(str(column) for column, cell in row.items()
                                if len(cell if isinstance(cell, str) else "".join(cell or ())) > MAX_CSV_CELL)
            if long_cells:
                errors.append({"row": number, "message": _("%(columns)s: longer than %(max)s characters.")
                               % {"columns": ", ".join(long_cells), "max": MAX_CSV_CELL}})
            rows.append((number, row))
    except csv.Error as error:
        raise CsvRejectedError([_("The file is not a valid CSV file: %(error)s") % {"error": error}]) from None
    return rows, errors


def csv_ops(user, data):
    """
    Operations from an asset CSV: an empty cell changes nothing, ``null`` clears, ``asset_id`` wins over
    ``asset_name`` and ``parent_id`` over ``parent_name``. An organization equal to the asset's current one is no move.
    Raises CsvRejectedError for a file that cannot be read, listing "Row N: message" for each row that cannot.
    """
    rows, errors = _csv_rows(data)
    if errors:
        raise CsvRejectedError([_row_message(e) for e in errors])
    visible = queries.viewable_products(user)
    named_ids = [int(c) for c in (_csv_cell(r, "asset_id") for _n, r in rows) if c.isdigit()]
    names = [_csv_cell(r, "asset_name") for _n, r in rows if not _csv_cell(r, "asset_id")]
    current = {("id", pid): org for pid, org in visible.filter(id__in=named_ids).values_list("id", "prod_type__name")}
    current.update({("name", name): org for name, org in visible.filter(name__in=names)
                    .values_list("name", "prod_type__name")})
    ops = []
    for number, row in rows:
        asset_id, asset_name = _csv_cell(row, "asset_id"), _csv_cell(row, "asset_name")
        if asset_id:
            if not asset_id.isdigit():
                errors.append({"row": number, "message": _("asset_id must be a number.")})
                continue
            asset, key = int(asset_id), ("id", int(asset_id))
        elif asset_name:
            asset, key = {"match": {"name": asset_name}}, ("name", asset_name)
        else:
            continue  # a row naming no asset changes nothing
        organization = _csv_cell(row, "organization")
        if organization and organization != current.get(key):
            ops.append({"op": "set_organization", "asset": asset, "organization": {"match": {"name": organization}}})
        parent_id, parent_name = _csv_cell(row, "parent_id"), _csv_cell(row, "parent_name")
        if parent_id:
            if parent_id.lower() == "null":
                ops.append({"op": "set_parent", "asset": asset, "parent": None})
            elif parent_id.isdigit():
                ops.append({"op": "set_parent", "asset": asset, "parent": int(parent_id)})
            else:
                errors.append({"row": number, "message": _("parent_id must be a number or null.")})
        elif parent_name:
            ops.append({"op": "set_parent", "asset": asset,
                        "parent": None if parent_name.lower() == "null" else {"match": {"name": parent_name}}})
        fields = {}
        for name in ("asset_type", *FIELDS):
            cell = _csv_cell(row, name)
            if cell:
                fields[name] = _csv_field(name, cell)
        if fields:
            ops.append({"op": "set_fields", "asset": asset, "fields": fields})
    if errors:
        raise CsvRejectedError([_row_message(e) for e in errors])
    return ops


def _row_message(error):
    return _("Row %(row)s: %(message)s") % error


def import_csv(user, name, data):
    """A plan from an asset CSV (source csv): only the operations, and fields, that change something are kept."""
    if not can_create(user):
        raise PermissionDenied(_("You need permission to edit at least one asset to create a change plan."))
    ops = csv_ops(user, data)
    first = bounded_dry_run(user, ops)[1]
    changed, refused = {}, {}
    for change in first["changes"]:
        changed.setdefault(change["op_index"], set()).add(change["field"])
    for error in first["errors"]:
        refused.setdefault(error["op_index"], set()).add(error["field"])
    kept = []
    for entry in first["ops"]:
        if entry["status"] == "unchanged":
            continue
        op = ops[entry["index"]]
        if op["op"] == "set_fields":
            index = entry["index"]
            fields = {k: v for k, v in op["fields"].items()
                      if DIFF_FIELD.get(k, k) in changed.get(index, ()) or k in refused.get(index, ())}
            if not fields and "asset" not in refused.get(index, ()):
                continue
            op = {**op, "fields": fields or op["fields"]}
        kept.append(op)
    return create_plan(user, name, kept, source=PlanSource.CSV)
