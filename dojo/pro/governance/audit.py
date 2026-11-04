"""
Audit log over the pghistory event stream upstream already records (``dojo_*event`` tables).

Pro's audit log *is* this stream: every insert, update and delete of the tracked models, with the
request context (user, URL, remote address) pghistory attaches. pghistory's own ``Events`` proxy
computes every row's diff with a window over the whole union before it can page, which costs
seconds on a busy instance, so this module pages in two steps instead:

1. :func:`event_keys` builds a light ``UNION ALL`` of ``(model_key, pgh_id, pgh_created_at,
   pgh_label, pgh_obj_id)`` across the event tables, filtered (time window, action, model, user,
   object id, changed field, keyword) and ordered there, so the database pages over indexed columns.
2. :func:`hydrate` loads the full rows of one page only: one query per event model for the rows and
   their previous snapshots, one per related model for foreign-key labels, one for the users.

Values of fields that look like credentials are replaced with ``[redacted]`` before anything is
rendered or exported (upstream already excludes ``Dojo_User.password`` and webhook headers).
"""
import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta
from decimal import Decimal
from functools import cache
from uuid import UUID

import pghistory.models
from django.apps import apps
from django.db.models import BooleanField, CharField, F, Func, OuterRef, Q, Subquery, Value
from django.urls import NoReverseMatch, reverse
from django.utils import timezone

from dojo.pro.governance.constants import (
    AUDIT_ACTION_LABELS,
    AUDIT_ACTIONS,
    AUDIT_DEFAULT_WINDOW_DAYS,
    AUDIT_SIGN_IN_FIELD,
    AUDIT_SIGN_IN_URL_NAMES,
    AUDIT_SORTS,
    REDACTED,
    SENSITIVE_KEY,
)

NAME_FIELDS = ("title", "name", "username", "host", "location_value")
LABEL_FIELDS = ("name", "title", "username")
# Tracked model -> (URL name of its page). Objects of other models are shown without a link.
OBJECT_URLS = {
    "Finding": "view_finding",
    "Test": "view_test",
    "Engagement": "view_engagement",
    "Product": "view_product",
    "Product_Type": "view_product_type",
    "Dojo_User": "view_user",
    "Finding_Template": "edit_template",
    "Endpoint": "view_endpoint",
    "Finding_Group": "view_finding_group",
    "Notification_Webhooks": "edit_notification_webhook",
}
_EXPLICIT_LABELS = {
    "Dojo_User": "User",
    "Risk_Acceptance": "Risk Acceptance",
    "Finding_Group": "Finding Group",
    "Finding_Template": "Finding Template",
    "Notification_Webhooks": "Notification Webhook",
    "URL": "URL",
}


@dataclass(frozen=True)
class AuditModel:

    """One tracked model and the pghistory event table that records it."""

    key: str
    label: str
    event_model: type
    tracked_model: type
    fields: tuple[str, ...]              # snapshot columns (attnames), pgh_* excluded
    relations: tuple[tuple[str, type], ...]  # (attname, related model) of the snapshot's foreign keys
    name_fields: tuple[str, ...]
    is_link: bool                        # an M2M through row (tags, reviewers): named after what it links

    def has_field(self, name):
        return name in self.fields


def _label_for(model):
    name = model._meta.object_name
    if name == "Product":
        return str(_labels().ASSET_LABEL)
    if name == "Product_Type":
        return str(_labels().ORG_LABEL)
    if name in _EXPLICIT_LABELS:
        return _EXPLICIT_LABELS[name]
    words = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name.replace("_", " "))
    label = " ".join(word if word.isupper() else word.capitalize() for word in words.split())
    return re.sub(r"\bProduct\b", str(_labels().ASSET_LABEL), label)


def _labels():
    from dojo.labels import get_labels  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return get_labels()


@cache
def _registry():
    models = {}
    for event_model in apps.get_models():
        if not issubclass(event_model, pghistory.models.Event) or event_model._meta.proxy:
            continue
        if not any(f.name == "pgh_obj" for f in event_model._meta.concrete_fields):
            continue
        tracked = event_model._meta.get_field("pgh_obj").related_model
        snapshot = [f for f in event_model._meta.concrete_fields if not f.name.startswith("pgh_")]
        concrete = tracked._meta.concrete_model
        models[tracked._meta.object_name.lower()] = AuditModel(
            key=tracked._meta.object_name.lower(),
            label=_label_for(tracked),
            event_model=event_model,
            tracked_model=tracked,
            fields=tuple(f.attname for f in snapshot),
            relations=tuple((f.attname, f.related_model) for f in snapshot if f.is_relation and f.related_model),
            name_fields=tuple(n for n in NAME_FIELDS if any(f.attname == n for f in snapshot)),
            is_link=bool(tracked._meta.proxy and concrete._meta.auto_created),
        )
    return models


def audit_models():
    """Every tracked model, sorted by label: ``{key: AuditModel}``."""
    return dict(sorted(_registry().items(), key=lambda item: item[1].label.lower()))


# ---------------------------------------------------------------------------
# Filters
# ---------------------------------------------------------------------------

@dataclass
class AuditFilters:
    start: datetime
    end: datetime
    actions: tuple[str, ...] = ()        # Pro labels: Create / Update / Delete / Backfill
    models: tuple[str, ...] = ()         # AuditModel keys
    user: str = ""                       # username / name fragment
    object_id: int | None = None
    changed_field: str = ""
    query: str = ""
    sort: str = "timestamp"
    descending: bool = True
    date_from: date | None = None
    date_to: date | None = None

    def as_params(self):
        """The filters as query-string pairs (for export links)."""
        params = [("date_from", self.date_from.isoformat() if self.date_from else ""),
                  ("date_to", self.date_to.isoformat() if self.date_to else "")]
        params += [("action", a) for a in self.actions] + [("model", m) for m in self.models]
        params += [("user", self.user), ("object_id", "" if self.object_id is None else str(self.object_id)),
                   ("field", self.changed_field), ("q", self.query),
                   ("sort", ("-" if self.descending else "") + self.sort)]
        return [(k, v) for k, v in params if v]


def _parse_date(value):
    try:
        return date.fromisoformat((value or "").strip()[:10])
    except ValueError:
        return None


def parse_filters(params, today=None):
    """Turn request.GET into validated :class:`AuditFilters` (unknown values are dropped)."""
    today = today or timezone.localdate()
    tz = timezone.get_current_timezone()
    date_from = _parse_date(params.get("date_from")) or today - timedelta(days=AUDIT_DEFAULT_WINDOW_DAYS)
    date_to = _parse_date(params.get("date_to")) or today
    if date_from > date_to:
        date_from, date_to = date_to, date_from
    registry = _registry()
    sort = (params.get("sort") or "-timestamp").strip()
    descending = sort.startswith("-")
    sort = sort.lstrip("-")
    if sort not in AUDIT_SORTS:
        sort, descending = "timestamp", True
    try:
        object_id = int(params.get("object_id")) if (params.get("object_id") or "").strip() else None
    except ValueError:
        object_id = None
    changed_field = (params.get("field") or "").strip()
    return AuditFilters(
        start=datetime.combine(date_from, time.min, tzinfo=tz),
        end=datetime.combine(date_to + timedelta(days=1), time.min, tzinfo=tz),
        actions=tuple(a for a in dict.fromkeys(params.getlist("action")) if a in AUDIT_ACTIONS),
        models=tuple(m for m in dict.fromkeys(params.getlist("model")) if m in registry),
        user=(params.get("user") or "").strip()[:150],
        object_id=object_id,
        changed_field=changed_field if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", changed_field) else "",
        query=(params.get("q") or "").strip()[:200],
        sort=sort,
        descending=descending,
        date_from=date_from,
        date_to=date_to,
    )


class _IsDistinctFrom(Func):

    """``a IS DISTINCT FROM b`` (null-safe inequality) as a boolean expression."""

    arg_joiner = " IS DISTINCT FROM "
    template = "(%(expressions)s)"
    output_field = BooleanField()


def _matching_user_ids(text):
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return list(Dojo_User.objects.filter(
        Q(username__icontains=text) | Q(first_name__icontains=text) | Q(last_name__icontains=text),
    ).values_list("id", flat=True)[:500])


def _no_context_user():
    """No user in the event's context: no context row, no ``user`` key, or ``user: null`` (anonymous request)."""
    return (Q(pgh_context__isnull=True) | Q(pgh_context__metadata__user__isnull=True)
            | Q(pgh_context__metadata__user=None))


def _sign_in_paths():
    return {reverse(name) for name in AUDIT_SIGN_IN_URL_NAMES}


def _on_sign_in_path():
    """No context row, no ``url`` key or ``url: null`` (a sign-in outside a request), or a sign-in view's path."""
    return (Q(pgh_context__isnull=True) | Q(pgh_context__metadata__url__isnull=True)
            | Q(pgh_context__metadata__url=None) | Q(pgh_context__metadata__url__in=sorted(_sign_in_paths())))


def _is_sign_in(model_key, event, changes, uid, context):
    """
    A ``dojo_user`` update that changes last_login and no other field, made by no one or by the user themself, from
    no request or from a sign-in view (see AUDIT_SIGN_IN_URL_NAMES).
    """
    if model_key != "dojo_user" or event.pgh_label != "update" or uid not in {None, event.pgh_obj_id}:
        return False
    if [name for name, _old, _new in changes] != [AUDIT_SIGN_IN_FIELD]:
        return False
    url = context.get("url")
    return url is None or url in _sign_in_paths()


def _table_queryset(model, filters, user_ids, keyword_user_ids):
    qs = model.event_model.objects.filter(pgh_created_at__gte=filters.start, pgh_created_at__lt=filters.end)
    if filters.actions:
        qs = qs.filter(pgh_label__in=[AUDIT_ACTIONS[a] for a in filters.actions])
    if user_ids is not None:
        by_user = Q(pgh_context__metadata__user__in=user_ids)
        if model.key == "dojo_user" and model.has_field(AUDIT_SIGN_IN_FIELD):
            # Unattributed sign-ins (no context user), by the same rule as _is_sign_in: last_login is the only
            # tracked field that differs from the previous snapshot, and the event came from a sign-in path
            previous = (model.event_model.objects
                        .filter(pgh_obj_id=OuterRef("pgh_obj_id"), pgh_id__lt=OuterRef("pgh_id"))
                        .order_by("-pgh_id"))
            changed = {f"_changed_{name}": _IsDistinctFrom(F(name), Subquery(previous.values(name)[:1]))
                       for name in model.fields if name != "id"}
            qs = qs.annotate(**changed)
            only_last_login = Q(**{f"_changed_{AUDIT_SIGN_IN_FIELD}": True}) & Q(
                **{key: False for key in changed if key != f"_changed_{AUDIT_SIGN_IN_FIELD}"})
            by_user |= (Q(pgh_obj_id__in=user_ids, pgh_label="update") & only_last_login & _no_context_user()
                        & _on_sign_in_path())
        qs = qs.filter(by_user)
    if filters.object_id is not None:
        qs = qs.filter(pgh_obj_id=filters.object_id)
    if filters.changed_field:
        name = filters.changed_field
        if not model.has_field(name):
            return None
        previous = (model.event_model.objects
                    .filter(pgh_obj_id=OuterRef("pgh_obj_id"), pgh_id__lt=OuterRef("pgh_id"))
                    .order_by("-pgh_id").values(name)[:1])
        qs = qs.annotate(_changed=_IsDistinctFrom(F(name), Subquery(previous))).filter(
            Q(pgh_label="insert", **{f"{name}__isnull": False}) | Q(pgh_label="update", _changed=True))
    if filters.query and filters.query.lower() not in f"{model.label} {model.key}".lower():
        text = filters.query
        keyword = (Q(pgh_context__metadata__url__icontains=text) | Q(pgh_context__metadata__remote_addr__startswith=text)
                   | Q(pgh_context__metadata__scan_type__icontains=text))
        for name in model.name_fields:
            keyword |= Q(**{f"{name}__icontains": text})
        if text.isdigit():
            keyword |= Q(pgh_obj_id=int(text))
        if keyword_user_ids:
            keyword |= Q(pgh_context__metadata__user__in=keyword_user_ids)
        qs = qs.filter(keyword)
    return (qs.annotate(model_key=Value(model.key, output_field=CharField()))
            .values("model_key", "pgh_id", "pgh_created_at", "pgh_label", "pgh_obj_id"))


def event_keys(filters):
    """
    The filtered, ordered event keys as one ``UNION ALL`` queryset (count() and slicing work), or None
    when no event table can match. Rows: ``{model_key, pgh_id, pgh_created_at, pgh_label, pgh_obj_id}``.
    """
    registry = _registry()
    keys = filters.models or tuple(registry)
    user_ids = _matching_user_ids(filters.user) if filters.user else None
    keyword_user_ids = _matching_user_ids(filters.query) if filters.query else []
    tables = [qs for qs in (_table_queryset(registry[k], filters, user_ids, keyword_user_ids) for k in keys) if qs is not None]
    if not tables:
        return None
    ordering = AUDIT_SORTS[filters.sort]
    prefix = "-" if filters.descending else ""
    union = tables[0].union(*tables[1:], all=True) if len(tables) > 1 else tables[0]
    return union.order_by(f"{prefix}{ordering}", f"{prefix}pgh_id", "model_key")


# ---------------------------------------------------------------------------
# Hydration (one page)
# ---------------------------------------------------------------------------

@dataclass
class AuditRow:
    model_key: str
    pgh_id: int
    timestamp: datetime
    action: str
    model_label: str
    object_id: int | None
    object_name: str = ""
    object_url: str | None = None
    history_url: str | None = None
    user_id: int | None = None
    user_display: str = ""
    user_url: str | None = None
    sign_in: bool = False                            # attributed to the user who signed in (no context user)
    user_deleted: bool = False                       # named from the user's last audit snapshot
    changes: list = field(default_factory=list)     # [(field, old, new)]
    has_previous: bool = True
    data: dict = field(default_factory=dict)
    context: dict = field(default_factory=dict)
    url: str = ""
    remote_addr: str = ""
    context_id: str = ""

    @property
    def slug(self):
        return f"{self.model_key}:{self.pgh_id}"

    @property
    def data_json(self):
        return json.dumps(self.data, indent=2, sort_keys=True)

    @property
    def context_json(self):
        return json.dumps(self.context, indent=2, sort_keys=True)


def _jsonable(value):
    if isinstance(value, datetime | date | time):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, bytes | memoryview):
        return "<binary>"
    return value


def _is_blank(value):
    return value is None or (isinstance(value, str) and not value)


def redact(mapping):
    """Copy of ``mapping`` with credential-like keys masked (recursively)."""
    if isinstance(mapping, dict):
        return {k: (REDACTED if SENSITIVE_KEY.search(str(k)) and not _is_blank(v) else redact(v)) for k, v in mapping.items()}
    if isinstance(mapping, list):
        return [redact(v) for v in mapping]
    return mapping


def display_value(value):
    """How a changed value reads in the Changes column (Pro: ``None``, ``true``, raw text)."""
    if value is None:
        return "None"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dict | list):
        return json.dumps(value, sort_keys=True)
    return str(value)


def _changes(label, data, previous):
    if label == "insert":
        return [(k, None, v) for k, v in data.items() if v not in (None, "", [], {})]
    if label == "update" and previous is not None:
        return [(k, previous.get(k), v) for k, v in data.items() if previous.get(k) != v]
    return []


def _snapshot(model, event):
    return {name: _jsonable(getattr(event, name)) for name in model.fields}


def _redact_changes(changes):
    return [(name, REDACTED, REDACTED) if SENSITIVE_KEY.search(name) else (name, old, new) for name, old, new in changes]


def _reverse(url_name, pk):
    try:
        return reverse(url_name, args=[pk])
    except NoReverseMatch:
        return None


def _related_labels(wanted):
    """``{related_model: {pk: label}}`` for the (model, pk) pairs wanted; one query per model."""
    labels = {}
    for related, pks in wanted.items():
        label_field = next((n for n in LABEL_FIELDS if any(f.attname == n for f in related._meta.concrete_fields)), None)
        ids = {pk for pk in pks if isinstance(pk, int)}
        if not label_field or not ids:
            continue
        rows = related._base_manager.filter(pk__in=ids).order_by().values_list("pk", label_field)
        labels[related] = {pk: str(name) for pk, name in rows}
    return labels


def hydrate(keys):
    """
    Full :class:`AuditRow` objects for ``keys`` (dicts with ``model_key`` and ``pgh_id``), in order.

    Query budget: 2 per event model on the page + 1 per related model labelled + 1 per linked model
    (existence) + 1 for the users, + 1 more only when a page references a deleted user; independent of
    the page size.
    """
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, avoids circular dependency

    registry = _registry()
    by_model = {}
    for key in keys:
        if key["model_key"] in registry:
            by_model.setdefault(key["model_key"], []).append(int(key["pgh_id"]))

    rows = {}
    wanted_labels = {}
    wanted_links = {}
    user_ids = set()
    for model_key, ids in by_model.items():
        model = registry[model_key]
        event_model = model.event_model
        previous = (event_model.objects.filter(pgh_obj_id=OuterRef("pgh_obj_id"), pgh_id__lt=OuterRef("pgh_id"))
                    .order_by("-pgh_id").values("pgh_id")[:1])
        events = list(event_model.objects.filter(pgh_id__in=ids).select_related("pgh_context")
                      .annotate(previous_pgh_id=Subquery(previous)))
        previous_ids = [e.previous_pgh_id for e in events if e.pgh_label == "update" and e.previous_pgh_id]
        previous_rows = event_model.objects.in_bulk(previous_ids) if previous_ids else {}
        relations = dict(model.relations)
        for event in events:
            raw = _snapshot(model, event)
            data = redact(raw)
            prior = previous_rows.get(event.previous_pgh_id)
            context = redact(dict(event.pgh_context.metadata)) if event.pgh_context_id and event.pgh_context else {}
            uid = context.get("user")
            uid = uid if isinstance(uid, int) else None
            changes = _redact_changes(_changes(event.pgh_label, raw, _snapshot(model, prior) if prior else None))
            # pghistory attributes a /login sign-in to the user once django.contrib.auth.login sets request.user
            sign_in = _is_sign_in(model_key, event, changes, uid, context)
            if sign_in:
                uid = event.pgh_obj_id
            if uid:
                user_ids.add(uid)
            row = AuditRow(
                model_key=model_key,
                pgh_id=event.pgh_id,
                timestamp=event.pgh_created_at,
                action=AUDIT_ACTION_LABELS.get(event.pgh_label, event.pgh_label.replace("_", " ").title()),
                model_label=model.label,
                object_id=event.pgh_obj_id,
                changes=changes,
                has_previous=event.pgh_label != "update" or prior is not None,
                data=data,
                context=context,
                url=str(context.get("url") or ""),
                remote_addr=str(context.get("remote_addr") or ""),
                context_id=str(event.pgh_context_id or ""),
                user_id=uid,
                sign_in=sign_in,
            )
            for name, old, new in row.changes:
                if name in relations:
                    wanted_labels.setdefault(relations[name], set()).update(v for v in (old, new) if v is not None)
            if model.is_link:
                for name, related in model.relations:
                    if data.get(name) is not None:
                        wanted_labels.setdefault(related, set()).add(data[name])
            else:
                url_name = OBJECT_URLS.get(model.tracked_model._meta.object_name)
                if url_name and event.pgh_label != "delete" and row.object_id is not None:
                    wanted_links.setdefault(model.tracked_model._meta.concrete_model, set()).add(row.object_id)
            rows[model_key, event.pgh_id] = row

    labels = _related_labels(wanted_labels)
    existing = {m: set(m._base_manager.filter(pk__in=pks).order_by().values_list("pk", flat=True))
                for m, pks in wanted_links.items()}
    users = {u["id"]: u for u in Dojo_User.objects.filter(id__in=user_ids).values("id", "username", "first_name", "last_name")} if user_ids else {}
    deleted_users = _deleted_users(user_ids - users.keys())

    for (model_key, _pgh_id), row in rows.items():
        model = registry[model_key]
        relations = dict(model.relations)
        row.changes = [
            (name, _labelled(labels, relations.get(name), old), _labelled(labels, relations.get(name), new))
            for name, old, new in row.changes
        ]
        row.object_name = _object_name(model, row, labels)
        concrete = model.tracked_model._meta.concrete_model
        if row.object_id in existing.get(concrete, ()):
            row.object_url = _reverse(OBJECT_URLS[model.tracked_model._meta.object_name], row.object_id)
        if model.is_link:
            row.object_url = _link_parent_url(model, row)
        user = users.get(row.user_id)
        if user:
            row.user_display = _user_display(user)
            row.user_url = _reverse("view_user", user["id"])
        elif row.user_id in deleted_users:
            row.user_display = _user_display(deleted_users[row.user_id])
            row.user_deleted = True
        elif row.user_id:
            row.user_display = f"#{row.user_id}"
    return [rows[k["model_key"], int(k["pgh_id"])] for k in keys if (k["model_key"], int(k["pgh_id"])) in rows]


def _user_display(user):
    full = f"{user['first_name'] or ''} {user['last_name'] or ''}".strip()
    return f"{full} ({user['username']})" if full else str(user["username"])


def _deleted_users(missing):
    """``{id: {username, first_name, last_name}}`` from the newest audit snapshot of each deleted user; one query."""
    model = _registry().get("dojo_user")
    if not missing or model is None:
        return {}
    rows = (model.event_model.objects.filter(pgh_obj_id__in=missing).order_by("pgh_obj_id", "-pgh_id")
            .distinct("pgh_obj_id").values("pgh_obj_id", "username", "first_name", "last_name"))
    return {r["pgh_obj_id"]: r for r in rows}


def _labelled(labels, related, value):
    if related is None or value is None or value == REDACTED:
        return display_value(value)
    name = labels.get(related, {}).get(value)
    return f"{value} ({name})" if name else display_value(value)


def _object_name(model, row, labels):
    data = row.data
    if model.key == "dojo_user":
        full = f"{data.get('first_name') or ''} {data.get('last_name') or ''}".strip()
        return full or str(data.get("username") or f"User#{row.object_id}")
    if model.is_link:
        parts = []
        for name, related in model.relations:
            value = data.get(name)
            if value is None:
                continue
            label = labels.get(related, {}).get(value)
            if name.startswith("tagulous_"):
                parts.append(f"Tag: {label or value}")
            elif related._meta.object_name == "Dojo_User":
                parts.append(f"Reviewer: {label or value}")
        if parts:
            return ", ".join(parts)
    for name in model.name_fields:
        if data.get(name):
            return str(data[name])
    return f"{model.tracked_model._meta.object_name}#{row.object_id}"


def _link_parent_url(model, row):
    for name, related in model.relations:
        url_name = OBJECT_URLS.get(related._meta.object_name)
        if url_name and not name.startswith("tagulous_") and related._meta.object_name != "Dojo_User" and row.data.get(name):
            return _reverse(url_name, row.data[name])
    return None


def history_url(row):
    """Upstream's per-object history page for the row's object, when the object still exists."""
    if not row.object_url:
        return None
    from django.contrib.contenttypes.models import ContentType  # noqa: PLC0415 -- lazy import

    model = _registry()[row.model_key]
    if model.is_link:
        return None
    ct = ContentType.objects.get_for_model(model.tracked_model._meta.concrete_model)
    try:
        return reverse("action_history", args=[ct.id, row.object_id])
    except NoReverseMatch:
        return None


def get_event(model_key, pgh_id):
    """One hydrated row, or None."""
    if model_key not in _registry():
        return None
    rows = hydrate([{"model_key": model_key, "pgh_id": pgh_id}])
    return rows[0] if rows else None


def model_names():
    """Pro's ``audit_log/model_names`` contract: the lowercase tracked model names."""
    return sorted(_registry())
