"""
Unowned Content and group ownership (RBAC R5a; PRO-FEATURE-MAP.md P4 4.3; build plan §5 R5; Pro docs "Deleting a
Group that owns content"): Pro content whose owner is gone, listed on a superuser page and transferred to a group or
to the instance. Everything here is inert while RBAC mode is off: nothing is listed or transferred, and the stored
ownership is ignored, so every kind keeps its own rules exactly as before.

The kinds (``KINDS``) are this fork's content with an owner that matters, the user the content acts as or that alone
manages it:

- Rules (``Rule.owner``: a rule runs as its owner, and saving makes the saver its owner) and Webhook Receivers
  (``WebhookReceiver.owner``: a receiver is its owner's, and only rules of that owner may listen to it);
- Report Templates, Report Blocks and Report Themes (``created_by``; managed by the holders of their configuration
  permissions, so ownership here only narrows who may change them);
- Report Schedules (``ReportSchedule.created_by``: a schedule runs as, and is managed by, its owner).

Content with no owner that matters is not listed: dashboards, page layouts and saved table views are deleted with their
owner (CASCADE) and page layouts and table views already move to a group with Transfer (R4); sidebar presets only hide
navigation (a personal one whose owner is gone is used by nobody, a shared one is managed by the share permission);
``created_by`` on connectors, policies, plans, threat models and the other Pro records names who made them (and, for a
connector, the fallback actor of its scheduled operations), not who manages them.

Unowned: no ``ContentOwner`` row and the owner field empty (the user was deleted, or none was ever set) or the owner
disabled; or a row whose group was deleted. A transfer writes the row (pghistory records who and when):

- to a group: from then on only superusers and the group's Owners and Maintainers (Group_Edit on the group) manage it,
  on top of the kind's own permission; a schedule or receiver is shown to them, and no longer to its former owner;
- to the instance: the kind's own permission decides, with no personal owner; a schedule or receiver is shown to
  superusers only.

A rule or schedule cannot run as a group (this fork has no group automation identity, a Pro deviation): it keeps
running as a user, and a transfer turns it off. Saving it makes the saver the user it runs as, as saving a rule always
has. Deleting a group turns its rules, schedules and receivers off and lists them here again. A row outlives the
content it names (database ids are never reused), and is ignored.
"""
from dataclasses import dataclass

import pghistory
from django.apps import apps
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Case, CharField, OuterRef, Q, Subquery, Value, When
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from dojo.authorization.roles_permissions import Permissions
from dojo.pro.rbac import mode


@dataclass(frozen=True)
class ContentKind:
    key: str
    label: str
    app_label: str
    model_name: str
    owner_field: str
    enabled_field: str | None = None
    # Shown to its owner only (superusers see all): after a transfer, to the managing group's Owners and Maintainers
    personal: bool = False

    @property
    def model(self):
        return apps.get_model(self.app_label, self.model_name)


KINDS = {kind.key: kind for kind in (
    ContentKind("rule", _("Rules"), "pro_rules", "Rule", "owner", "enabled"),
    ContentKind("template", _("Report Templates"), "pro_reporting", "ReportTemplate", "created_by"),
    ContentKind("block", _("Report Blocks"), "pro_reporting", "ReportBlock", "created_by"),
    ContentKind("theme", _("Report Themes"), "pro_reporting", "ReportTheme", "created_by"),
    ContentKind("schedule", _("Report Schedules"), "pro_reporting", "ReportSchedule", "created_by", "enabled",
                personal=True),
    ContentKind("receiver", _("Webhook Receivers"), "pro_rules", "WebhookReceiver", "owner", "enabled",
                personal=True),
)}

NO_OWNER, OWNER_DISABLED, GROUP_DELETED = "no_owner", "owner_disabled", "group_deleted"
REASONS = {
    NO_OWNER: _("Owner deleted, or never set"),
    OWNER_DISABLED: _("Owner disabled"),
    GROUP_DELETED: _("Owning group deleted"),
}
MAX_TRANSFER = 500


class TransferError(Exception):
    pass


def available() -> bool:
    return mode.enabled()


def _owner_model():
    return apps.get_model("pro_rbac", "ContentOwner")


def kind_for(obj) -> ContentKind | None:
    for kind in KINDS.values():
        if kind.app_label == obj._meta.app_label and kind.model_name == obj._meta.object_name:
            return kind
    return None


def unowned(key):
    """The ``key`` content that is unowned, each annotated with ``unowned_reason`` (``REASONS``); none while off."""
    kind = KINDS[key]
    model = kind.model
    if not available():
        return model.objects.none()
    rows = _owner_model().objects.filter(kind=key, object_id=OuterRef("pk"))
    owner = kind.owner_field
    no_row = Q(co_type__isnull=True)
    reason = Case(
        When(Q(co_type=_owner_model().GROUP, co_group__isnull=True), then=Value(GROUP_DELETED)),
        When(no_row & Q(**{f"{owner}__isnull": True}), then=Value(NO_OWNER)),
        When(no_row & Q(**{f"{owner}__is_active": False}), then=Value(OWNER_DISABLED)),
        default=Value(""), output_field=CharField())
    return (model.objects.annotate(co_type=Subquery(rows.values("owner_type")[:1]),
                                   co_group=Subquery(rows.values("group_id")[:1]))
            .annotate(unowned_reason=reason).exclude(unowned_reason=""))


def unowned_counts():
    return {key: unowned(key).count() for key in KINDS}


def _row(key, obj):
    if not available() or obj is None or obj.pk is None:
        return None
    return _owner_model().objects.filter(kind=key, object_id=obj.pk).first()


def is_transferred(key, obj) -> bool:
    """Whether a group or the instance, not a person, owns ``obj`` (while RBAC mode is on)."""
    return _row(key, obj) is not None


def editable_group_ids(user):
    """Groups whose content ``user`` may manage (Group_Edit: Owners, Maintainers): None for every group."""
    if getattr(user, "is_superuser", False):
        return None
    from dojo.pro.rbac.resolver import effective_access  # noqa: PLC0415 -- lazy import, app registry

    access = effective_access(user)
    if access is None:
        return frozenset()
    if access.global_grants(Permissions.Group_Edit):
        return None
    return frozenset(gid for gid in access.group_roles if access.on_group(gid, Permissions.Group_Edit))


def may_manage(user, key, obj) -> bool:
    """
    Whether ownership lets ``user`` change ``obj`` (the kind's own permission is checked as well, by its caller): always
    while RBAC mode is off or for content a person owns; group content to the group's Owners and Maintainers and
    superusers; unowned group content to superusers; instance content to anyone the kind's permission lets.
    """
    row = _row(key, obj)
    if row is None or row.owner_type == row.INSTANCE:
        return True
    if getattr(user, "is_superuser", False):
        return True
    if row.group_id is None:
        return False
    ids = editable_group_ids(user)
    return ids is None or row.group_id in ids


def check_manage(user, key, obj):
    if not may_manage(user, key, obj):
        raise PermissionDenied


def visible_q(key, user) -> Q:
    """
    Rows of a ``personal`` kind ``user`` (not a superuser) sees: their own, unless transferred; with RBAC mode on, also
    group content of groups whose content they manage.
    """
    kind = KINDS[key]
    own = Q(**{kind.owner_field: user})
    if not available():
        return own
    rows = _owner_model().objects.filter(kind=key)
    own &= ~Q(pk__in=rows.values("object_id"))
    ids = editable_group_ids(user)
    managed = rows.filter(owner_type=_owner_model().GROUP, group__isnull=False)
    if ids is not None:
        managed = managed.filter(group_id__in=list(ids))
    return own | Q(pk__in=managed.values("object_id"))


def transfer(actor, key, object_ids, *, group=None):
    """
    Transfer the unowned ``key`` content ``object_ids`` to ``group``, or to the instance when ``group`` is None.
    Superusers only; only content that is unowned now is moved (anything else is skipped and counted). A rule,
    schedule or receiver is turned off. Returns the number moved.
    """
    if not available():
        msg = _("Unowned Content needs RBAC mode.")
        raise TransferError(msg)
    if actor is None or not actor.is_active or not actor.is_superuser:
        raise PermissionDenied
    kind = KINDS.get(key)
    if kind is None:
        msg = _("Unknown kind of content.")
        raise TransferError(msg)
    ids = sorted({int(i) for i in object_ids})
    if not ids or len(ids) > MAX_TRANSFER:
        msg = _("Choose between 1 and %(max)d items.") % {"max": MAX_TRANSFER}
        raise TransferError(msg)
    owner_model = _owner_model()
    with transaction.atomic(), pghistory.context(user=actor.pk, rbac_action="transfer_content", kind=key):
        moving = list(unowned(key).select_for_update(of=("self",)).filter(pk__in=ids).values_list("pk", flat=True))
        now = timezone.now()
        for object_id in moving:
            owner_model.objects.update_or_create(kind=key, object_id=object_id, defaults={
                "owner_type": owner_model.GROUP if group is not None else owner_model.INSTANCE,
                "group": group, "transferred_by": actor, "transferred_at": now})
        if kind.enabled_field and moving:
            _turn_off(kind, moving)
    return len(moving)


def _turn_off(kind, object_ids):
    updates = {kind.enabled_field: False}
    if kind.key == "rule":
        updates["next_run_at"] = None
    elif kind.key == "schedule":
        updates["next_run"] = None
    kind.model.objects.filter(pk__in=object_ids).update(**updates)


def turn_off_group_content(sender, instance, **kwargs):
    """pre_delete on a group (connected with RBAC on): its rules, schedules and receivers stop; they become unowned."""
    rows = _owner_model().objects.filter(group_id=instance.pk, owner_type=_owner_model().GROUP)
    for kind in KINDS.values():
        if kind.enabled_field:
            ids = list(rows.filter(kind=kind.key).values_list("object_id", flat=True))
            if ids:
                _turn_off(kind, ids)
