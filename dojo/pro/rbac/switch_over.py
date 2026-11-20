"""
Switch-over to roles and back (build plan §3.2-3.4), run by ``manage.py pro_rbac_switch_over`` / ``pro_rbac_switch_back``
and never from ``ready()``.

``switch_over`` makes ``authorized_users`` (and the staff flag) the source of the memberships, in one transaction:

1. snapshot every row of the seven adopted grant tables into ``LegacyRbacSnapshot`` (one row per table);
2. delete ``Product_Member`` / ``Product_Type_Member`` rows that ``authorized_users`` does not back: they are stale
   since upstream 0268 and would grant access OSS revoked; of several backed rows for one pair, keep the oldest;
3. cap every kept row at Reader, so a pre-0268 Owner does not silently regain delete;
4. delete every ``Product_Group``, ``Product_Type_Group`` and ``Global_Role`` row (0268 flattened them into
   ``authorized_users`` and the user flags); groups and group members stay, they grant nothing on their own;
5. create a Reader membership for each ``authorized_users`` entry with no membership, in batches of 1000;
6. give each staff user who is not a superuser the global Maintainer role;
7. write ``RbacState``.

It runs with the mirror suspended, and leaves ``authorized_users`` exactly equal to the memberships. The transaction
holds ``RbacState`` id 1 (inserted first, or locked with ``select_for_update``), so of two concurrent runs the second
waits and then finds the switch-over done. A run after it is done changes nothing: steps 2-6 would undo changes made
since (raised roles, new group grants), so they run only on the first switch-over. ``dry_run`` computes the same counts
and writes nothing.

``switch_back`` re-derives ``authorized_users`` from the memberships (a no-op when the mirror kept up), optionally
applies upstream 0268's global role -> flag mapping, and deletes ``RbacState``.
"""
import logging

from django.db import IntegrityError, transaction
from django.db.models import Exists, OuterRef, Q
from django.utils import timezone

from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.rbac import mirror, owner_guard, tiers
from dojo.pro.rbac.models import (
    Dojo_Group,
    Dojo_Group_Member,
    Global_Role,
    LegacyRbacSnapshot,
    Product_Group,
    Product_Member,
    Product_Type_Group,
    Product_Type_Member,
    RbacState,
    Role,
)

logger = logging.getLogger(__name__)

BATCH_SIZE = 1000
SNAPSHOT_MODELS = (Product_Member, Product_Type_Member, Product_Group, Product_Type_Group, Global_Role, Dojo_Group,
                   Dojo_Group_Member)
# (key used in the counts, member model, model owning authorized_users, parent field, group model)
_KINDS = (
    ("product", Product_Member, Product, "product", Product_Group),
    ("product_type", Product_Type_Member, Product_Type, "product_type", Product_Type_Group),
)


def _through(owner):
    return owner.authorized_users.through


def _backed(owner, field):
    """A member row whose (object, user) pair is in ``authorized_users``."""
    return Exists(_through(owner).objects.filter(**{f"{field}_id": OuterRef(f"{field}_id"),
                                                    "dojo_user_id": OuterRef("user_id")}))


def _has_older_twin(member_model, field):
    return Exists(member_model.objects.filter(**{f"{field}_id": OuterRef(f"{field}_id"), "user_id": OuterRef("user_id"),
                                                 "id__lt": OuterRef("id")}))


def _unmembered(member_model, owner, field):
    """``authorized_users`` entries (through rows) that no member row names."""
    return _through(owner).objects.exclude(Exists(member_model.objects.filter(
        **{f"{field}_id": OuterRef(f"{field}_id"), "user_id": OuterRef("dojo_user_id")})))


def _staff_to_convert():
    return Dojo_User.objects.filter(is_staff=True, is_superuser=False)


def _lock_or_claim(by):
    """(state, claimed): the locked RbacState row, and whether this run inserted it (so it is the first switch-over)."""
    state = RbacState.objects.select_for_update().filter(pk=RbacState.SINGLETON_ID).first()
    if state is not None:
        return state, False
    try:
        with transaction.atomic():
            # A concurrent run that inserted the row first makes this insert wait for its commit, then fail.
            return RbacState.objects.create(pk=RbacState.SINGLETON_ID, switched_over_at=timezone.now(),
                                            switched_over_by=by), True
    except IntegrityError:
        return RbacState.objects.select_for_update().get(pk=RbacState.SINGLETON_ID), False


def switch_over(*, by="", dry_run=False):
    """
    Run the switch-over, or with ``dry_run`` only count what it would do. Returns ``{"already": state or None,
    "counts": {...}}``; ``already`` is the existing ``RbacState`` when the switch-over had run before.
    """
    with transaction.atomic(), mirror.suspended(), owner_guard.bypassed():
        if dry_run:
            state = RbacState.objects.filter(pk=RbacState.SINGLETON_ID).first()
            if state is not None:
                return {"already": state, "counts": {}}
        else:
            state, claimed = _lock_or_claim(by)
            if not claimed:
                return {"already": state, "counts": {}}
        counts = _run(dry_run=dry_run)
        if not dry_run:
            state.counts = counts
            state.save(update_fields=["counts"])
            logger.info("pro_rbac: switch-over done by %s: %s", by or "-", counts)
        return {"already": None, "counts": counts}


def _run(*, dry_run):
    counts = {}
    reader = Role.objects.get(name="Reader")
    maintainer = Role.objects.get(name="Maintainer")

    # 1. Snapshot.
    for model in SNAPSHOT_MODELS:
        rows = list(model.objects.order_by("pk").values())
        counts[f"snapshot_{model._meta.db_table}"] = len(rows)
        if not dry_run:
            LegacyRbacSnapshot.objects.create(table=model._meta.db_table, rows=rows)

    for key, member_model, owner, field, group_model in _KINDS:
        # 2. Prune rows authorized_users does not back, and duplicates of a backed pair.
        unbacked = member_model.objects.exclude(_backed(owner, field))
        duplicates = member_model.objects.filter(_backed(owner, field)).filter(_has_older_twin(member_model, field))
        counts[f"{key}_members_pruned"] = unbacked.count()
        counts[f"{key}_members_duplicates_removed"] = duplicates.count()
        kept = member_model.objects.filter(_backed(owner, field)).exclude(_has_older_twin(member_model, field))
        # 3. Cap the kept rows at Reader.
        above_reader = kept.exclude(role=reader)
        counts[f"{key}_members_capped_at_reader"] = above_reader.count()
        # 5. Reader memberships for the entries no row names. Steps 2-4 do not change this set: a pruned row named no
        # entry, and a removed duplicate leaves its older twin naming the same one.
        missing = _unmembered(member_model, owner, field)
        counts[f"{key}_reader_members_created"] = missing.count()
        # 4. Group grants.
        counts[f"{key}_groups_deleted"] = group_model.objects.count()
        if dry_run:
            continue
        unbacked.delete()
        duplicates.delete()
        above_reader.update(role=reader)
        group_model.objects.all().delete()
        pairs = missing.values_list(f"{field}_id", "dojo_user_id").iterator(chunk_size=BATCH_SIZE)
        member_model.objects.bulk_create(
            (member_model(**{f"{field}_id": parent_id, "user_id": user_id, "role": reader})
             for parent_id, user_id in pairs),
            batch_size=BATCH_SIZE,
        )

    # 4. Global roles; 6. staff -> global Maintainer (every global role is gone by then).
    counts["global_roles_deleted"] = Global_Role.objects.count()
    staff = list(_staff_to_convert().values_list("id", flat=True))
    counts["staff_to_global_maintainer"] = len(staff)
    if not dry_run:
        Global_Role.objects.all().delete()
        Global_Role.objects.bulk_create([Global_Role(user_id=user_id, role=maintainer) for user_id in staff],
                                        batch_size=BATCH_SIZE)
    return counts


# --- Switch back ---

# Upstream 0268's mapping of global roles onto the user flags (only ever raises a flag), by global tier
# (tiers.py): Owner tier (the built-in Owner only) -> superuser; Maintainer, Writer and API_Importer tier -> staff. A
# custom role ranks as the highest built-in it fully covers, never Owner.


def _wanted_pairs(member_model, field, group_model):
    pairs = set(member_model.objects.values_list(f"{field}_id", "user_id"))
    members = {}
    for group_id, user_id in Dojo_Group_Member.objects.values_list("group_id", "user_id"):
        members.setdefault(group_id, set()).add(user_id)
    for parent_id, group_id in group_model.objects.values_list(f"{field}_id", "group_id"):
        pairs |= {(parent_id, user_id) for user_id in members.get(group_id, ())}
    return pairs


def _global_role_holders(role_filter):
    holders = set(Global_Role.objects.filter(role_filter, user__isnull=False).values_list("user_id", flat=True))
    groups = Global_Role.objects.filter(role_filter, group__isnull=False).values("group_id")
    holders |= set(Dojo_Group_Member.objects.filter(group_id__in=groups).values_list("user_id", flat=True))
    return holders


def switch_back(*, apply_global_roles=False):
    """
    Re-derive ``authorized_users`` from the memberships, optionally apply global roles to the user flags, and delete
    ``RbacState``. Returns the counts.
    """
    counts = {}
    # The through rows are written in bulk (no m2m_changed), so the mirror's guard is not involved.
    with transaction.atomic():
        RbacState.objects.select_for_update().filter(pk=RbacState.SINGLETON_ID).first()
        for key, member_model, owner, field, group_model in _KINDS:
            through = _through(owner)
            wanted = _wanted_pairs(member_model, field, group_model)
            current = {(parent_id, user_id): row_id for row_id, parent_id, user_id
                       in through.objects.values_list("id", f"{field}_id", "dojo_user_id")}
            stale = [row_id for pair, row_id in current.items() if pair not in wanted]
            for start in range(0, len(stale), BATCH_SIZE):
                through.objects.filter(id__in=stale[start:start + BATCH_SIZE]).delete()
            through.objects.bulk_create(
                [through(**{f"{field}_id": parent_id, "dojo_user_id": user_id})
                 for parent_id, user_id in sorted(wanted - current.keys())],
                batch_size=BATCH_SIZE,
            )
            counts[f"{key}_authorized_users_added"] = len(wanted - current.keys())
            counts[f"{key}_authorized_users_removed"] = len(stale)
            # Under OSS any listed user may edit: these members gain write access when RBAC is unset.
            counts[f"{key}_read_only_members"] = (
                member_model.objects.filter(role__name__in=("Reader", "API_Importer")).count()
                + group_model.objects.filter(role__name__in=("Reader", "API_Importer")).count())
        if apply_global_roles:
            owners = _global_role_holders(Q(role_id__in=tiers.roles_in_tiers({tiers.OWNER})))
            staff = _global_role_holders(Q(role_id__in=tiers.roles_in_tiers(tiers.STAFF_TIERS))) - owners
            counts["users_made_superuser"] = Dojo_User.objects.filter(id__in=owners, is_superuser=False).update(
                is_superuser=True)
            counts["users_made_staff"] = Dojo_User.objects.filter(id__in=staff, is_staff=False).update(is_staff=True)
        counts["rbac_state_cleared"] = RbacState.objects.all().delete()[0]
    logger.info("pro_rbac: switch-back done: %s", counts)
    return counts
