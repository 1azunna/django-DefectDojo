"""
Changes to the asset hierarchy. Every change goes through here: the hierarchy page, the OSS asset form, and (from
later phases) the API, change plans, connectors and suggestions.

Rules (checked in the application, D5; the database enforces only "one parent per asset" and "no self link"):

* a new link of any type joins two assets of the same Organization;
* no loops, per link type;
* only ``parent`` links are made by people (``set_parent``); the other types come from connectors and
  suggestions through ``add_link``.

Serialisation: a change locks its Organization row(s) with SELECT ... FOR UPDATE, in ascending id order, before it
reads the links it checks, so two concurrent changes in one Organization run one after the other and cannot together
build a loop or a second parent.

Permissions (D2): Product_Edit on every asset involved (the asset, its old parent, its new parent, children that
move), and for an Organization move also Product_Type_Add_Product on the destination. ``user=None`` is a system
caller (a connector) and skips them.
"""
from __future__ import annotations

import logging
from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar

from django.db import IntegrityError, transaction
from django.db.models import Q
from django.urls import reverse
from django.utils.translation import gettext as _

from dojo.models import Product, Product_Type
from dojo.notifications.helper import create_notification
from dojo.pro.hierarchy import queries
from dojo.pro.hierarchy.models import AssetLink, Origin, Relationship

logger = logging.getLogger(__name__)

# Set while services move a subtree to another Organization: the Product post_save receiver must not treat each
# moved descendant's save as an Organization change of its own.
_carrying: ContextVar[bool] = ContextVar("pro_hierarchy_carrying", default=False)


class HierarchyError(Exception):

    """A change the rules refuse (HTTP 400). ``detail`` is shown to the user."""

    status = 400

    def __init__(self, detail, code="invalid", product=None):
        super().__init__(detail)
        self.detail = detail
        self.code = code
        self.product = product


class HierarchyTransactionRequiredError(HierarchyError):

    """An Organization move of an existing asset attempted outside a database transaction."""

    def __init__(self, product=None):
        super().__init__(_("Moving an asset to another organization must run in a database transaction, so that its "
                           "hierarchy is checked and updated under a lock; nothing was saved."),
                         "transaction_required", product)


class HierarchyPermissionError(HierarchyError):
    status = 403

    def __init__(self, detail=None, product=None):
        super().__init__(detail or _("No permission to edit this asset."), "permission_denied", product)


def cross_organization_message(relationship):
    return _("Relationship '%(relationship)s' cannot cross organizations: both assets must belong to the same "
             "organization") % {"relationship": relationship}


def cycle_message(relationship):
    return _("Relationship '%(relationship)s' would create a cycle: an asset cannot be linked below one of its own "
             "descendants") % {"relationship": relationship}


# --------------------------------------------------------------------------------------------------
# Building blocks
# --------------------------------------------------------------------------------------------------

def lock_organizations(organization_ids):
    """SELECT ... FOR UPDATE on the Organization rows, in ascending id order (the serialisation point)."""
    ids = sorted({i for i in organization_ids if i is not None})
    return list(Product_Type.objects.select_for_update().filter(id__in=ids).order_by("id")
                .values_list("id", flat=True))


def require_edit(user, product_ids):
    """Product_Edit on every asset in ``product_ids``, else HierarchyPermissionError naming the first one missing."""
    if user is None:
        return
    wanted = {i for i in product_ids if i is not None}
    missing = sorted(wanted - queries.editable_ids(user, wanted))
    if missing:
        raise HierarchyPermissionError(product=missing[0])


def _organizations_of(*product_ids):
    return dict(Product.objects.filter(id__in=[i for i in product_ids if i is not None])
                .values_list("id", "prod_type_id"))


def _lock_for(*product_ids):
    """Lock the Organizations of ``product_ids``; read again under the lock in case one moved in between."""
    locked: set[int] = set()
    while True:
        orgs = _organizations_of(*product_ids)
        wanted = set(orgs.values())
        newly = set(lock_organizations(wanted - locked)) if not wanted <= locked else set()
        if not newly:
            return orgs
        locked |= newly


def _would_loop(source_id, target_id, relationship) -> bool:
    """True when ``target`` already reaches ``source`` over ``relationship`` links (every link, visible or not)."""
    edges: dict[int, list[int]] = {}
    for src, tgt in AssetLink.objects.filter(relationship=relationship).values_list("source_id", "target_id"):
        edges.setdefault(src, []).append(tgt)
    seen = {target_id}
    queue = deque([target_id])
    while queue:
        node = queue.popleft()
        if node == source_id:
            return True
        for nxt in edges.get(node, ()):
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return False


def parent_descendants(product_id) -> list[int]:
    """Every asset below ``product_id`` over ``parent`` links (visible or not), breadth-first."""
    edges: dict[int, list[int]] = {}
    for src, tgt in AssetLink.objects.filter(relationship=Relationship.PARENT).values_list("source_id", "target_id"):
        edges.setdefault(src, []).append(tgt)
    found, queue = [], deque([product_id])
    seen = {product_id}
    while queue:
        for child in edges.get(queue.popleft(), ()):
            if child not in seen:
                seen.add(child)
                found.append(child)
                queue.append(child)
    return found


def _check_new_link(source_id, target_id, relationship):
    if source_id == target_id:
        raise HierarchyError(cycle_message(relationship), "cycle")
    orgs = _organizations_of(source_id, target_id)
    if orgs.get(source_id) != orgs.get(target_id):
        raise HierarchyError(cross_organization_message(relationship), "cross_organization")
    if _would_loop(source_id, target_id, relationship):
        raise HierarchyError(cycle_message(relationship), "cycle")
    return orgs[source_id]


# --------------------------------------------------------------------------------------------------
# Parent links (people: the hierarchy page and the asset form)
# --------------------------------------------------------------------------------------------------

def set_parent(child: Product, parent: Product | None, *, user, origin=Origin.MANUAL):
    """
    Nest ``child`` under ``parent`` (replacing its current parent), or detach it with ``parent=None`` while keeping
    its own subtree. Returns the new link, or None when detached.
    """
    with transaction.atomic():
        _lock_for(child.id, parent.id if parent else None)
        current = AssetLink.objects.filter(relationship=Relationship.PARENT, target_id=child.id).first()
        if parent is None:
            if current is None:
                return None
            require_edit(user, [child.id, current.source_id])
            current.delete()
            return None
        if current is not None and current.source_id == parent.id:
            require_edit(user, [child.id, parent.id])
            return current
        require_edit(user, [child.id, parent.id, current.source_id if current else None])
        if current is not None:
            # The old link goes first: the loop check must not walk it, and the one-parent index must not see two.
            current.delete()
        _check_new_link(parent.id, child.id, Relationship.PARENT)
        try:
            with transaction.atomic():
                return AssetLink.objects.create(source_id=parent.id, target_id=child.id,
                                                relationship=Relationship.PARENT, origin=origin,
                                                created_by=user if getattr(user, "pk", None) else None)
        except IntegrityError:
            raise HierarchyError(_("This asset already has a parent."), "parent_exists") from None


def add_child(parent: Product, child: Product, *, user):
    return set_parent(child, parent, user=user)


def remove_parent(asset: Product, *, orphan_children: bool, user):
    """
    Remove From Hierarchy: detach ``asset`` from its parent and take it out of the tree. Its children either move
    under the former parent (``orphan_children=False``) or become top-level assets (``True``).
    """
    with transaction.atomic():
        _lock_for(asset.id)
        link = AssetLink.objects.filter(relationship=Relationship.PARENT, target_id=asset.id).first()
        if link is None:
            raise HierarchyError(_("This asset has no parent to detach from."), "no_parent")
        child_links = list(AssetLink.objects.filter(relationship=Relationship.PARENT, source_id=asset.id))
        require_edit(user, [asset.id, link.source_id, *(c.target_id for c in child_links)])
        former_parent = link.source_id
        link.delete()
        for child_link in child_links:
            if orphan_children:
                child_link.delete()
            else:
                child_link.source_id = former_parent
                child_link.save(update_fields=["source"])


# --------------------------------------------------------------------------------------------------
# Other link types (connectors and suggestions; phases 2-4)
# --------------------------------------------------------------------------------------------------

def add_link(source: Product, target: Product, relationship, *, user=None, origin=Origin.CONNECTOR):
    """
    Create a link of any type under the same rules (same Organization, no loop of that type). ``parent`` goes
    through ``set_parent``. Returns the link (an existing identical link is returned unchanged).
    """
    relationship = Relationship(relationship)
    if relationship == Relationship.PARENT:
        return set_parent(target, source, user=user, origin=origin)
    with transaction.atomic():
        _lock_for(source.id, target.id)
        existing = AssetLink.objects.filter(source_id=source.id, target_id=target.id, relationship=relationship).first()
        if existing is not None:
            return existing
        require_edit(user, [source.id, target.id])
        _check_new_link(source.id, target.id, relationship)
        return AssetLink.objects.create(source_id=source.id, target_id=target.id, relationship=relationship,
                                        origin=origin, created_by=user if getattr(user, "pk", None) else None)


def remove_link(source: Product, target: Product, relationship, *, user=None):
    with transaction.atomic():
        _lock_for(source.id, target.id)
        require_edit(user, [source.id, target.id])
        AssetLink.objects.filter(source_id=source.id, target_id=target.id, relationship=relationship).delete()


# --------------------------------------------------------------------------------------------------
# Moving an asset to another Organization (D7)
# --------------------------------------------------------------------------------------------------

def moving_assets(asset_id, *, move_children: bool) -> set[int]:
    """The assets an Organization move takes along: the asset, plus every asset below it with Move Children Along."""
    return {asset_id, *(parent_descendants(asset_id) if move_children else ())}


def crossing_links(asset_id, organization_id, *, move_children: bool) -> list[dict]:
    """
    The links, of every type, that an Organization move of ``asset_id`` would leave crossing Organizations: one end
    among the assets that move, the other end an asset that stays in another Organization. Links inside the moving
    set, and links to assets already in the destination, are not crossing.
    """
    moving = moving_assets(asset_id, move_children=move_children)
    rows = (AssetLink.objects.filter(Q(source_id__in=moving) | Q(target_id__in=moving))
            .values("id", "source_id", "target_id", "relationship", "source__prod_type_id", "target__prod_type_id"))
    crossing = []
    for row in rows:
        if (row["source_id"] in moving) == (row["target_id"] in moving):
            continue
        other, organization = ((row["target_id"], row["target__prod_type_id"]) if row["source_id"] in moving
                               else (row["source_id"], row["source__prod_type_id"]))
        if organization != organization_id:
            crossing.append({**row, "other": other})
    return crossing


def check_organization_move(asset: Product, organization_id, *, move_children: bool, user):
    """
    Permission check for moving ``asset`` (and, with ``move_children``, every asset below it) to ``organization_id``:
    Product_Type_Add_Product on the destination, and Product_Edit on every asset that moves and on the other end of
    every link the move removes (D2: every asset whose hierarchy changes). Raises HierarchyPermissionError; the asset
    form, ``move_to_organization`` and the Product pre_save receiver call it before the move is saved.
    """
    if user is None:
        return
    if not queries.can_add_to_organization(user, organization_id):
        raise HierarchyPermissionError(_("No permission to add assets to this organization."))
    others = {link["other"] for link in crossing_links(asset.id, organization_id, move_children=move_children)}
    require_edit(user, [*sorted(moving_assets(asset.id, move_children=move_children)), *sorted(others)])


def move_to_organization(asset: Product, organization: Product_Type, *, move_children=True, user):
    """Pro's Organization move: under the Organization locks, check, then save; ``on_organization_changed`` follows."""
    with transaction.atomic():
        current = Product.objects.filter(id=asset.id).values_list("prod_type_id", flat=True).first()
        lock_organizations([current, organization.id])
        check_organization_move(asset, organization.id, move_children=move_children, user=user)
        asset.prod_type = organization
        asset._pro_hierarchy_move_children = move_children
        asset._pro_hierarchy_checked = True
        asset._pro_hierarchy_user = user
        asset.save()


@contextmanager
def carrying():
    token = _carrying.set(True)
    try:
        yield
    finally:
        _carrying.reset(token)


def is_carrying() -> bool:
    return _carrying.get()


def on_organization_changed(asset: Product, old_organization_id, new_organization_id, *, move_children: bool,
                            user=None):
    """
    After ``asset`` moved Organization, inside the transaction of its save. Under the Organization row locks: check
    ``user`` again (``None``: a system action, not checked), then remove every link, of every type, left crossing
    Organizations (audited by pghistory) and, with ``move_children``, move the subtree along, keeping the links inside
    it; without, the children stay behind as top-level assets. The owners of the assets at both ends of a removed link
    are notified once. A refusal raises HierarchyPermissionError and the caller's transaction rolls the move back.
    """
    moved: list[int] = []
    with transaction.atomic():
        lock_organizations([old_organization_id, new_organization_id])
        check_organization_move(asset, new_organization_id, move_children=move_children, user=user)
        crossing = crossing_links(asset.id, new_organization_id, move_children=move_children)
        removed = list(AssetLink.objects.filter(id__in=[link["id"] for link in crossing]))
        for link in removed:
            link.delete()
        if move_children:
            moved = parent_descendants(asset.id)
            with carrying():
                for descendant in Product.objects.filter(id__in=moved).exclude(prod_type_id=new_organization_id):
                    descendant.prod_type_id = new_organization_id
                    descendant.save()
    if removed:
        transaction.on_commit(lambda: _notify_links_removed(asset, removed), robust=True)
    affected = [old_organization_id, new_organization_id]
    transaction.on_commit(lambda: _recalculate_organizations(affected), robust=True)
    return {"descendants_moved": len(moved), "links_removed": len(removed)}


def _notify_links_removed(asset, removed):
    """
    One notification to each owner (asset manager, team manager, technical contact) of an asset at either end of a
    removed link. Each one names only the links whose two assets that owner may view, and counts the rest. Its link
    goes to the moved asset when the owner may view it, else to an asset of their own they may view, else nowhere:
    no field of an owner's notification (title, description, url) names or points at an asset they cannot view.
    """
    ends = {link.source_id for link in removed} | {link.target_id for link in removed}
    products = Product.objects.filter(id__in=ends).select_related(
        "product_manager", "team_manager", "technical_contact")
    names = {product.id: product.name for product in products}
    owned: dict[int, list] = {}
    owners = {}
    for product in sorted(products, key=lambda product: (product.name.lower(), product.id)):
        for user in (product.product_manager, product.team_manager, product.technical_contact):
            if user is not None:
                owners[user.pk] = user
                owned.setdefault(user.pk, []).append(product.id)
    labels = dict(Relationship.choices)
    for owner in sorted(owners.values(), key=lambda user: user.username):
        visible = set(queries.viewable_products(owner).filter(id__in=ends).values_list("id", flat=True))
        shown = [link for link in removed if link.source_id in visible and link.target_id in visible]
        lines = "; ".join(sorted(f"{names[link.source_id]} {labels.get(link.relationship)} {names[link.target_id]}"
                                 for link in shown))
        description = _("%(asset)s moved to another organization, so these links between organizations were removed: "
                        "%(links)s.") % {"asset": asset.name if asset.id in visible else _("An asset"),
                                         "links": lines or "-"}
        if len(shown) < len(removed):
            description += " " + _("%(n)s other links, to assets you cannot see, were removed as well.") % {
                "n": len(removed) - len(shown)}
        target = asset.id if asset.id in visible else next((i for i in owned[owner.pk] if i in visible), None)
        create_notification(
            event="other",
            title=_("Asset hierarchy links removed"),
            description=description,
            url=reverse("view_product", args=[target]) if target is not None else None,
            recipients=[owner.username],
        )


def _recalculate_organizations(organization_ids):
    """Priority uses Organization-wide totals, so both Organizations are rescored (in the background)."""
    from dojo.celery_dispatch import dojo_dispatch_task  # noqa: PLC0415 -- celery app import order
    from dojo.pro.prioritization.tasks import recalculate_products_task  # noqa: PLC0415 -- celery app import order

    product_ids = list(Product.objects.filter(prod_type_id__in=organization_ids).values_list("id", flat=True))
    if product_ids:
        dojo_dispatch_task(recalculate_products_task, product_ids, force_async=True)
