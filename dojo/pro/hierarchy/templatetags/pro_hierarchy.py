"""Template tags for the OSS asset pages' hierarchy touch points (each call site is marked ``Pro:``)."""
from django import template

from dojo.models import Product
from dojo.pro.hierarchy import queries

register = template.Library()


def _user(context):
    request = context.get("request")
    return getattr(request, "user", None)


UNAVAILABLE = {"unavailable": True}


@register.simple_tag(takes_context=True)
def pro_hierarchy_columns(context, products):
    """
    PARENT ASSET / CHILD ASSETS for a page of assets: two indexed queries for the whole page, under the hierarchy
    statement timeout. When it runs out the page still renders, with both cells saying so.
    """
    try:
        with queries.statement_timeout():
            return queries.list_columns(_user(context), [product.id for product in products])
    except queries.ReadTimeoutError:
        return UNAVAILABLE


@register.filter
def pro_hierarchy_row(columns, product_id):
    if columns is UNAVAILABLE:
        return UNAVAILABLE
    return columns.get(product_id, {}) if columns else {}


@register.simple_tag(takes_context=True)
def pro_asset_hierarchy(context, product):
    """
    Parent, visible child count and the direct / indirect active finding counts of one asset, read under the
    hierarchy statement timeout. When it runs out the page still renders: ``unavailable`` is set and nothing is shown
    as a count.
    """
    user = _user(context)
    try:
        with queries.statement_timeout():
            row = queries.list_columns(user, [product.id]).get(product.id, {})
            direct, indirect = queries.asset_rollup(user, product.id)
    except queries.ReadTimeoutError:
        return {"parent": None, "children": None, "direct": None, "indirect": None, "unavailable": True}
    parent = row.get("parent")
    return {
        "parent": Product(id=parent[0], name=parent[1]) if parent else None,
        "children": row.get("children", 0),
        "direct": direct,
        "indirect": indirect,
        "unavailable": False,
    }


@register.simple_tag
def pro_asset_identities(product):
    """Identities recorded on ``product`` (Asset Identity, P8 8.1)."""
    if not product or not getattr(product, "id", None):
        return []
    from dojo.pro.hierarchy.models import AssetAlias  # noqa: PLC0415 -- keeps this tag library's imports light

    return list(AssetAlias.objects.filter(product=product).order_by("id"))


@register.filter
def pro_is_live(obj):
    """Whether no archive hides ``obj`` (an archivable row): the Archive actions are offered only then (P3 3.7)."""
    from dojo.pro.archived import is_live  # noqa: PLC0415 -- keeps this tag library's imports light

    return is_live(obj)
