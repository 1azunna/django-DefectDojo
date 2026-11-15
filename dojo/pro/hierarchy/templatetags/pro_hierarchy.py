"""Template tags for the OSS asset pages' hierarchy touch points (each call site is marked ``Pro:``)."""
from django import template

from dojo.models import Product
from dojo.pro.hierarchy import queries

register = template.Library()


def _user(context):
    request = context.get("request")
    return getattr(request, "user", None)


@register.simple_tag(takes_context=True)
def pro_hierarchy_columns(context, products):
    """PARENT ASSET / CHILD ASSETS for a page of assets: two queries for the whole page."""
    return queries.list_columns(_user(context), [product.id for product in products])


@register.filter
def pro_hierarchy_row(columns, product_id):
    return columns.get(product_id, {}) if columns else {}


@register.simple_tag(takes_context=True)
def pro_asset_hierarchy(context, product):
    """Parent, visible child count and the direct / indirect active finding counts of one asset."""
    user = _user(context)
    graph = queries.Graph(user)
    row = queries.list_columns(user, [product.id]).get(product.id, {})
    direct, indirect = queries.rollup(user, [product.id], graph).get(product.id, (0, 0))
    parent = row.get("parent")
    return {
        "parent": Product(id=parent[0], name=parent[1]) if parent else None,
        "children": row.get("children", 0),
        "direct": direct,
        "indirect": indirect,
    }
