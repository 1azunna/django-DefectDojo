"""
Asset list filters and sorts for the hierarchy columns (All Assets and the Organization page share the OSS
``ProductFilter``, which declares these in one ``Pro:`` block). Only links the current user can see count: an asset
whose parent is hidden has no parent here, and hidden children are not counted.
"""
from crum import get_current_user
from django_filters import OrderingFilter

from dojo.pro.hierarchy import queries

# OrderingFilter (field, param) pairs: ?o=parent sorts by the parent's name, ?o=children by the child count.
ORDERING_FIELDS = (("pro_parent_name", "parent"), ("pro_child_count", "children"))
ORDERING_LABELS = {"pro_parent_name": "Parent Asset", "pro_child_count": "Child Assets"}


def has_parent(queryset, name, value):
    if value is None:
        return queryset
    exists = queries.visible_parent_exists(get_current_user())
    return queryset.filter(exists) if value else queryset.exclude(exists)


def has_children(queryset, name, value):
    if value is None:
        return queryset
    exists = queries.visible_child_exists(get_current_user())
    return queryset.filter(exists) if value else queryset.exclude(exists)


class HierarchyOrderingFilter(OrderingFilter):

    """
    The OSS ordering filter, plus the two annotations the hierarchy sorts need, added only when asked for. A parent name
    or a child count is shared by many assets, so those sorts end with the asset's name, then its id, ascending (the
    list's default order whatever the direction asked for), and assets that tie always come back in the same order.
    """

    TIE_BREAK = ("name", "id")

    def filter(self, qs, value):
        keys = {v.lstrip("-") for v in value or () if v}
        if "parent" in keys:
            qs = qs.annotate(pro_parent_name=queries.parent_name_subquery(get_current_user()))
        if "children" in keys:
            qs = qs.annotate(pro_child_count=queries.child_count_subquery(get_current_user()))
        qs = super().filter(qs, value)
        if keys & {"parent", "children"}:
            qs = qs.order_by(*qs.query.order_by, *self.TIE_BREAK)
        return qs
