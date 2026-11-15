from django.urls import path

from dojo.pro.hierarchy.ui import views

urlpatterns = [
    # Asset Hierarchy. Literal paths: Pro URLs are included before OSS ones, so nothing here may swallow asset/<id>.
    path("asset/hierarchy", views.asset_hierarchy, name="pro_asset_hierarchy"),
    path("asset/hierarchy/tree", views.tree, name="pro_asset_hierarchy_tree"),
    path("asset/hierarchy/children", views.children, name="pro_asset_hierarchy_children"),
    path("asset/hierarchy/parents", views.parents, name="pro_asset_hierarchy_parents"),
    path("asset/hierarchy/options", views.options, name="pro_asset_hierarchy_options"),
    path("asset/hierarchy/change", views.change, name="pro_asset_hierarchy_change"),
]
