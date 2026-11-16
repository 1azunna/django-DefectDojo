from django.urls import path

from dojo.pro.hierarchy.api import plan_views
from dojo.pro.hierarchy.api import views as api_views
from dojo.pro.hierarchy.ui import plans, views

urlpatterns = [
    # Asset Hierarchy. Literal paths: Pro URLs are included before OSS ones, so nothing here may swallow asset/<id>.
    path("asset/hierarchy", views.asset_hierarchy, name="pro_asset_hierarchy"),
    path("asset/hierarchy/tree", views.tree, name="pro_asset_hierarchy_tree"),
    path("asset/hierarchy/children", views.children, name="pro_asset_hierarchy_children"),
    path("asset/hierarchy/parents", views.parents, name="pro_asset_hierarchy_parents"),
    path("asset/hierarchy/options", views.options, name="pro_asset_hierarchy_options"),
    path("asset/hierarchy/change", views.change, name="pro_asset_hierarchy_change"),
    path("asset/hierarchy/plans", plans.plan_list, name="pro_hierarchy_plans"),
    path("asset/hierarchy/plans/<int:plan_id>", plans.plan_detail, name="pro_hierarchy_plan"),
    # Pro's v2 hierarchy API (token or session; api/v2/ is left to DRF by the login middleware). Here rather than on
    # the v2 router: these must come before the router's assets/<pk>/ and products/<pk>/ routes, and the router's
    # endpoint tests require full CRUD for every route.
    path("api/v2/asset_hierarchy/load_tree/", api_views.LoadTreeView.as_view(), name="pro_api_hierarchy_load_tree"),
    path("api/v2/asset_hierarchy/load_forest/", api_views.LoadForestView.as_view(),
         name="pro_api_hierarchy_load_forest"),
    path("api/v2/asset_hierarchy/expand_tree_down/", api_views.ExpandTreeDownView.as_view(),
         name="pro_api_hierarchy_expand_tree_down"),
    path("api/v2/asset_hierarchy/expand_tree_up/", api_views.ExpandTreeUpView.as_view(),
         name="pro_api_hierarchy_expand_tree_up"),
    path("api/v2/asset_hierarchy/node_stats/", api_views.NodeStatsView.as_view(), name="pro_api_hierarchy_node_stats"),
    path("api/v2/asset_hierarchy/structure_summary/", api_views.StructureSummaryView.as_view(),
         name="pro_api_hierarchy_structure_summary"),
    path("api/v2/assets/<int:id>/remove_parent/", api_views.RemoveParentView.as_view(),
         name="pro_api_asset_remove_parent"),
    path("api/v2/products/<int:id>/remove_parent/", api_views.RemoveParentView.as_view(),
         name="pro_api_product_remove_parent"),
    path("api/v2/assets/bulk_update/", api_views.BulkUpdateView.as_view(), name="pro_api_asset_bulk_update"),
    path("api/v2/products/bulk_update/", api_views.BulkUpdateView.as_view(), name="pro_api_product_bulk_update"),
    # Change Plans (Pro's /api/v2/hierarchy/...).
    path("api/v2/hierarchy/plans/", plan_views.PlansView.as_view(), name="pro_api_hierarchy_plans"),
    path("api/v2/hierarchy/plans/<int:id>/", plan_views.PlanDetailView.as_view(), name="pro_api_hierarchy_plan"),
    path("api/v2/hierarchy/plans/<int:id>/apply/", plan_views.PlanApplyView.as_view(),
         name="pro_api_hierarchy_plan_apply"),
    path("api/v2/hierarchy/plans/<int:id>/discard/", plan_views.PlanDiscardView.as_view(),
         name="pro_api_hierarchy_plan_discard"),
    path("api/v2/hierarchy/plans/<int:id>/rebuild/", plan_views.PlanRebuildView.as_view(),
         name="pro_api_hierarchy_plan_rebuild"),
    path("api/v2/hierarchy/plans/<int:id>/undo/", plan_views.PlanUndoView.as_view(),
         name="pro_api_hierarchy_plan_undo"),
    path("api/v2/hierarchy/plans/<int:id>/export.csv/", plan_views.PlanExportView.as_view(),
         name="pro_api_hierarchy_plan_export"),
    path("api/v2/hierarchy/assets.csv/", plan_views.AssetsCsvView.as_view(), name="pro_api_hierarchy_assets_csv"),
]
