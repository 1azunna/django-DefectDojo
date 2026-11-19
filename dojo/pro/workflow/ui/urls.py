from django.urls import path

from dojo.pro.workflow.api.views import FindingInlineEditView
from dojo.pro.workflow.ui import dedupe_views, matching_views, views

urlpatterns = [
    path("mitigation-policy/all", views.policy_list, name="pro_mitigation_policies"),
    path("mitigation-policy/add", views.policy_add, name="pro_mitigation_policy_add"),
    path("mitigation-policy/<int:policy_id>", views.policy_view, name="pro_mitigation_policy"),
    path("mitigation-policy/<int:policy_id>/edit", views.policy_edit, name="pro_mitigation_policy_edit"),
    path("mitigation-policy/<int:policy_id>/delete", views.policy_delete, name="pro_mitigation_policy_delete"),
    path("finding/<int:finding_id>/mitigation-policy", views.finding_policy, name="pro_finding_mitigation_policy"),
    path("finding/triage", views.finding_triage, name="pro_finding_triage"),
    path("finding/triage/queue", views.finding_triage_queue, name="pro_finding_triage_queue"),
    path("finding/triage/finding/<int:finding_id>", views.finding_triage_finding, name="pro_finding_triage_finding"),
    path("finding/<int:finding_id>/inline-edit", FindingInlineEditView.as_view(), name="pro_finding_inline_edit"),
    path("settings/dedupe-pools", dedupe_views.pool_list, name="pro_dedupe_pools"),
    path("settings/dedupe-pools/add", dedupe_views.pool_add, name="pro_dedupe_pool_add"),
    path("settings/dedupe-pools/<int:pool_id>", dedupe_views.pool_detail, name="pro_dedupe_pool"),
    path("settings/dedupe-pools/<int:pool_id>/delete", dedupe_views.pool_delete, name="pro_dedupe_pool_delete"),
    path("settings/dedupe-pools/<int:pool_id>/members/preview", dedupe_views.members_preview,
         name="pro_dedupe_pool_members_preview"),
    path("settings/dedupe-pools/<int:pool_id>/members/add", dedupe_views.members_add, name="pro_dedupe_pool_members_add"),
    path("settings/dedupe-pools/<int:pool_id>/members/<int:product_id>/remove", dedupe_views.member_remove,
         name="pro_dedupe_pool_member_remove"),
    path("settings/dedupe-pools/<int:pool_id>/placement", dedupe_views.placement, name="pro_dedupe_pool_placement"),
    path("settings/dedupe-pools/<int:pool_id>/apply/preview", dedupe_views.apply_preview,
         name="pro_dedupe_pool_apply_preview"),
    path("settings/dedupe-pools/<int:pool_id>/apply", dedupe_views.apply, name="pro_dedupe_pool_apply"),
    path("settings/dedupe-pools/<int:pool_id>/reset/preview", dedupe_views.reset_preview,
         name="pro_dedupe_pool_reset_preview"),
    path("settings/dedupe-pools/<int:pool_id>/reset", dedupe_views.reset, name="pro_dedupe_pool_reset"),
    path("settings/matching-configuration", matching_views.configuration, name="pro_matching_configuration"),
    path("settings/matching-configuration/tool", matching_views.tool_editor, name="pro_matching_tool"),
    path("settings/matching-configuration/review", matching_views.review, name="pro_matching_review"),
    path("settings/matching-configuration/save", matching_views.save, name="pro_matching_save"),
    path("settings/matching-configuration/rehash/<int:run_id>/resume", matching_views.resume,
         name="pro_matching_rehash_resume"),
]
