from django.urls import path

from dojo.pro.remediation.ui import views

urlpatterns = [
    path("remediation-center/", views.overview, name="pro_remediation_overview"),
    path("remediation-center/summary/", views.summary, name="pro_remediation_summary"),
    path("remediation-center/regroup/", views.regroup_now, name="pro_remediation_regroup"),
    path("remediation-center/actions/", views.action_queue, name="pro_remediation_actions"),
    path("remediation-center/actions/export/", views.action_export, name="pro_remediation_actions_export"),
    path("remediation-center/actions/bulk/", views.action_bulk, name="pro_remediation_actions_bulk"),
    path("remediation-center/actions/<int:action_id>/", views.action_detail, name="pro_remediation_action"),
    path("remediation-center/actions/<int:action_id>/merge-candidates/", views.merge_candidates, name="pro_remediation_merge_candidates"),
    path("remediation-center/actions/<int:action_id>/findings/<int:finding_id>/<str:op>/", views.action_membership, name="pro_remediation_membership"),
    path("remediation-center/actions/<int:action_id>/<str:op>/", views.action_update, name="pro_remediation_action_update"),
    path("remediation-center/campaigns/", views.campaign_list, name="pro_remediation_campaigns"),
    path("remediation-center/campaigns/<int:campaign_id>/", views.campaign_detail, name="pro_remediation_campaign"),
    path("settings/remediation-center", views.settings_view, name="pro_remediation_settings"),
]
