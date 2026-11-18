from django.urls import path

from dojo.pro.workflow.api.views import FindingInlineEditView
from dojo.pro.workflow.ui import views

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
]
