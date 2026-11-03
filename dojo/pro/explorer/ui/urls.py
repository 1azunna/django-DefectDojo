from django.urls import path, re_path

from dojo.pro.explorer.ui import views

urlpatterns = [
    # Vulnerability Explorer. Identifiers are free text from scanners and the finding form, so they may contain
    # "/" (reverse() leaves it unescaped): the patterns accept it. The trailing slash is optional, as on Pro.
    path("vulnerability-explorer", views.vulnerability_explorer, name="pro_vulnerability_explorer"),
    re_path(r"^vulnerability-explorer/(?P<vulnerability_id>.+)/panel/(?P<panel>[a-z]+)$",
            views.vulnerability_panel, name="pro_vulnerability_panel"),
    re_path(r"^vulnerability-explorer/(?P<vulnerability_id>.+?)/?$", views.vulnerability_detail,
            name="pro_vulnerability_detail"),
]
urlpatterns += [
    # Assets Needs Attention
    path("asset/needs-attention", views.assets_needs_attention, name="pro_assets_needs_attention"),
    path("asset/needs-attention/set-priority-data", views.assets_set_priority_data,
         name="pro_assets_set_priority_data"),
]
urlpatterns += [
    # Root causes (the identity key travels as ?key= / POST key: it contains ":" "@" and "/")
    path("root-cause/all", views.root_causes_list, name="pro_root_causes"),
    path("root-cause/detail", views.root_cause_detail, name="pro_root_cause_detail"),
    path("root-cause/breakdown", views.root_cause_breakdown, name="pro_root_cause_breakdown"),
    path("root-cause/findings", views.root_cause_findings, name="pro_root_cause_findings"),
    path("root-cause/mute", views.root_cause_mute, name="pro_root_cause_mute"),
    path("root-cause/feedback", views.root_cause_feedback, name="pro_root_cause_feedback"),
]
urlpatterns += [
    # Tests list. Literal paths: Pro URLs are included before OSS ones, so nothing here may swallow test/<id>.
    path("test/all", views.tests_list, name="pro_tests"),
    path("test/all/engagements", views.tests_engagement_options, name="pro_tests_engagement_options"),
]
urlpatterns += [
    # Risk Acceptances list. Expire / reinstate post to the OSS engagement routes.
    path("risk-acceptance/all", views.risk_acceptances_list, name="pro_risk_acceptances"),
    path("risk-acceptance/all/engagements", views.risk_acceptances_engagement_options,
         name="pro_risk_acceptances_engagement_options"),
]
