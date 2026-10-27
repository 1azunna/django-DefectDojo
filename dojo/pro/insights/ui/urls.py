from django.urls import re_path

from dojo.pro.insights.ui import views

urlpatterns = [
    re_path(r"^metrics/executive-insights/?$", views.executive_insights, name="pro_insights_executive"),
    re_path(r"^metrics/priority-insights/?$", views.priority_insights, name="pro_insights_priority"),
    re_path(r"^metrics/program-insights/?$", views.program_insights, name="pro_insights_program"),
    re_path(r"^metrics/remediation-insights/?$", views.remediation_insights, name="pro_insights_remediation"),
    re_path(r"^metrics/tool-insights/?$", views.tool_insights, name="pro_insights_tool"),
    re_path(r"^metrics/(?P<page>executive|priority|program|remediation|tool)-insights/data/(?P<chart>[a-z_]{1,64})$",
            views.insights_data, name="pro_insights_data"),
    re_path(r"^metrics/program-insights/estimates$", views.insights_estimates, name="pro_insights_estimates"),
    re_path(r"^my-work/?$", views.my_work, name="pro_my_work"),
]
