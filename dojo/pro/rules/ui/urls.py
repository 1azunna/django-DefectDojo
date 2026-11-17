from django.urls import re_path

from dojo.pro.rules.ui import views

urlpatterns = [
    re_path(r"^rules-engine-v2/all$", views.rule_list, name="pro_rules"),
    re_path(r"^rules-engine-v2/add$", views.rule_add, name="pro_rule_add"),
    re_path(r"^rules-engine-v2/runs$", views.run_list, name="pro_rule_runs"),
    re_path(r"^rules-engine-v2/deliveries$", views.delivery_list, name="pro_rule_deliveries"),
    re_path(r"^rules-engine-v2/deliveries/(?P<delivery_id>\d+)/replay$", views.delivery_replay,
            name="pro_rule_delivery_replay"),
    re_path(r"^rules-engine-v2/preview$", views.rule_preview, name="pro_rule_preview"),
    re_path(r"^rules-engine-v2/validate$", views.rule_validate, name="pro_rule_validate"),
    re_path(r"^rules-engine-v2/settings$", views.triage_settings, name="pro_rule_settings"),
    re_path(r"^rules-engine-v2/templates/(?P<slug>[a-z0-9-]+)/use$", views.rule_from_template,
            name="pro_rule_from_template"),
    re_path(r"^rules-engine-v2/edit/(?P<rule_id>\d+)$", views.rule_edit_alias, name="pro_rule_edit_alias"),
    re_path(r"^rules-engine-v2/(?P<rule_id>\d+)$", views.rule_detail, name="pro_rule"),
    re_path(r"^rules-engine-v2/(?P<rule_id>\d+)/toggle$", views.rule_toggle, name="pro_rule_toggle"),
    re_path(r"^rules-engine-v2/(?P<rule_id>\d+)/run$", views.rule_run_now, name="pro_rule_run_now"),
    re_path(r"^rules-engine-v2/(?P<rule_id>\d+)/delete$", views.rule_delete, name="pro_rule_delete"),
    re_path(r"^rules-engine-v2/(?P<rule_id>\d+)/history$", views.rule_history, name="pro_rule_history"),
    re_path(r"^rules-engine-v2/(?P<rule_id>\d+)/history/(?P<version>\d+)/restore$", views.rule_restore,
            name="pro_rule_restore"),
    re_path(r"^openvex/export$", views.openvex_export, name="pro_openvex_export"),
]
