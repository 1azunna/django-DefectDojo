from django.urls import path

from dojo.pro.sensei.ui import views

urlpatterns = [
    path("ai/model-settings", views.ai_model_settings, name="pro_ai_model_settings"),
    path("ai/model-settings/test", views.ai_model_settings_test, name="pro_ai_model_settings_test"),
    path("ai/model-settings/test/<int:run_id>", views.ai_model_settings_test_status,
         name="pro_ai_model_settings_test_status"),
    path("ai/sensei", views.sensei_hub, name="pro_sensei"),
    path("ai/sensei/repositories/add", views.repository_add, name="pro_sensei_repository_add"),
    path("ai/sensei/repositories/<int:repo_id>/edit", views.repository_edit, name="pro_sensei_repository_edit"),
    path("ai/sensei/repositories/<int:repo_id>/token", views.repository_token, name="pro_sensei_repository_token"),
    path("ai/sensei/repositories/<int:repo_id>/delete", views.repository_delete, name="pro_sensei_repository_delete"),
    path("ai/sensei/assets/<int:product_id>/opt-in", views.asset_opt_in, name="pro_sensei_asset_opt_in"),
    path("ai/sensei/actions/<int:action_id>/fix", views.fix_start, name="pro_sensei_fix_start"),
    path("ai/sensei/actions/fix", views.fix_start_bulk, name="pro_sensei_fix_start_bulk"),
    path("ai/sensei/fix/<int:fix_id>", views.fix_detail, name="pro_sensei_fix"),
    path("ai/sensei/fix/<int:fix_id>/<str:op>", views.fix_update, name="pro_sensei_fix_update"),
    path("advisor", views.advisor, name="pro_advisor"),
    path("advisor/analyze", views.advisor_analyze, name="pro_advisor_analyze"),
    path("advisor/analysis/<int:analysis_id>", views.advisor_analysis, name="pro_advisor_analysis"),
    path("advisor/recommendation/<int:rec_id>/<str:op>", views.advisor_recommendation,
         name="pro_advisor_recommendation"),
    path("threat-modeling", views.threat_models, name="pro_threat_modeling"),
    path("threat-modeling/new", views.threat_model_new, name="pro_threat_model_new"),
    path("threat-modeling/<int:tm_id>", views.threat_model_detail, name="pro_threat_model"),
    path("threat-modeling/<int:tm_id>/regenerate", views.threat_model_regenerate, name="pro_threat_model_regenerate"),
    path("threat-modeling/<int:tm_id>/push", views.threat_model_push, name="pro_threat_model_push"),
    path("threat-modeling/<int:tm_id>/export/<str:fmt>", views.threat_model_export, name="pro_threat_model_export"),
    path("threat-modeling/runs/<int:version_id>/<str:op>", views.threat_model_run, name="pro_threat_model_run"),
]
