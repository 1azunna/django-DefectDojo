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
]
