from django.urls import path

from dojo.pro.sensei.ui import views

urlpatterns = [
    path("ai/model-settings", views.ai_model_settings, name="pro_ai_model_settings"),
    path("ai/model-settings/test", views.ai_model_settings_test, name="pro_ai_model_settings_test"),
    path("ai/model-settings/test/<int:run_id>", views.ai_model_settings_test_status,
         name="pro_ai_model_settings_test_status"),
]
