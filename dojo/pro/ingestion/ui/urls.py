from django.urls import path

from dojo.pro.ingestion.ui import views

urlpatterns = [
    path("settings/ingestion-health", views.ingestion_health, name="pro_ingestion_health"),
    path("settings/ingestion-health/settings", views.health_settings, name="pro_ingestion_settings"),
    path("settings/ingestion-health/sources/<int:pk>/anomalies", views.source_anomalies,
         name="pro_ingestion_anomalies"),
    path("settings/ingestion-health/sources/<int:pk>/anomalies/<int:anomaly_id>/acknowledge",
         views.anomaly_acknowledge, name="pro_ingestion_acknowledge"),
    path("settings/ingestion-health/sources/<int:pk>/thresholds", views.source_thresholds,
         name="pro_ingestion_thresholds"),
]
