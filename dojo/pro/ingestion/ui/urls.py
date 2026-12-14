from django.urls import path

from dojo.pro.api_routes import api_v2_routes
from dojo.pro.ingestion.api.views import IngestionSourceViewSet
from dojo.pro.ingestion.ui import views

urlpatterns = [
    # Pro's /api/v2/ingestion_health/sources/ (read only, so off the OSS v2 router)
    *api_v2_routes("ingestion_health/sources", IngestionSourceViewSet, "ingestion_health_sources"),
    path("settings/ingestion-health", views.ingestion_health, name="pro_ingestion_health"),
    path("settings/ingestion-health/settings", views.health_settings, name="pro_ingestion_settings"),
    path("settings/ingestion-health/sources/<int:pk>/anomalies", views.source_anomalies,
         name="pro_ingestion_anomalies"),
    path("settings/ingestion-health/sources/<int:pk>/anomalies/<int:anomaly_id>/acknowledge",
         views.anomaly_acknowledge, name="pro_ingestion_acknowledge"),
    path("settings/ingestion-health/sources/<int:pk>/thresholds", views.source_thresholds,
         name="pro_ingestion_thresholds"),
]
