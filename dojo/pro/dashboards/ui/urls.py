from django.urls import re_path

from dojo.pro.dashboards.ui import views

urlpatterns = [
    re_path(r"^dashboard-v2/?$", views.dashboards, name="pro_dashboards"),
    re_path(r"^dashboard-v2/kiosk/?$", views.kiosk, name="pro_dashboard_kiosk"),
    re_path(r"^dashboard-v2/kiosk/pulse/?$", views.kiosk_pulse, name="pro_dashboard_kiosk_pulse"),
    re_path(r"^dashboard-v2/new$", views.layout_create, name="pro_dashboard_create"),
    re_path(r"^dashboard-v2/(?P<layout_id>\d+)/?$", views.dashboard, name="pro_dashboard"),
    re_path(r"^dashboard-v2/(?P<layout_id>\d+)/save$", views.layout_save, name="pro_dashboard_save"),
    re_path(r"^dashboard-v2/(?P<layout_id>\d+)/widgets/preview/?$", views.widget_preview, name="pro_dashboard_widget_preview"),
    re_path(r"^dashboard-v2/(?P<layout_id>\d+)/widgets/(?P<widget_id>[A-Za-z0-9-]{1,64})/data$",
            views.widget_data_view, name="pro_dashboard_widget_data"),
    re_path(r"^dashboard-v2/(?P<layout_id>\d+)/(?P<action>use|duplicate|rename|delete|share|unshare|default|global-default)$",
            views.layout_action, name="pro_dashboard_action"),
]
