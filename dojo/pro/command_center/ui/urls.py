from django.urls import path, re_path

from dojo.pro.command_center.ui import views

urlpatterns = [
    path("", views.home, name="pro_home"),
    re_path(r"^ui/?$", views.ui_alias, name="pro_home_ui_alias"),
    path("kiosk", views.kiosk, name="pro_kiosk"),
    path("command-center/data/scene", views.scene_data, name="pro_home_scene"),
    path("command-center/data/posture-formula", views.posture_formula, name="pro_home_formula"),
    path("command-center/why", views.why, name="pro_home_why"),
    path("command-center/drill/<slug:kind>", views.drill, name="pro_home_drill"),
]
