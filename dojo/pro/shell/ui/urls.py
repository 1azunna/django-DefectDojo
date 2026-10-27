from django.urls import re_path

from dojo.pro.shell.ui import views

urlpatterns = [
    re_path(r"^settings/all$", views.settings_all, name="pro_settings_all"),
    re_path(r"^settings/appearance$", views.settings_appearance, name="pro_settings_appearance"),
    re_path(r"^shell/prefs$", views.shell_prefs, name="pro_shell_prefs"),
    re_path(r"^shell/search$", views.shell_search, name="pro_shell_search"),
    re_path(r"^shell/language$", views.shell_language, name="pro_shell_language"),
]
