from django.urls import re_path

from dojo.pro.shell.ui import defaults_views, form_config_views, preset_views, views

urlpatterns = [
    re_path(r"^settings/all$", views.settings_all, name="pro_settings_all"),
    re_path(r"^settings/appearance$", views.settings_appearance, name="pro_settings_appearance"),
    re_path(r"^settings/appearance/colors$", views.settings_appearance_colors, name="pro_settings_appearance_colors"),
    re_path(r"^settings/sidebar-preferences$", preset_views.sidebar_presets, name="pro_sidebar_presets"),
    re_path(r"^settings/sidebar-preferences/use$", preset_views.sidebar_preset_use, name="pro_sidebar_preset_use"),
    re_path(r"^settings/sidebar-preferences/(?P<preset_id>\d+)$", preset_views.sidebar_preset,
            name="pro_sidebar_preset"),
    re_path(r"^settings/sidebar-preferences/(?P<preset_id>\d+)/delete$", preset_views.sidebar_preset_delete,
            name="pro_sidebar_preset_delete"),
    re_path(r"^settings/sidebar-preferences/(?P<preset_id>\d+)/duplicate$", preset_views.sidebar_preset_duplicate,
            name="pro_sidebar_preset_duplicate"),
    re_path(r"^settings/form-configuration$", form_config_views.form_configuration, name="pro_form_configuration"),
    re_path(r"^settings/layout-defaults$", defaults_views.layout_defaults, name="pro_layout_defaults"),
    re_path(r"^settings/layout-defaults/profiles/new$", defaults_views.default_profile_create,
            name="pro_default_profile_create"),
    re_path(r"^settings/layout-defaults/profiles/(?P<profile_id>\d+)$", defaults_views.default_profile,
            name="pro_default_profile"),
    re_path(r"^settings/layout-defaults/profiles/(?P<profile_id>\d+)/delete$", defaults_views.default_profile_delete,
            name="pro_default_profile_delete"),
    re_path(r"^settings/layout-defaults/profiles/(?P<profile_id>\d+)/move$", defaults_views.default_profile_move,
            name="pro_default_profile_move"),
    re_path(r"^landing$", defaults_views.landing, name="pro_landing"),
    re_path(r"^shell/prefs$", views.shell_prefs, name="pro_shell_prefs"),
    re_path(r"^shell/search$", views.shell_search, name="pro_shell_search"),
    re_path(r"^shell/language$", views.shell_language, name="pro_shell_language"),
    re_path(r"^shell/whats-new$", views.whats_new_panel, name="pro_shell_whats_new"),
]
