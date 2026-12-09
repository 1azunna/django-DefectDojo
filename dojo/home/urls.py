from django.urls import re_path

from dojo.home import views

urlpatterns = [
    #  dojo home pages
    re_path(r"^$", views.home, name="home"),
    re_path(r"^dashboard$", views.dashboard, name="dashboard"),
    # Pro: owner decision 2026-12-09, no OSS Support page: its route, view and template are removed in the fork.
]
