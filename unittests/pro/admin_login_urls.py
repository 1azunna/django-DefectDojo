"""Test URLconf: this instance's URLs plus Django admin, mounted as dojo/urls.py does when DD_DJANGO_ADMIN_ENABLED."""
from django.contrib import admin
from django.urls import re_path

from dojo.urls import urlpatterns as dojo_urlpatterns

urlpatterns = [*dojo_urlpatterns, re_path(r"^admin/", admin.site.urls)]
