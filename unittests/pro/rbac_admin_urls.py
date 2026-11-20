"""The dojo URLs plus Django admin (off unless DD_DJANGO_ADMIN_ENABLED), for the RBAC tests that delete through admin."""
from django.contrib import admin
from django.urls import path

from dojo.urls import urlpatterns as dojo_urlpatterns

urlpatterns = [path("admin/", admin.site.urls), *dojo_urlpatterns]
