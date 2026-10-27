from django.urls import path

from dojo.pro.diagnostics.ui import views

urlpatterns = [
    path("diagnostics/all", views.diagnostics_list, name="pro_diagnostics"),
]
