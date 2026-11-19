from django.urls import path

from dojo.pro.custom_fields.ui import views

urlpatterns = [
    path("settings/custom-fields", views.settings_page, name="pro_custom_fields"),
    path("settings/custom-fields/add", views.definition_add, name="pro_custom_field_add"),
    path("settings/custom-fields/<int:definition_id>/edit", views.definition_edit, name="pro_custom_field_edit"),
    path("settings/custom-fields/<int:definition_id>/delete", views.definition_delete, name="pro_custom_field_delete"),
    path("custom-fields/<str:entity_key>/<int:object_id>", views.record_save, name="pro_custom_fields_edit"),
]
