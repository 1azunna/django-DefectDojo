from dojo.pro.custom_fields.api.views import CustomFieldDefinitionViewSet, CustomFieldValueViewSet


def add_urls(router):
    router.register("custom_fields/definitions", CustomFieldDefinitionViewSet, basename="custom_field_definitions")
    router.register("custom_fields/values", CustomFieldValueViewSet, basename="custom_field_values")
    return router
