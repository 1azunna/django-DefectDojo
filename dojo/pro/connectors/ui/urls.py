from django.urls import path

from dojo.pro.connectors.api.views import DownstreamPushViewSet
from dojo.pro.connectors.mcp import McpEndpoint
from dojo.pro.connectors.ui import downstream_views, views

urlpatterns = [
    path("connections/upstream", views.upstream, name="pro_connectors_upstream"),
    path("connections/upstream/new/<slug:key>", views.upstream_new, name="pro_connectors_upstream_new"),
    path("connections/upstream/edit/<int:cid>", views.upstream_edit, name="pro_connectors_upstream_edit"),
    path("connections/upstream/<int:cid>/delete", views.upstream_delete, name="pro_connectors_upstream_delete"),
    path("connections/upstream/<int:cid>/records", views.upstream_records, name="pro_connectors_upstream_records"),
    path("connections/upstream/<int:cid>/subtype-defaults/apply", views.upstream_apply_subtype_defaults,
         name="pro_connectors_upstream_apply_subtype_defaults"),
    path("connections/upstream/<int:cid>/run/<slug:operation>", views.upstream_run,
         name="pro_connectors_upstream_run"),
    path("connections/upstream/<int:cid>/records/<int:rid>/edit", views.upstream_record_edit,
         name="pro_connectors_upstream_record_edit"),
    path("connections/upstream/<int:cid>/records/<int:rid>/subtypes/<slug:subtype>",
         views.upstream_record_subtype, name="pro_connectors_upstream_record_subtype"),
    path("connections/upstream/<int:cid>/records/<int:rid>/delete", views.upstream_record_delete,
         name="pro_connectors_upstream_record_delete"),
    path("connections/downstream", views.downstream_view, name="pro_connectors_downstream"),
    path("connections/downstream/settings", downstream_views.settings_toggle, name="pro_connectors_downstream_settings"),
    path("connections/downstream/push", downstream_views.push, name="pro_connectors_downstream_push"),
    path("connections/downstream/jira/<int:iid>/mapping/<str:key>/errors", views.downstream_jira_errors,
         name="pro_connectors_downstream_jira_errors"),
    # Ticket Routing via Jira: before the integrators' <slug:type_> routes, which "jira" would otherwise match
    path("connections/downstream/jira/all", views.downstream_jira_routing,
         name="pro_connectors_downstream_jira_routing"),
    path("connections/downstream/jira/<int:iid>/mapping/<str:key>", views.downstream_jira_mapping,
         name="pro_connectors_downstream_jira_mapping"),
    path("connections/downstream/<slug:type_>/all", downstream_views.instances,
         name="pro_connectors_downstream_instances"),
    path("connections/downstream/<slug:type_>/new", downstream_views.connector_new,
         name="pro_connectors_downstream_new"),
    path("connections/downstream/<slug:type_>/<int:iid>/edit", downstream_views.connector_edit,
         name="pro_connectors_downstream_edit"),
    path("connections/downstream/<slug:type_>/<int:iid>/delete", downstream_views.connector_delete,
         name="pro_connectors_downstream_delete"),
    path("connections/downstream/<slug:type_>/<int:iid>/enabled", downstream_views.connector_toggle,
         name="pro_connectors_downstream_toggle"),
    path("connections/downstream/<slug:type_>/<int:iid>/test", downstream_views.connector_test,
         name="pro_connectors_downstream_test"),
    path("connections/downstream/<slug:type_>/<int:iid>/mapping/all", downstream_views.mappings,
         name="pro_connectors_downstream_mappings"),
    path("connections/downstream/<slug:type_>/<int:iid>/mapping/new", downstream_views.mapping_new,
         name="pro_connectors_downstream_mapping_new"),
    path("connections/downstream/<slug:type_>/<int:iid>/mapping/<int:mid>/edit", downstream_views.mapping_edit,
         name="pro_connectors_downstream_mapping_edit"),
    path("connections/downstream/<slug:type_>/<int:iid>/mapping/<int:mid>/delete", downstream_views.mapping_delete,
         name="pro_connectors_downstream_mapping_delete"),
    path("connections/downstream/<slug:type_>/<int:iid>/assignment/new", downstream_views.assignment_new,
         name="pro_connectors_downstream_assignment_new"),
    path("connections/downstream/<slug:type_>/<int:iid>/assignment/<int:aid>/edit", downstream_views.assignment_edit,
         name="pro_connectors_downstream_assignment_edit"),
    path("connections/downstream/<slug:type_>/<int:iid>/assignment/<int:aid>/delete",
         downstream_views.assignment_delete, name="pro_connectors_downstream_assignment_delete"),
    path("import", views.add_findings, name="pro_add_findings"),
    path("import/options", views.add_findings_options, name="pro_add_findings_options"),
    path("external-tools", views.external_tools, name="pro_external_tools"),
    path("ai/mcp-service", views.mcp_service, name="pro_mcp_service"),
    # Token-authenticated (no session). <base>/mcp is the anchored Pro: LOGIN_EXEMPT_URLS line in settings.dist.py;
    # both slash forms are routed because APPEND_SLASH would redirect a POST to the missing one.
    path("mcp", McpEndpoint.as_view(), name="pro_mcp_endpoint"),
    path("mcp/", McpEndpoint.as_view()),
    # The earlier address, kept for clients already configured with it (api/v2/ is left to DRF by the middleware)
    path("api/v2/mcp/", McpEndpoint.as_view(), name="pro_mcp_endpoint_api"),
    path("api/v2/mcp", McpEndpoint.as_view()),
    # Push to Connector for API clients. Token or session authenticated: served under api/v2/, which the login
    # middleware leaves to DRF. Not on the v2 router, whose endpoint tests require full CRUD for every route.
    path("api/v2/pro_downstream_push/", DownstreamPushViewSet.as_view({"post": "create"}), name="pro_downstream_push"),
]
