from django.urls import path

from dojo.pro.connectors.mcp import McpEndpoint
from dojo.pro.connectors.ui import views

urlpatterns = [
    path("connections/upstream", views.upstream, name="pro_connectors_upstream"),
    path("connections/upstream/new/<slug:key>", views.upstream_new, name="pro_connectors_upstream_new"),
    path("connections/upstream/edit/<int:cid>", views.upstream_edit, name="pro_connectors_upstream_edit"),
    path("connections/upstream/<int:cid>/delete", views.upstream_delete, name="pro_connectors_upstream_delete"),
    path("connections/upstream/<int:cid>/records", views.upstream_records, name="pro_connectors_upstream_records"),
    path("connections/upstream/<int:cid>/run/<slug:operation>", views.upstream_run,
         name="pro_connectors_upstream_run"),
    path("connections/upstream/<int:cid>/records/add", views.upstream_record_add,
         name="pro_connectors_upstream_record_add"),
    path("connections/upstream/<int:cid>/records/<int:rid>/edit", views.upstream_record_edit,
         name="pro_connectors_upstream_record_edit"),
    path("connections/upstream/<int:cid>/records/<int:rid>/subtypes/<slug:subtype>",
         views.upstream_record_subtype, name="pro_connectors_upstream_record_subtype"),
    path("connections/upstream/<int:cid>/records/<int:rid>/delete", views.upstream_record_delete,
         name="pro_connectors_upstream_record_delete"),
    path("connections/downstream", views.downstream_view, name="pro_connectors_downstream"),
    path("import", views.add_findings, name="pro_add_findings"),
    path("import/options", views.add_findings_options, name="pro_add_findings_options"),
    path("ai/mcp-service", views.mcp_service, name="pro_mcp_service"),
    # Token-authenticated (no session): served under api/v2/, which the login middleware leaves to DRF
    path("api/v2/mcp/", McpEndpoint.as_view(), name="pro_mcp_endpoint"),
    path("api/v2/mcp", McpEndpoint.as_view()),
]
