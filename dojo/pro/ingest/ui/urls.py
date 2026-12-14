from django.urls import re_path

from dojo.pro.api_routes import api_v2_routes
from dojo.pro.ingest.api.views import UniversalParserViewSet
from dojo.pro.ingest.ui import smart_upload_views, views

urlpatterns = [
    re_path(r"^universal-parser/all$", views.parsers, name="pro_universal_parsers"),
    re_path(r"^universal-parser/new$", views.new_parser, name="pro_universal_parser_new"),
    re_path(r"^universal-parser/inspect$", views.inspect_file, name="pro_universal_parser_inspect"),
    re_path(r"^universal-parser/preview$", views.preview, name="pro_universal_parser_preview"),
    re_path(r"^universal-parser/(?P<pid>\d+)$", views.edit_parser, name="pro_universal_parser"),
    re_path(r"^universal-parser/(?P<pid>\d+)/impact$", views.impact, name="pro_universal_parser_impact"),
    re_path(r"^universal-parser/(?P<pid>\d+)/toggle$", views.toggle, name="pro_universal_parser_toggle"),
    re_path(r"^universal-parser/(?P<pid>\d+)/import$", views.import_view, name="pro_universal_parser_import"),
    re_path(r"^smart-upload/import$", smart_upload_views.upload, name="pro_smart_upload"),
    re_path(r"^smart-upload/findings$", smart_upload_views.unassigned_findings, name="pro_unassigned_findings"),
    re_path(r"^smart-upload/findings/assign$", smart_upload_views.assign, name="pro_unassigned_findings_assign"),
    re_path(r"^smart-upload/findings/disregard$", smart_upload_views.disregard,
            name="pro_unassigned_findings_disregard"),
    re_path(r"^smart-upload/assignments$", smart_upload_views.host_assignments, name="pro_host_assignments"),
    re_path(r"^smart-upload/assignments/(?P<rid>\d+)/remove$", smart_upload_views.remove_host_assignment,
            name="pro_host_assignment_remove"),
    # Token or session authenticated, off the v2 router (dojo/pro/api_routes.py)
    *api_v2_routes("pro_universal_parsers", UniversalParserViewSet, "pro_universal_parsers_api"),
]
