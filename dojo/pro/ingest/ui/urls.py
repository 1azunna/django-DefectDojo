from django.urls import re_path

from dojo.pro.ingest.ui import views

urlpatterns = [
    re_path(r"^universal-parser/all$", views.parsers, name="pro_universal_parsers"),
    re_path(r"^universal-parser/new$", views.new_parser, name="pro_universal_parser_new"),
    re_path(r"^universal-parser/inspect$", views.inspect_file, name="pro_universal_parser_inspect"),
    re_path(r"^universal-parser/preview$", views.preview, name="pro_universal_parser_preview"),
    re_path(r"^universal-parser/(?P<pid>\d+)$", views.edit_parser, name="pro_universal_parser"),
    re_path(r"^universal-parser/(?P<pid>\d+)/impact$", views.impact, name="pro_universal_parser_impact"),
    re_path(r"^universal-parser/(?P<pid>\d+)/toggle$", views.toggle, name="pro_universal_parser_toggle"),
    re_path(r"^universal-parser/(?P<pid>\d+)/import$", views.import_view, name="pro_universal_parser_import"),
]
