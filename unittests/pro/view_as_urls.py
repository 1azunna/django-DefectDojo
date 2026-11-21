"""
The dojo URLs plus five GET views with side effects, for the View As tests (test_rbac_view_as): one writes, one
swallows the refusal of its write, one writes while its body streams, one queues a Celery task, one writes through a
raw cursor in a parenthesised data-modifying WITH. Each stands in for an OSS or Pro GET handler that writes.
"""
from django.db import connection
from django.http import HttpResponse, StreamingHttpResponse
from django.urls import path

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.models import Finding
from dojo.tasks import clear_sessions
from dojo.urls import urlpatterns as dojo_urlpatterns


def get_that_writes(request, fid):
    Finding.objects.filter(pk=fid).update(title="written by a GET")
    return HttpResponse("written")


def get_that_swallows(request, fid):
    try:
        Finding.objects.filter(pk=fid).update(title="written by a GET")
    except Exception:
        return HttpResponse("swallowed")
    return HttpResponse("written")


def get_that_streams(request, fid):
    def rows():
        yield "first\n"
        Finding.objects.filter(pk=fid).update(title="written while streaming")
        yield "second\n"
    return StreamingHttpResponse(rows())


def get_that_writes_raw(request, fid):
    with connection.cursor() as cursor:
        cursor.execute("(WITH w AS (UPDATE dojo_finding SET title = 'written by a raw GET' WHERE id = %s RETURNING 1) "
                       "SELECT * FROM w)", [fid])
    return HttpResponse("written")


def get_that_queues(request):
    dojo_dispatch_task(clear_sessions, force_async=True)
    return HttpResponse("queued")


urlpatterns = [
    path("view-as-test/write/<int:fid>", get_that_writes, name="view_as_test_write"),
    path("view-as-test/swallow/<int:fid>", get_that_swallows, name="view_as_test_swallow"),
    path("view-as-test/stream/<int:fid>", get_that_streams, name="view_as_test_stream"),
    path("view-as-test/raw/<int:fid>", get_that_writes_raw, name="view_as_test_raw"),
    path("view-as-test/queue", get_that_queues, name="view_as_test_queue"),
    *dojo_urlpatterns,
]
