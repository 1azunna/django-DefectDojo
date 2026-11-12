"""Every Pro beat entry can be sent the way celery beat sends it."""
from celery.result import AsyncResult
from django.conf import settings
from django.utils.module_loading import import_string

from dojo.celery import app
from unittests.dojo_test_case import DojoTestCase


class ProBeatScheduleTest(DojoTestCase):

    def test_every_pro_beat_entry_is_accepted_at_send_time(self):
        # Beat calls task.apply_async(args, kwargs); dojo.celery's DojoAsyncTask.apply_async adds async_user_id,
        # and Celery checks the arguments against the task's signature before the message leaves.
        self.assertFalse(app.conf.task_always_eager)
        entries = {key: entry for key, entry in settings.CELERY_BEAT_SCHEDULE.items() if key.startswith("pro-")}
        self.assertIn("pro-posture-ledger-daily", entries)
        self.assertEqual("dojo.pro.sensei.tasks.poll_github_app_installations",
                         entries["pro-sensei-github-app-poll"]["task"])
        for key, entry in entries.items():
            with self.subTest(entry=key):
                task = import_string(entry["task"])
                self.assertEqual(entry["task"], task.name)
                result = task.apply_async(entry.get("args", ()), entry.get("kwargs", {}), **entry.get("options", {}))
                self.assertIsInstance(result, AsyncResult)
