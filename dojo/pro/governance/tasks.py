"""Celery tasks of the governance app. No periodic (beat) task is needed."""
import logging

from dojo.celery import app
from dojo.pro.read_only import ProTask

logger = logging.getLogger(__name__)


@app.task(base=ProTask)
def record_import_usage(*, test_id, product_id, test_import_id, reimport, user_id, counts, timestamp,
                        duration_ms=None, **kwargs):
    """Write the usage record of one landed import/reimport (idempotent per Test_Import)."""
    from dojo.pro.governance.services import record_import_usage as record  # noqa: PLC0415 -- app registry

    record_id = record(test_id=test_id, product_id=product_id, test_import_id=test_import_id, reimport=reimport,
                       user_id=user_id, counts=counts, timestamp=timestamp, duration_ms=duration_ms)
    logger.debug("Usage record %s written for test %s", record_id, test_id)
    return record_id


@app.task(base=ProTask)
def send_test_email(user_id, **kwargs):
    """Email Settings' Test Connection: one message to the requesting superuser's own address (see mail.py)."""
    from dojo.pro.governance import mail  # noqa: PLC0415 -- app registry

    return mail.send_test_email(user_id)
