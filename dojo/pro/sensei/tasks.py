"""Sensei Celery tasks. Arguments are ids only: each task loads its rows and decrypts secrets itself."""
from dojo.celery import app
from dojo.pro.sensei import services


@app.task
def test_connection(run_id, **kwargs):
    services.run_test_connection(run_id)


@app.task
def check_repository(repo_id, **kwargs):
    services.check_repository(repo_id)
