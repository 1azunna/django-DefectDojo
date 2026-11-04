"""Sensei Celery tasks. Arguments are ids only: each task loads its rows and decrypts secrets itself."""
from dojo.celery import app
from dojo.pro.sensei import services


@app.task
def test_connection(run_id, **kwargs):
    services.run_test_connection(run_id)


@app.task
def check_repository(repo_id, **kwargs):
    services.check_repository(repo_id)


@app.task(soft_time_limit=900)
def run_fix_agent(fix_id, **kwargs):
    services.run_fix(fix_id)


@app.task
def open_pull_request(fix_id, user_id, **kwargs):
    services.open_pull_request(fix_id, user_id)


@app.task
def sync_pull_requests(**kwargs):
    return services.sync_pull_requests()


@app.task
def prune_runs(**kwargs):
    return services.prune_runs()
