"""Sensei Celery tasks. Arguments are ids only: each task loads its rows and decrypts secrets itself."""
from dojo.celery import app
from dojo.pro.read_only import ProTask
from dojo.pro.sensei import advisor, services, threat_model


@app.task(base=ProTask)
def test_connection(run_id, **kwargs):
    services.run_test_connection(run_id)


@app.task(base=ProTask)
def check_repository(repo_id, **kwargs):
    services.check_repository(repo_id)


@app.task(base=ProTask, soft_time_limit=900)
def run_fix_agent(fix_id, **kwargs):
    services.run_fix(fix_id)


@app.task(base=ProTask)
def open_pull_request(fix_id, user_id, **kwargs):
    services.open_pull_request(fix_id, user_id)


@app.task(base=ProTask)
def sync_pull_requests(**kwargs):
    return services.sync_pull_requests()


@app.task(base=ProTask)
def prune_runs(**kwargs):
    return services.prune_runs()


@app.task(base=ProTask, soft_time_limit=600)
def run_advisor(analysis_id, **kwargs):
    advisor.run_analysis(analysis_id)


@app.task(base=ProTask, soft_time_limit=1800)
def run_threat_model(version_id, **kwargs):
    threat_model.run_version(version_id)
