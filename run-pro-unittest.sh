#!/usr/bin/env bash
# Run Django tests in the dev uwsgi container against a PRIVATE test database (test_dd_<key>), an
# in-memory Celery broker and a LocMem cache. Parallel runs never share test_defectdojo, and tests never
# dispatch tasks to the real Celery worker.
#
# Why not ./run-unittest.sh: inside the dev container DD_DATABASE_URL takes precedence over
# DD_TEST_DATABASE_NAME, so every run would share one test database.
#
# Usage: ./run-pro-unittest.sh <db_key> <test label> [<test label> ...]
#   ./run-pro-unittest.sh rem unittests.pro.test_remediation_engine
#   ./run-pro-unittest.sh all unittests.pro
# The first run for a key creates test_dd_<key> with a full migrate (allow several minutes); later runs
# reuse it (--keepdb). The dev stack must be up (docker compose up).
# RBAC on (dojo/pro/rbac/testing.py): DD_PRO_RBAC_ENABLED=True ./run-pro-unittest.sh rbacon unittests.authorization
#   forwards the setting to this test process only (the running stack is untouched) and switches upstream test
#   classes over after their set-up. Use a separate key.
set -euo pipefail

if [[ $# -lt 2 ]]; then
  sed -n '2,17p' "$0"
  exit 1
fi
key="$1"; shift
cd "$(dirname "$0")"
rbac="${DD_PRO_RBAC_ENABLED:-}"
runner=""
if [[ -n "$rbac" ]]; then runner="--testrunner dojo.pro.rbac.testing.SwitchedOverTestRunner"; fi
docker compose exec -T -e DD_PRO_RBAC_ENABLED="$rbac" uwsgi bash -c '
url="$DD_DATABASE_URL"; rest="${url#*://}"; creds="${rest%%@*}"; hostpart="${rest#*@}";
export DD_DATABASE_USER="${creds%%:*}" DD_DATABASE_PASSWORD="${creds#*:}" DD_DATABASE_HOST="${hostpart%%:*}";
hp="${hostpart#*:}"; export DD_DATABASE_PORT="${hp%%/*}" DD_DATABASE_NAME="${hp#*/}";
unset DD_DATABASE_URL;
export DD_TEST_DATABASE_NAME=test_dd_'"$key"' DD_CELERY_BROKER_URL= DD_CELERY_BROKER_SCHEME=memory DD_CELERY_BROKER_PATH= DD_CACHE_URL=;
python manage.py test '"$*"' '"$runner"' -v2 --keepdb 2>&1 | grep -v " DEBUG "'
