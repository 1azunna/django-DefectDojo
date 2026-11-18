"""Shared vocabulary of the workflow app (no model imports)."""

TITLE_MAX_LENGTH = 1024  # Pro's MitigationPolicy.title maxLength

# Default-policy backfill: rows are written in chunks of APPLY_CHUNK findings, at most APPLY_MAX_CHUNKS per task run
# (the nightly beat run picks up what a capped run left). One run at a time (cache lock).
APPLY_CHUNK = 1000
APPLY_MAX_CHUNKS = 50
APPLY_LOCK_KEY = "pro_workflow_apply_default_running"
APPLY_LOCK_SECONDS = 1800
# Finding ids one post-import task carries.
IMPORT_TASK_CHUNK = 5000

GENERAL_POLICY_TITLE = "General Mitigation Policy"
