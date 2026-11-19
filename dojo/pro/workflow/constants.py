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

# Dedupe Pools
POOL_NAME_MAX_LENGTH = 255
# Apply Now and Reset External Links: refused above this many findings in scope (the count is reported).
DEDUPE_APPLY_CAP = 10_000
# Findings one deduplication batch of Apply Now carries (as the post-import batches do).
DEDUPE_APPLY_CHUNK = 1000
# A preview's acknowledgement is accepted for this long, and only while the pool is as it was.
DEDUPE_ACK_MAX_AGE = 3600
DEDUPE_ACK_SALT = "pro.workflow.dedupe_pool"
# One Apply Now / Reset External Links run per pool at a time: the submit takes the pool, the run gives it back (or it
# lapses after this long, should the queued run never start). Each acknowledgement is accepted once.
DEDUPE_RUN_LOCK_SECONDS = 3600
DEDUPE_RUN_LOCK_KEY = "pro_dedupe_pool_run_{pool}"
DEDUPE_ACK_USED_KEY = "pro_dedupe_pool_ack_used_{nonce}"
