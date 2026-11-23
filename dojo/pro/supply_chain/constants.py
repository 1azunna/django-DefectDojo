"""Shared vocabulary of the supply chain app (no model imports: safe to import anywhere)."""
from django.utils.translation import gettext_lazy as _

# The OSV ecosystems of the OSSF malicious-packages feed (Pro's eight), their Package URL types and labels.
ECOSYSTEMS = ("npm", "PyPI", "Go", "Maven", "crates.io", "RubyGems", "NuGet", "Packagist")
PURL_TYPES = {"npm": "npm", "PyPI": "pypi", "Go": "golang", "Maven": "maven", "crates.io": "cargo",
              "RubyGems": "gem", "NuGet": "nuget", "Packagist": "composer"}
ECOSYSTEM_OF_PURL_TYPE = {purl_type: ecosystem for ecosystem, purl_type in PURL_TYPES.items()}

# Feed: OSV's per-ecosystem archive of every record; only the MAL- members (OSSF malicious-packages) are read.
OSV_BASE_URL = "https://osv-vulnerabilities.storage.googleapis.com"
OSV_RECORD_URL = "https://osv.dev/vulnerability/"
FEED_SOURCE_URL = "https://github.com/ossf/malicious-packages"
FEED_LICENSE = "Apache-2.0"
MALICIOUS_PREFIX = "MAL-"
CONNECT_TIMEOUT = 10
READ_TIMEOUT = 120
MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024        # one ecosystem's archive (npm was 222 MB on 2026-11-23)
MAX_MEMBER_BYTES = 2 * 1024 * 1024            # one OSV record
MAX_DECOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024  # every record read from one archive, together
MAX_RECORDS = 500_000                         # MAL- records of one ecosystem
SYNC_DEADLINE_SECONDS = 30 * 60               # download and parse of every ecosystem of one run, together
SYNC_LOCK_KEY = "pro-supply-chain-sync"
SYNC_LOCK_SECONDS = 2 * 60 * 60
APPLY_BATCH = 1000

# Stored record bounds.
OSV_ID_LENGTH = 64
NAME_LENGTH = 500
SUMMARY_LENGTH = 500
DETAILS_LENGTH = 4000
MAX_VERSIONS = 1000
MAX_RANGES = 50
MAX_ALIASES = 50

# Findings.
SCAN_TYPE = "Supply Chain Security"
ENGAGEMENT_NAME = "Supply Chain Security"
FINDING_SEVERITY = "Critical"
EVALUATION_BATCH = 25

# Licence policies.
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
MAX_LICENSE_ENTRIES = 200
LICENSE_ENTRY_LENGTH = 100
ALLOWED, REVIEW, DENIED = "allowed", "review", "denied"

# Evaluate endpoint.
ALLOW, WARN, BLOCK = "allow", "warn", "block"
MAX_EVALUATE_COMPONENTS = 500
MAX_PURL_LENGTH = 2048
FEED_SYNCED, FEED_NOT_SYNCED, FEED_UNSUPPORTED = "synced", "not_synced", "unsupported"

DISABLED = _("Supply Chain Security is not enabled.")
MAX_POLICIES = 500
MAX_FORM_OPTIONS = 1000
