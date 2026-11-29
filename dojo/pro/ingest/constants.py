"""Universal Parser limits, permissions and copy (connectors-import.md "Universal Parser")."""
from django.utils.translation import gettext_lazy as _

FILE_TYPES = ("CSV", "JSON", "XML")
SCAN_TYPE_PREFIX = "Universal Parser - "
LABEL_MAX_LENGTH = 100

VIEW_PERMISSION = "pro_ingest.view_universalparser"
ADD_PERMISSION = "pro_ingest.add_universalparser"
CHANGE_PERMISSION = "pro_ingest.change_universalparser"

UNAVAILABLE_REASON = _("OSS findings have no field for this value.")
IDENTITY_WARNING = _("Findings imported before this change will not match on reimport.")

# Untrusted-file limits. A sample (inspect, preview) is capped at 2 MB as Pro asks; an import at the smaller of
# DD_SCAN_FILE_MAX_SIZE and MAX_IMPORT_BYTES, because JSON and XML are parsed into memory.
MAX_SAMPLE_BYTES = 2 * 1024 * 1024
MAX_IMPORT_BYTES = 50 * 1024 * 1024
MAX_RECORDS = 100_000
MAX_JSON_DEPTH = 64
MAX_XML_DEPTH = 64
MAX_XML_ELEMENTS = 2_000_000
MAX_XML_ATTRIBUTES = 256
MAX_CSV_COLUMNS = 1000
MAX_CSV_FIELD_CHARS = 131_072
MAX_CSV_HEADER_CHARS = 1000
MAX_CSV_CELLS = 10_000_000
MAX_PATH_CHARS = 500
MAX_PATH_SEGMENTS = 32
MAX_MAPPINGS = 200
MAX_FIELDS = 1000
MAX_VALUES_PER_PATH = 100
MAX_LIST_ITEMS = 1000
MAX_TEXT_CHARS = 100_000
MAX_SPLIT_CHARS = 20_000
MAX_CWE = 9_999_999
PREVIEW_LIMIT = 25
PAGE_SIZE = 10

# Smart Upload and Unassigned Findings (connectors-import.md "Smart Upload and Unassigned Findings", P9 9.1)
SMART_UPLOAD_PERMISSION = "pro_ingest.add_smartupload"
UNASSIGNED_VIEW_PERMISSION = "pro_ingest.view_unassignedfinding"
UNASSIGNED_DELETE_PERMISSION = "pro_ingest.delete_unassignedfinding"
SMART_UPLOAD_ENGAGEMENT = "Smart Upload"
# Pro's fixed list: its descriptive label for each OSS scan type (Pro's one OpenVAS entry covers both OSS parsers)
SMART_UPLOAD_SCAN_TYPES = (
    ("Nexpose Scan", _("Nexpose Scan - XML Format")),
    ("Nuclei Scan", _("Nuclei Scan - JSON Format")),
    ("Nmap Scan", _("Nmap Scan - XML Output (Use -oX)")),
    ("OpenVAS Parser", _("OpenVAS Parser - CSV or XML")),
    ("OpenVAS Parser v2", _("OpenVAS Parser v2 - CSV or XML")),
    ("Qualys Scan", _("Qualys Scan - CSV or XML (Asset Data Report)")),
    ("Tenable Scan", _("Tenable Scan - CSV, XML, or .nessus")),
    ("Qualys Infrastructure Scan (WebGUI XML)", _("Qualys Infrastructure Scan (WebGUI XML)")),
)
SMART_UPLOAD_STARTED = _("Smart Import Started: New unassigned findings are being imported.")
# Owner decision 2026-11-29: unrouted findings are kept 30 days, then purged by the nightly beat task
UNASSIGNED_RETENTION_DAYS = 30
PURGE_BATCH = 1000
MAX_HOST_CHARS = 500
MAX_UPLOAD_FINDINGS = MAX_RECORDS
MAX_SELECTED = 500
UNASSIGNED_PAGE_SIZE = 50
# Review fixes (P9 9.1 review): who may create host rules and assign, and the limits splitting and the purge use
HOST_RULE_PERMISSION = "pro_ingest.add_hostassignment"
UNASSIGNED_CHANGE_PERMISSION = "pro_ingest.change_unassignedfinding"
MAX_UPLOAD_PAYLOAD_BYTES = 200 * 1024 * 1024
STALE_UPLOAD_HOURS = 6
MAX_DB_ID = 2**31 - 1
