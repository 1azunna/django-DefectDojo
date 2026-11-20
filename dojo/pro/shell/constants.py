"""Constants shared by the shell's registry, preference store and views."""

# Key under UserContactInfo.user_state_details that holds the shell preferences.
PREFS_KEY = "shell"

# The Pinned block folds like a section; its key is stored in collapsed_sections next to theirs (as in Pro).
PINNED_SECTION_KEY = "pinned"

THEME_SYSTEM = "system"
THEME_LIGHT = "light"
THEME_DARK = "dark"
THEMES = (THEME_SYSTEM, THEME_LIGHT, THEME_DARK)

MAX_PINS = 30
MAX_PIN_QUERY_KEYS = 10
MAX_PIN_VALUE_LENGTH = 200
MAX_PIN_PATH_LENGTH = 512

# Sidebar presets (P5 5.3)
MAX_PERSONAL_PRESETS = 25  # per user
MAX_SHARED_PRESETS = 50
MAX_PRESET_NAME_LENGTH = 100
MAX_PRESET_DESCRIPTION_LENGTH = 500

# Lifecycle tags a nav item may carry (rendered as dd-tag--<tag>).
TAG_NEW = "new"
TAG_BETA = "beta"
TAG_LOCKED = "locked"
TAG_LEGACY = "legacy"
TAG_DEPRECATED = "deprecated"
TAGS = (TAG_NEW, TAG_BETA, TAG_LOCKED, TAG_LEGACY, TAG_DEPRECATED)

# Quick search (command palette, Search mode).
# "location" is searched only while the Locations feature is on (queries.search_types).
SEARCH_TYPES = ("finding", "asset", "organization", "engagement", "test", "location")
SEARCH_MIN_QUERY = 2
SEARCH_MAX_QUERY = 200
SEARCH_DEFAULT_LIMIT = 12
SEARCH_MAX_LIMIT = 50
SEARCH_DEFAULT_PER_TYPE = 4
SEARCH_MAX_PER_TYPE = 20
SEARCH_RATE_PER_MINUTE = 120

# Appearance instance colours (P5 5.6): the dojo.caching key of the saved singleton, and the largest change body.
INSTANCE_THEME_CACHE_KEY = "pro_shell.instance_theme"
MAX_APPEARANCE_BODY = 4 * 1024

# Instance Defaults and Default Profiles (P5 5.1), Default Landing Page (P5 5.2)
UI_DEFAULTS_CACHE_KEY = "pro_shell.ui_defaults"
MAX_DEFAULT_PROFILES = 50
MAX_PROFILE_USERS = 200
MAX_PROFILE_NAME_LENGTH = 100
MAX_PROFILE_DESCRIPTION_LENGTH = 500
MAX_LANDING_KEY_LENGTH = 100
MAX_DEFAULTS_BODY = 32 * 1024
CUSTOMIZATION_INHERIT = "inherit"
CUSTOMIZATION_ALLOWED = "allowed"
CUSTOMIZATION_RESTRICTED = "restricted"
CUSTOMIZATION_CHOICES = (CUSTOMIZATION_INHERIT, CUSTOMIZATION_ALLOWED, CUSTOMIZATION_RESTRICTED)
# Seconds after sign-in during which the first visit to Home sends the user to their landing page.
LANDING_AFTER_LOGIN_SECONDS = 120
LANDING_SESSION_KEY = "pro_landing_after_login"

# Form Configuration (P5 5.4)
FORM_CONFIG_CACHE_KEY = "pro_shell.form_configurations"
MAX_FORM_CONFIG_BODY = 32 * 1024
MAX_FORM_LABEL_LENGTH = 100
MAX_FORM_HELP_LENGTH = 300
MAX_FORM_DEFAULT_LENGTH = 1000
