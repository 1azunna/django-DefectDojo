from django.utils.translation import gettext_lazy as _

# request.session["pro_mfa"]: where this session stands with the second factor (see middleware.py)
SESSION_STATE = "pro_mfa"
CHALLENGE = "challenge"
SETUP = "setup"
OK = "ok"
# For an "ok" session: the MFA stamp it was evaluated against (mfa.settings_stamp), and for one that passed the second
# factor, the device it passed it with
SESSION_STAMP = "pro_mfa_stamp"
SESSION_DEVICE = "pro_mfa_device"
SESSION_FAILURES = "pro_mfa_failures"
SESSION_PENDING_SECRET = "pro_mfa_pending"  # noqa: S105 -- a session key name; the value is encrypted (set-up only)

MAX_CHALLENGE_FAILURES = 5  # wrong codes before the challenge logs the session out
RECOVERY_CODE_COUNT = 10
RECOVERY_CODE_LENGTH = 10
RECOVERY_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"  # base32
RECOVERY_HMAC_SALT = "pro.identity.mfa.recovery"
RATE_LIMIT_GROUP = "pro.identity.mfa"
ISSUER = "DefectDojo"
SETTINGS_CACHE_KEY = "dojo.pro.identity.mfa_settings"

# Views MFAMiddleware dispatches itself for a session that still owes the second factor
CHALLENGE_VIEWS = ("pro_mfa_challenge", "logout")
SETUP_VIEWS = ("pro_mfa_forced_setup", "pro_mfa_setup", "pro_mfa_verify", "logout")

MFA_REQUIRED = _("Multi-factor authentication required.")
TOKEN_REFUSAL = _("Unable to log in with provided credentials.")
BASIC_REFUSAL = _("Basic authentication is not available for accounts with multi-factor authentication. "
                  "Use an API token.")
WRONG_CODE = _("That code is not valid. Try again.")
TOO_MANY = _("Too many attempts. Wait a minute and try again.")
WRONG_PASSWORD = _("Your current password is not correct.")

# SSO sign-in throttling (django-ratelimit, as the password login and the MFA challenge): begin and complete together
# per client address (REMOTE_ADDR; X-Forwarded-For is the client's to set), and complete per provider and client
# address. No bucket is shared by all clients: one client could exhaust it and lock out every user of the provider.
# A request over either limit gets 429 before the identity provider is called. DD_RATE_LIMITER_RATE (5/m) counts one
# username's password attempts; an office behind one NAT address needs more for sign-ins.
SSO_RATE_PER_IP = "20/m"
SSO_RATE_PER_PROVIDER = "10/m"  # per provider and client address
SSO_RATE_GROUP_IP = "pro.identity.sso.ip"
SSO_RATE_GROUP_PROVIDER = "pro.identity.sso.provider"
SSO_TOO_MANY = _("Too many sign-in attempts. Wait a minute and try again.")

# Login attempt ledger (ledger.py): how long a debug capture stays on, how long attempts are kept, and the page sizes
# of the Login Attempts card
CAPTURE_MINUTES = 60
ATTEMPT_RETENTION_DAYS = 90
ATTEMPTS_PAGE_SIZE = 25
ATTEMPTS_MAX_PAGE_SIZE = 100
PURGE_BATCH = 5000

# Service users (P4 4.1): API-only accounts holding one token "ddsu_<lookup>_<secret>". Only the lookup (12 letters and
# digits, to find the row) and the SHA-256 of the whole token are stored; the secret is 256 random bits
SERVICE_TOKEN_PREFIX = "ddsu"  # noqa: S105 -- a token prefix, not a token
SERVICE_TOKEN_KEYWORD = "token"  # noqa: S105 -- the Authorization keyword, as for OSS tokens
SERVICE_LOOKUP_LENGTH = 12
SERVICE_SECRET_BYTES = 32
SERVICE_USERNAME_PREFIX = "svc-"
SERVICE_EXPIRY_CHOICES = (30, 60, 90, 180)  # days; None is No Expiration
SERVICE_DEFAULT_EXPIRY_DAYS = 90
SERVICE_EXPIRING_SOON_DAYS = 14
SERVICE_LAST_USED_RESOLUTION_SECONDS = 60
# Failed service tokens per client address (REMOTE_ADDR); PRO_SERVICE_USER_FAILURE_RATE overrides it. Over the limit,
# every service token from that address gets 429 until the window passes, before any database read
SERVICE_TOKEN_FAILURE_RATE = "30/m"  # noqa: S105 -- a rate, not a token
SERVICE_TOKEN_RATE_GROUP = "pro.identity.service_token"  # noqa: S105 -- a rate-limit group, not a token
SERVICE_INVALID_TOKEN = _("Invalid token.")
SERVICE_INACTIVE = _("User inactive or deleted.")
SERVICE_EXPIRED = _("API token has expired.")
SERVICE_SIGN_IN_REFUSED = _("Service users cannot sign in. They use their API token only.")
SERVICE_OSS_TOKEN_REFUSED = _("Service users authenticate only with their own token, from the Service Users page.")

# SCIM 2.0 provisioning (P4 4.6, BETA; scim/). Tokens "ddscim_<lookup>_<secret>": only the lookup and the SHA-256 of the
# whole token are stored. Rates: every request per client address (REMOTE_ADDR) before the token is looked up, and
# authenticated requests per token; PRO_SCIM_RATE_PER_ADDRESS / PRO_SCIM_RATE_PER_TOKEN override them
SCIM_TOKEN_PREFIX = "ddscim"  # noqa: S105 -- a token prefix, not a token
SCIM_LOOKUP_LENGTH = 12
SCIM_SECRET_BYTES = 32
SCIM_RATE_PER_ADDRESS = "300/m"
SCIM_FAILURE_RATE = "30/m"  # refused tokens per client address; PRO_SCIM_FAILURE_RATE overrides it
SCIM_RATE_PER_TOKEN = "600/m"  # noqa: S105 -- a rate, not a token
SCIM_RATE_GROUP_ADDRESS = "pro.identity.scim.ip"
SCIM_RATE_GROUP_TOKEN = "pro.identity.scim.token"  # noqa: S105 -- a rate-limit group, not a token
SCIM_MAX_BODY = 64 * 1024  # bytes
SCIM_MAX_DEPTH = 8
SCIM_MAX_VALUES = 2000
SCIM_MAX_OPERATIONS = 100  # per PATCH
SCIM_DEFAULT_COUNT = 100
SCIM_MAX_COUNT = 200  # hard maximum page size (ServiceProviderConfig filter.maxResults)
SCIM_LAST_USED_RESOLUTION_SECONDS = 60
SCIM_RETRY_AFTER_SECONDS = 60
