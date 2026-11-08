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
