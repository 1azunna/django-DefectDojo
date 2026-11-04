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
