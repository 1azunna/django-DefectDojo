# Identity and access: MFA, SSO providers, login settings, groups/roles, audit and usage log gaps

In Pro this area is **Connect › Authorization** (Providers, Login Settings, MFA Settings), **Settings › Users &
Permissions** (Users, Groups, Roles) and **Settings › Operations** (Audit Logs, Usage Logs). This fork already has
`dojo/pro/governance/` (label `pro_governance`): Audit Logs over upstream's pghistory event stream (`audit.py`, URL
`pro_audit_log`), the Usage Log over `UsageRecord` written by the post-import hook (`models.py`, `signals.py`,
`services.py`, URL `pro_usage_log`), a Login Settings page that is read-only apart from the password policy
(`pro_login_settings`) and a provider gallery that only reports backends configured in Django settings
(`pro_authorization_providers`). OSS runs legacy authorization (`dojo/authorization/authorization.py` docstring); the
RBAC tables are `managed=False` shells (`dojo/authorization/models.py`). Upstream's removed SSO stack is readable with
`git show 952a56d13^:dojo/sso/<file>.py`. The features below close the audit and usage gaps inside `governance`, make
Login Settings editable there, and add a new app `dojo/pro/identity/` (label `pro_identity`) for MFA, SSO provider
configuration and the login-attempt ledger. RBAC (Roles and Groups) waits on an owner decision. In every **Build**
list, a file, model, function, URL name or test that is not cited under **Current state** is new. The OAuth, LDAP and
SCIM forms and the MFA set-up screens were not captured from the live demo; their spec below comes from Pro's
first-party docs shipped in this repo (`docs/content/admin/sso/PRO__*.md`,
`docs/content/admin/user_management/PRO__mfa.md`), which also hold the IdP-side prerequisites if you need them.

**New app, created by whichever identity feature is built first** (normally MFA): `dojo/pro/identity/` with
`__init__.py`, `apps.py` (`IdentityConfig`, `name="dojo.pro.identity"`, `label="pro_identity"`,
`verbose_name="Pro: Identity"`), `models.py`, `migrations/`, `ui/urls.py`, `ui/views.py`, `ui/forms.py`,
`api/urls.py` (`def add_urls(router): return router`, like `dojo/pro/governance/api/urls.py`), templates in
`dojo/templates/pro/identity/`, JS in `dojo/static/dojo/js/pro/identity.js`, tests in
`unittests/pro/test_identity_*.py`. Register it in `INSTALLED_APPS` right after `"dojo.pro.governance"`
(`dojo/settings/settings.dist.py:929`) and add `"identity"` to `PRO_APPS` in `dojo/pro/urls.py`.

**Audit trail for new settings models.** Track every new settings/config model of this area with pghistory, using
the same `pghistory.track(InsertEvent(), UpdateEvent(condition=AnyChange(exclude_auto=True)), DeleteEvent(),
exclude=[<secret fields>])` shape as `dojo/auditlog/services.py:173-186`. `dojo.pro.governance.audit._registry()`
discovers every pghistory event model, so the changes appear in Audit Logs with no further work, and upstream's
`pgtrigger enable/disable` and flush cover them.

## Feature index

| Feature | Priority | Size | Depends on | Owner decision needed |
|---|---|---|---|---|
| Audit Log: sign-in attribution and deleted-user names | P1 | S | none | no |
| Multi-Factor Authentication (TOTP) | P1 | L | none | no (adds two small pure-Python dependencies, `pyotp` and `qrcode`) |
| Editable Login Settings | P1 | M | none | yes: who may use the password form via `?force_login_form` when password login is off |
| Usage Log: bulk finding deletes | P2 | S | none | no |
| Usage Log: failed imports and Show Errors | P2 | M | Failed imports in Diagnostics (`prioritization.md`; it owns the import-failure hook) | no |
| Login attempt ledger | P2 | M | none (creates the `identity` app if MFA has not) | no |
| SSO core with OIDC and OAuth 2.0 providers | P2 | L | Login attempt ledger; Editable Login Settings | yes: new dependencies; IdPs on private networks; rule for linking existing accounts |
| SAML 2.0 provider | P2 | L | SSO core | yes: `djangosaml2` dependency; SP key pair source |
| RBAC mode with Roles and Groups pages | P3 | L | none (SSO group mapping and default group build on it) | yes: whether to change permission semantics at all, and how |
| LDAP provider (BETA) | P3 | M | SSO core | yes: `python-ldap` and its system libraries |
| SCIM provisioning (BETA) | P3 | L | SSO core; group sync needs RBAC mode | yes: library or hand-built endpoints; a login-exempt `scim/v2/` path |

## Audit Log: sign-in attribution and deleted-user names

**Pro reference.** A sign-in appears as a `Dojo_User` **Update** row whose Changes cell is `last_login: <old> to <new>`
and whose **User** cell is the user who signed in, rendered like every other user cell: `First Last (username)`,
linked to the user page. Pro's row contract carries it as `user: {id, username, first_name, last_name}`. A user
reference that no longer resolves still shows a person, not a bare id.

**Current state.** `dojo/pro/governance/audit.py::hydrate` takes the actor from `pgh_context.metadata["user"]`; one
`Dojo_User` query resolves names (`audit.py:450`), and an id with no row renders `#<id>` (`audit.py:471-472`).
Upstream's `PgHistoryMiddleware` (`dojo/middleware.py:282-299`) fills the context from `request.user`, which is still
anonymous while Django's `update_last_login` saves, so sign-ins render as "System"
(`dojo/templates/pro/governance/audit_log.html:156`, `_audit_event.html:5`). The User filter
(`_table_queryset`, `pgh_context__metadata__user__in`) cannot find them. `Dojo_User` is tracked with
`exclude=["password"]` (`dojo/auditlog/services.py:173-186`), so its event table (registry key `"dojo_user"`) holds
the last known name of a deleted user.

**Build.**
1. `constants.py`: `AUDIT_SIGN_IN_FIELD = "last_login"`.
2. `audit.py::hydrate`: a `dojo_user` **update** event with no context user whose changes include `last_login` is a
   sign-in (Django's `update_last_login` is the only writer of `last_login` and saves with
   `update_fields=["last_login"]`). Set `row.user_id = row.object_id` and a new `AuditRow.sign_in: bool = False` field
   to `True`. Decide this in the first pass, before the single `Dojo_User` lookup, so that lookup stays one query.
3. Deleted users: for ids missing from that lookup, run one query on the `dojo_user` event model:
   `.filter(pgh_obj_id__in=missing).order_by("pgh_obj_id", "-pgh_id").distinct("pgh_obj_id").values("pgh_obj_id",
   "username", "first_name", "last_name")`, and display `First Last (username)` with no link and the title
   "This user has been deleted". Fall back to `#<id>` only when no snapshot exists.
4. `_table_queryset`: when the user filter is set and the model key is `dojo_user`, OR in sign-ins:
   `Q(pgh_obj_id__in=user_ids, pgh_label="update", pgh_context__metadata__user__isnull=True)` combined with the
   existing `_IsDistinctFrom` previous-row comparison on `last_login`.
5. Templates: on sign-in rows keep the normal user link and add the title "Recorded when this user signed in". The
   CSV export (`_audit_csv_rows`) uses the same `user_display`.

**Done when.**
- `unittests/pro/test_governance_audit.py` gains and passes: `test_sign_in_is_attributed_to_the_user` (POST to
  `login` with a test user, then the newest `dojo_user` row has that user), `test_user_filter_finds_sign_ins`,
  `test_deleted_user_shows_last_known_name`, `test_unattributed_update_still_shows_system` (a `Dojo_User` change made
  outside a request with no `last_login` change).
- `test_hydrate_query_budget_is_independent_of_page_size` still passes; the budget grows by at most one query, and
  only when a page references a deleted user.
- Unscoped access is unchanged: `pro_audit_log` still 403s for a non-staff user (`AuditViewTest` in the same file).
- Row matches Pro's User cell in light and dark themes; `uvx ruff@0.16.10 check --config ruff.toml dojo/pro unittests/pro`,
  `manage.py check` and `makemigrations --check` clean (no migration).

**Watch for.** Attribute at display time; do not reorder `user_logged_in` receivers or patch `update_last_login` to
inject pghistory context. A `dojo_user` row with other changed fields and no context user is genuine system work and
stays "System".

## Multi-Factor Authentication (TOTP)

**Pro reference.**
- Route `/ui/settings/mfa`, sidebar **Connect › Authorization › MFA Settings**, open to every signed-in user.
- Contracts: `GET mfa_settings/initial` → `{mfa_enabled: bool, initial: {global_mfa_required: bool}}`;
  `GET mfa/status` → `{mfa_enabled: bool, recovery_codes_remaining: int}`.
- Card **Personal Multi-Factor Authentication Settings**: line "Multi-Factor Authentication Status:" followed by a red
  ✕ and orange "Disabled", or green "Enabled". Not enrolled: full-width orange button with a key icon **Set Up MFA**.
  Enrolled: the number of recovery codes left (the codes themselves are never shown again), **Regenerate Recovery
  Codes**, **Disable MFA**.
- Set-up dialog, step 1: a QR code, the same key as text for typing by hand, a six-digit code input, **Verify and
  Enable**. Step 2: ten single-use recovery codes shown once, **Copy Codes**, **Confirm and Continue**.
- Card **MFA Settings** (superusers only; orange clock icon top-right): checkbox **Require Multi-Factor Authentication
  Globally** with a `?` help bubble, full-width orange **Submit**. Off by default.
- Sign-in: after the password (or the SSO provider's return) the user is asked for a six-digit code; the same field
  accepts a recovery code, which is consumed. With the global requirement on, an unenrolled user (SSO users included)
  is sent to set-up and cannot skip it; after saving the codes they land where they were headed.
- **Disable MFA** asks for the current code or an unused recovery code; it deletes the enrolment and all recovery
  codes and notifies the user. **Regenerate Recovery Codes** replaces every existing code.
- **Reset MFA** (superusers): in the Users row menu and the user page's action menu, with a confirm; never offered on
  your own account; when the user has no MFA it says so and changes nothing; the user is notified that an
  administrator reset their MFA. API `POST /api/v2/users/{id}/reset_mfa/` (superuser) → `{"removed": true}` or
  `{"removed": false}`. Feature flag **Administrator MFA Reset**, default on; off hides the action and the API
  returns 403.
- `python manage.py remove_mfa --username <u>` (or `--user-id`, or `--email`, case-insensitive; exactly one), asks
  for confirmation.
- `POST /api/v2/api-token-auth/` for an enrolled user needs `mfa_code` (current code or unused recovery code, which is
  consumed); a missing or wrong code returns the same generic error as a bad password, "Unable to log in with provided
  credentials." Tokens already issued keep working.
- TOTP only (RFC 6238, 30-second step, 6 digits). No email or SMS.

**Current state.** No MFA exists. Sign-in is `dojo/user/ui/views.py::login_view` → `DojoLoginView` (URL name
`login`). The token endpoint is wired at `dojo/urls.py:227` with `ForcedResetObtainAuthToken`
(`dojo/user/api/views.py:191`) and `ForcedResetAuthTokenSerializer` (`dojo/user/api/serializer.py:280`). HTTP Basic
auth (`DojoBasicAuthentication`, `dojo/user/authentication.py:68`) is in DRF's default classes
(`settings.dist.py:806`), so a password alone reaches the API. `LoginRequiredMiddleware` redirects accounts that owe
a password reset to `change_password` (`dojo/middleware.py:110-111`). The user menus live in OSS templates
`dojo/templates/dojo/users.html` (row menu, around line 104) and `dojo/templates/dojo/view_user.html` (around line
34). Connect › Authorization in `dojo/pro/shell/navigation.py:162-168` has Providers and Login Settings only.

**Build.**
1. Dependencies in `requirements.txt`: `pyotp==2.9.0`, `qrcode==8.0` (SVG output, no Pillow needed).
2. Models (`dojo/pro/identity/models.py`, migration `0001_initial`):
   - `MFADevice`: `user` OneToOne `"dojo.Dojo_User"` CASCADE `related_name="+"`; `secret` TextField (stored via
     `dojo.utils.dojo_crypto_encrypt` + `prepare_for_save`, read via `prepare_for_view`); `confirmed_at`;
     `last_used_step` BigIntegerField null; `created_at`.
   - `MFARecoveryCode`: `user` FK CASCADE `related_name="+"`; `code_hash` CharField(64, db_index); `used_at` null.
   - `MFASettings` singleton (pk=1): `global_mfa_required=False`, `admin_reset_enabled=True`, `updated_at`,
     `updated_by` FK null SET_NULL. `MFASettings.get()` reads through the Django cache and is invalidated on save.
     Track with pghistory; track `MFADevice` insert/delete with `exclude=["secret"]`.
3. Services `dojo/pro/identity/mfa.py`: `new_secret()`; `qr_svg(user, secret)` (otpauth URI, issuer "DefectDojo",
   account `user.username`, rendered with `qrcode.image.svg.SvgPathImage`); `verify_totp(device, code)` with
   `valid_window=1` and replay refusal (`select_for_update`, reject a step `<= last_used_step`, store the step);
   `issue_recovery_codes(user)` (delete old ones, create ten codes of ten base32 characters shown as `XXXXX-XXXXX`,
   store `salted_hmac("pro.identity.mfa.recovery", normalized).hexdigest()`, return the plaintext once);
   `consume_recovery_code(user, code)`; `verify_second_factor(user, code)`; `enable(user, secret, code)`;
   `disable(user, code)`; `reset(target, acting_user) -> bool`; `status_payload(user)`; `settings_payload(user)`.
   Disable and reset call `create_notification(event="other", title=..., recipients=[user], url=...)` (precedent
   `dojo/user/authentication.py:170`).
4. Sign-in gate:
   - `dojo/pro/identity/signals.py` (connected in `IdentityConfig.ready()`): a `user_logged_in` receiver sets
     `request.session["pro_mfa"]` to `"challenge"` when the user has a confirmed device, `"setup"` when the global
     requirement is on and there is none, otherwise `"ok"` with the current `MFASettings.updated_at` stamp.
   - `dojo/pro/identity/middleware.py::MFAMiddleware`, inserted directly **before**
     `"dojo.middleware.LoginRequiredMiddleware"` in `DJANGO_MIDDLEWARE_CLASSES` (one `Pro:` line). For an
     authenticated session in `"challenge"` or `"setup"`: dispatch the allowlisted views itself via `resolve()`
     (`pro_mfa_challenge`, `pro_mfa_forced_setup`, `pro_mfa_setup`, `pro_mfa_verify`, `logout`); answer paths under `api/` with 403 JSON
     `{"detail": "Multi-factor authentication required."}`; redirect anything else to the challenge (or forced set-up)
     with `?next=`. A session without the key is evaluated once; an `"ok"` session without a device is re-evaluated
     when the `MFASettings` stamp changes. Success sets `"ok"` and calls `request.session.cycle_key()`.
5. URLs (`dojo/pro/identity/ui/urls.py`, all new):

   | Path | Name | Method | Access | Returns |
   |---|---|---|---|---|
   | `settings/mfa` | `pro_mfa_settings` | GET, POST | GET any signed-in user; POST (global form) superuser | page |
   | `settings/mfa/initial` | `pro_mfa_settings_data` | GET | signed-in | `{mfa_enabled, initial: {global_mfa_required}}` |
   | `settings/mfa/status` | `pro_mfa_status` | GET | signed-in | `{mfa_enabled, recovery_codes_remaining}` |
   | `settings/mfa/setup` | `pro_mfa_setup` | POST | signed-in, not enrolled (also from a `"setup"` session) | dialog step 1 fragment; pending secret kept in the session only |
   | `settings/mfa/verify` | `pro_mfa_verify` | POST | holder of the pending secret | step 2 fragment with the codes, once |
   | `settings/mfa/recovery-codes` | `pro_mfa_regenerate` | POST | enrolled; needs a current authenticator code | new codes, once |
   | `settings/mfa/disable` | `pro_mfa_disable` | POST | enrolled; needs a code or unused recovery code | redirect |
   | `login/mfa` | `pro_mfa_challenge` | GET, POST | session in `"challenge"` | page |
   | `login/mfa/setup` | `pro_mfa_forced_setup` | GET | session in `"setup"` | page running the same steps through `pro_mfa_setup`/`pro_mfa_verify`, with no skip; **Confirm and Continue** goes to `next` |
   | `user/<int:uid>/reset-mfa` | `pro_mfa_reset` | POST | superuser, `uid != request.user.id`, flag on | redirect + message |
   | `api/v2/users/<int:pk>/reset_mfa/` | `pro_mfa_reset_api` | POST | superuser (DRF `APIView`, token or session) | `{"removed": bool}`; 403 when the flag is off |

   Paths starting with `login` are already exempt from `LoginRequiredMiddleware` through `LOGIN_URL`
   (`dojo/middleware.py:67`). The API view follows the precedent of `McpEndpoint` mounted at `api/v2/mcp/` in
   `dojo/pro/connectors/ui/urls.py:25`. Decorate every view the MFA middleware may dispatch with `@csrf_protect`.
6. Templates: `pro/identity/mfa_settings.html` (extends `pro/base_pro.html`; `pro_page_key` `mfa-settings`, icon
   `fa-solid fa-key`, title "MFA Settings"; the two Pro cards), `_mfa_setup.html` and `_mfa_codes.html` (dialog
   steps), `mfa_challenge.html` and `mfa_forced_setup.html` (extend `base.html` with the login card frame of
   `dojo/templates/dojo/login.html`). Challenge copy was not captured; use heading "Multi-Factor Authentication",
   field "Code", help "Enter the six-digit code from your authenticator app, or one of your recovery codes.", button
   "Verify". JS in `identity.js`: open the dialog with DDPro, POST with DDPro's CSRF fetch, copy codes with the
   Clipboard API.
7. Token endpoint: `dojo/pro/identity/api/token.py` with `MFAAuthTokenSerializer(ForcedResetAuthTokenSerializer)`
   (adds `mfa_code = CharField(required=False, write_only=True)`; an enrolled user without a valid code raises
   `ValidationError("Unable to log in with provided credentials.", code="authorization")`) and
   `MFAObtainAuthToken(ForcedResetObtainAuthToken)`. Swap the view at `dojo/urls.py:227` (one `Pro:` line).
8. Basic auth: `dojo/pro/identity/authentication.py::MFABasicAuthentication(DojoBasicAuthentication)` refuses an
   enrolled user with `AuthenticationFailed("Basic authentication is not available for accounts with multi-factor
   authentication. Use an API token.")`. Replace the class path at `settings.dist.py:806` (one `Pro:` line) and
   register an `OpenApiAuthenticationExtension` for it with `name = "basicAuth"`, as
   `DojoBasicAuthenticationScheme` (`dojo/user/authentication.py:105`) does, so the schema is unchanged.
9. Reset MFA menu item: `dojo/templates/pro/identity/_reset_mfa_menu_item.html` (renders for superusers, a target
   other than self, flag on; a POST form with CSRF and a confirm). Include it in `users.html` (row menu) and
   `view_user.html` (action menu) with one `{# Pro: #}` include each. It needs no per-row query: a user without MFA
   gets the message "<username> has no multi-factor authentication set up. Nothing was changed."
10. `dojo/pro/identity/management/commands/remove_mfa.py`: mutually exclusive required `--username`, `--user-id`,
    `--email` (iexact); prompts unless `--no-input`; calls `mfa.reset(target, acting_user=None)`.
11. Nav: in `_connect()` add `NavItem("authorization.mfa", _("MFA Settings"), "fa-shield-halved", ("pro_mfa_settings",),
    hub_elsewhere=True, keywords=("2fa", "totp", "mfa"), description=_("Two-step sign-in with an authenticator app."))`
    after Login Settings, visible to everyone signed in.

**Done when.**
- `pro_mfa_settings` returns 200 for any signed-in user; its POST returns 403 for non-superusers;
  `pro_mfa_reset`/`pro_mfa_reset_api` return 403 for staff and for self-reset, and 403 when `admin_reset_enabled` is
  off.
- `unittests/pro/test_identity_mfa.py`: `test_enrol_verify_and_codes_shown_once`, `test_totp_replay_rejected`,
  `test_recovery_code_single_use`, `test_regenerate_requires_authenticator_code_and_replaces_all`,
  `test_disable_requires_a_code_and_notifies`, `test_reset_by_superuser_returns_removed_flag`,
  `test_reset_without_mfa_changes_nothing`, `test_secret_encrypted_at_rest`, `test_status_and_initial_contracts`,
  `test_get_writes_nothing_but_the_session`, `test_remove_mfa_command`.
- `unittests/pro/test_identity_mfa_gate.py`: `test_password_login_with_mfa_requires_challenge` (every other URL
  redirects, `api/v2/` session calls 403), `test_global_requirement_forces_setup`,
  `test_forced_password_reset_user_is_challenged_first_without_redirect_loop`,
  `test_token_auth_requires_mfa_code` (missing/wrong → generic error; recovery code consumed),
  `test_basic_auth_refused_for_enrolled_user`, `test_existing_tokens_keep_working`,
  `test_challenge_post_without_csrf_is_rejected`.
- `unittests.test_schema_snapshot` and `unittests.test_rest_framework` pass (token serializer gains an optional field;
  basic scheme unchanged).
- The nav item shows for every signed-in user; the global card only for superusers.
- Side-by-side with Pro's MFA Settings page in light and dark themes; ruff, `manage.py check`, `makemigrations --check`
  clean.

**Watch for.**
- Middleware order is load-bearing: after `LoginRequiredMiddleware` the challenge would loop with the forced
  password-reset redirect, and a password-only attacker could change the password first.
- Views the middleware dispatches skip `CsrfViewMiddleware.process_view`; the `@csrf_protect` decorator is what keeps
  them protected.
- Regenerating codes requires an authenticator code here (Pro's docs do not mention one): otherwise a hijacked
  session could mint codes and then disable MFA with them.
- Rate-limit `pro_mfa_challenge`, `pro_mfa_disable` and `pro_mfa_verify` POSTs with `dojo.decorators.dojo_ratelimit`
  (as `login_view` does), and log the session out after five wrong challenge codes.
- Never log or return the secret after set-up; `dojo/pro/governance/constants.py::SENSITIVE_KEY` already masks `secret` keys in the Audit Log.

## Editable Login Settings

**Pro reference.**
- Route `/ui/settings/login`, superusers only, nav **Connect › Authorization › Login Settings**.
- Contract `GET login_settings/initial/` → `{defaults: {session_age_choices: [{value: int, label: str}]}, initial:
  {session_age: int, show_login_fields: bool, classic_auth_enabled: bool, forgot_password: bool, create_user: bool,
  sso_login_auto_redirect: bool}}`. Choices: 1800 "30 Minutes", 3600 "1 hour", 10800 "3 hours", 21600 "6 hours",
  43200 "12 hours", 64800 "18 hours", 86400 "1 day", 259200 "3 days", 432000 "5 days", 604800 "7 days", 1209600
  "14 days", 1814400 "21 days", 2592000 "30 days". Pro defaults: 43200, true, true, true, false, false.
- One card **Login Settings** (orange clock icon top-right). Each label is followed by a dark `?` help bubble:
  **Session Age*** (select) · **Show Username and Password Fields** · **Allow Login via Username and Password** ·
  **Allow Password Reset** · **Create User on Successful Login** · **Auto-Redirect to SSO Login Page** · full-width
  orange **Submit**. Checked boxes are orange squares with white ticks.
- Behaviour (Pro docs): password login off makes the instance SSO-only and hides its login button; password reset
  applies to local passwords only; Create User provisions unknown SSO users just in time with no permissions;
  Auto-Redirect sends visitors straight to the SSO provider and only works with exactly one enabled SSO connection;
  `/login?force_login_form` always shows the form.

**Current state.** `dojo/pro/governance/ui/views.py::login_settings` (superuser-only, GET+POST) renders
`services.login_settings()` (`EffectiveSetting` rows from environment variables, `services.py:271-307`) read-only
with a "Read-only" tag, the editable `PasswordPolicyForm` (`ui/forms.py`), and read-only Sessions and Cookies, Sign-in
Protection and API Tokens cards. The login template `dojo/templates/dojo/login.html` reads `CLASSIC_AUTH_ENABLED`,
`FORGOT_PASSWORD` and `FORGOT_USERNAME` from `dojo/context_processors.py::globalize_vars`; the username and password
fields render outside the `CLASSIC_AUTH_ENABLED` block (line 127). Password-reset URLs exist only when
`settings.FORGOT_PASSWORD` is true at start-up (`dojo/user/ui/urls.py`). Session length is `SESSION_COOKIE_AGE`
(`settings.dist.py:716`, default 14 days), and the expiry warning
(`dojo/notifications/context_processors.py::session_expiry_notification`) computes from it.

**Build.**
1. Model `pro_governance.LoginSettings` singleton (pk=1, next governance migration): `session_age`
   PositiveIntegerField with `services.SESSION_AGE_CHOICES`, `show_login_fields`, `classic_auth_enabled`,
   `forgot_password`, `create_user=False`, `sso_login_auto_redirect=False`, `updated_at`, `updated_by` FK null.
   pghistory-tracked. No row means the current environment-derived values stay in force.
2. Services: `effective_login_settings()` (row values, else today's environment values; cached in the Django cache,
   invalidated on save, so a request costs at most one query); `update_login_settings(values, user)`. Rewrite
   `login_settings()` on top of it, keeping `EffectiveSetting.source` (`"saved"` for stored values).
3. Form `LoginSettingsForm` (ModelForm, `dd-select`/`dd-checkbox` widgets). Validation: Auto-Redirect needs exactly
   one enabled SSO provider; turning password login off needs at least one enabled SSO provider ("Enable a sign-in
   provider before turning off password login, or no one can sign in."). Until SSO core exists, Create User and
   Auto-Redirect render as unavailable with the current reason (`services.py:298-306`).
4. `dojo/pro/governance/middleware.py::LoginSettingsMiddleware`, inserted right after
   `"dojo.middleware.LoginRequiredMiddleware"` (one `Pro:` line):
   - anonymous GET of `login` with Auto-Redirect on, exactly one enabled provider and no `force_login_form` →
     redirect to that provider's begin URL, keeping `next`;
   - POST to `login` with password login off → 403 with the login page and the error "Username and password sign-in
     is turned off on this instance.", except the break-glass case decided by the owner;
   - `password_reset/` and `reset/` paths with password reset off → 404.
5. `dojo/pro/governance/context_processors.py::login_settings`, listed after
   `"dojo.notifications.context_processors.session_expiry_notification"` (`settings.dist.py:892`, one `Pro:` line):
   overrides `FORGOT_PASSWORD`, sets `PRO_SHOW_LOGIN_FORM` (show fields, or `force_login_form` in the query) and
   `PRO_PASSWORD_LOGIN` (password login allowed), and recomputes `session_notify_time` from
   `request.session.get_expiry_age()`. In `login.html`, wrap the form (lines 126-149) in
   `{% if PRO_SHOW_LOGIN_FORM %}` and the login button in `{% if PRO_PASSWORD_LOGIN %}` (`{# Pro: #}` comments).
6. Session age: a `user_logged_in` receiver in `governance/signals.py` calls
   `request.session.set_expiry(effective.session_age)`, unless `SESSION_EXPIRE_AT_BROWSER_CLOSE` is on (then the page
   says browser-close wins).
7. View: `login_settings` handles two forms by prefix (`login`, `policy`); POST stays superuser-only with CSRF.
   Replace the read-only card with Pro's card; keep the Password Policy and the three read-only cards. Add
   `settings/login/initial` → `pro_login_settings_data` (GET JSON, superuser) returning Pro's contract.

**Done when.**
- `pro_login_settings` and `pro_login_settings_data`: 200 for a superuser, 403 for staff and readers.
- `unittests/pro/test_governance_login_settings_edit.py`: `test_initial_contract`,
  `test_superuser_saves_settings_and_cache_invalidates`, `test_password_login_off_refuses_password_post`,
  `test_break_glass_rule` (per the owner's answer), `test_fields_hidden_but_force_login_form_shows_them`,
  `test_password_reset_off_returns_404`, `test_session_age_applied_at_login`,
  `test_auto_redirect_requires_exactly_one_provider`, `test_cannot_turn_off_password_login_without_provider`,
  `test_get_writes_nothing_but_the_session`.
- `unittests/pro/test_governance_settings.py` still passes, updated only where the card stopped being read-only.
- Upstream login tests pass unchanged with no `LoginSettings` row (behaviour identical to today).
- Matches Pro's card in light and dark themes; ruff, check, makemigrations clean.

**Watch for.** Hiding the fields is not enforcement: the refusal is server-side in the middleware. `api-token-auth`
and HTTP Basic stay governed by their `DD_API_*` variables (shown in the API Tokens card); say so in the help text of
**Allow Login via Username and Password**.

**Owner decision.** When password login is off, may `?force_login_form` still accept a password? Pro's docs present
it as the break-glass path. Recommended answer: yes, for superusers only; any other account gets the refusal above.

## Usage Log: bulk finding deletes

**Pro reference.** Event type `bulk_finding_delete`; records carry `count` (findings deleted) and `count_deleted`.
The By Action chart series are `["created", "closed", "reactivated", "untouched", "deleted"]` with **Deleted** in
purple; `dimension=event_type` and `event_count` series are `["bulk_finding_delete", "import", "reimport"]`. Table
column **Deleted**; card subtitle "Import, reimport, and bulk finding delete activity."

**Current state.** `UsageEventType` has `IMPORT`/`REIMPORT` only (`constants.py:45-47`); `USAGE_ACTION_SERIES`
omits `deleted` (`constants.py:64`, comment says why); `UsageRecord` has no `count_deleted`; `services.usage_summary`
and `usage_record_payload` (`services.py:154`, `:195`) follow. UI bulk delete is
`dojo/finding/ui/views.py::_bulk_delete_findings` (line 2440), which deletes authorized findings one by one.
`dojo/pro/hooks.py` has only the post-import hook.

**Build.**
1. `dojo/pro/hooks.py`: `BulkDeleteEvent(user_id, product_counts: tuple[tuple[int, int], ...], finished_at)`,
   `register_post_bulk_delete(handler)`, `bulk_delete_snapshot(findings)` (one aggregate:
   `.values("test__engagement__product_id").annotate(n=Count("id"))` → `{product_id: n}`),
   `run_post_bulk_delete(user, snapshot)` (handlers on commit, each isolated, mirroring `_run_handlers`).
2. Call site in `_bulk_delete_findings`: two `Pro:` lines, `pro_snapshot = bulk_delete_snapshot(finds)` before the
   delete loop and `run_post_bulk_delete(request.user, pro_snapshot)` after it.
3. Governance: `UsageEventType.BULK_FINDING_DELETE = "bulk_finding_delete", _("Bulk Finding Delete")`;
   `USAGE_ACTION_SERIES` gains `"deleted"`; migration adds `count_deleted` (default 0). `signals.on_bulk_delete`
   dispatches `tasks.record_bulk_delete_usage(user_id, product_counts, timestamp)`, which writes one record per
   product (`count = count_deleted = n`, `event_subtype=""`, `test=None`, `metadata={"bulk": true}`).
4. Summary/payload/template: the `deleted` series sums `count_deleted`; payload adds `count_deleted`; add the Deleted
   column and series label and colour; remove the "not metered" notes from `usage_log.html` and the comment in
   `constants.py`.

**Done when.**
- `unittests/pro/test_governance_usage.py` gains: `test_bulk_delete_records_one_row_per_product`,
  `test_bulk_delete_hook_only_dispatches`, `test_summary_includes_deleted_series`,
  `test_bulk_delete_records_scoped_by_product` (a user with one asset sees only that asset's row).
- Upstream bulk-delete suites still pass: `./run-pro-unittest.sh gov unittests.test_bulk_finding_authorization
  unittests.test_bulk_delete_findings_m2m`.
- Chart legend and table match Pro in both themes; ruff, check, makemigrations clean.

**Watch for.** Take the snapshot from the authorized queryset the loop deletes, not the submitted ids, so skipped
findings are not counted.

## Usage Log: failed imports and Show Errors

**Pro reference.** Failed imports are records with `error_message` set (counts zero). The filter card's **Show
Errors** toggle button ("⚠ Errors") narrows chart and table to records with an error; the **Error** column shows the
message.

**Current state.** Failures are not recorded: `run_post_import` runs only after success
(`dojo/importers/default_importer.py:177`, `default_reimporter.py:189`). The toggle is disabled
(`usage_log.html:49-51`). Every importer's `process_scan` runs inside `BaseImporter.import_lock_scope`
(`dojo/importers/base_importer.py:892-911`) through the `reports_a_deleted_target` wrapper (line 127). The importer
holds `engagement`, `scan_type`, `user` (`dojo/importers/options.py:71-84`), `now` (line 521) and `test` once created.

**Build.**
1. The hook is owned by "Failed imports in Diagnostics" in `dojo/pro/guide/prioritization.md` (steps 1-2 there:
   `ImportFailedEvent`, `register_import_failed`, `run_import_failed`, the one `Pro:` call site in
   `import_lock_scope`, and the Diagnostics handler). Build that entry first if `dojo/pro/hooks.py` has no
   `register_import_failed` yet; do not define the hook or the Diagnostics handler a second time here. The event
   fields this feature reads are `test_id`, `product_id`, `scan_type`, `reimport`, `user_id`, `started_at` and
   `error_message` (already redacted and capped at 1000 characters by the hook).
2. Governance: `signals.on_import_failed`, registered with `register_import_failed` in
   `dojo/pro/governance/apps.py` `ready()`, dispatches `tasks.record_import_failure(...)` with
   `dojo_dispatch_task(..., force_async=True)` so it never runs inside the failed transaction. The task writes a
   `UsageRecord` (`event_type` import/reimport, `event_subtype` scan type, counts 0, `error_message`,
   `metadata={"failed": true, "test_id": ...}`).
3. Filters: `errors=1` in `parse_usage_filters` → `error_message__gt=""` in `filter_usage`; enable the toggle
   (`aria-pressed`), keep it in the URL; the Error column truncates with the full text in `title`.

**Done when.**
- The hook's own tests (`unittests/pro/test_diagnostics_import_failures.py`, from the prioritization entry) still
  pass with the governance handler registered.
- `test_governance_usage.py` gains `test_parser_error_records_one_usage_record` (a parser exception during
  `/api/v2/import-scan/` writes exactly one `UsageRecord` with `error_message` set and counts 0),
  `test_governance_handler_failure_does_not_mask_import_error` (the original exception still propagates),
  `test_show_errors_filters_chart_and_table` and `test_failure_record_contract`.
- `./run-pro-unittest.sh imp unittests.test_import_reimport` passes.
- Toggle and column match Pro in both themes; ruff, check, makemigrations clean.

**Watch for.** Never query inside `run_import_failed`; an aborted transaction turns the query into a second
exception that hides the real one.

## Login attempt ledger

**Pro reference.** Every provider settings page ends with a card **<Provider> Login Attempts** (e.g. "OIDC Login
Attempts", "SAML Login Attempts"). Header right: a checkbox **Capture callback details** (SAML: **Capture raw
responses**) with a `?` bubble, and a refresh icon button. Table `TIME | OUTCOME | USER | IP | ERROR`, page size 25,
empty text "No SSO login attempts recorded yet." Contract: `GET login_settings/login_attempts/?limit=25&offset=0&backend=oidc`
(SAML: `saml_settings/login_attempts/`) → `{results: [...], count: int, debug_capture: {enabled: bool, expires_at:
datetime|null}}`. The demo had no rows, so the row shape below is this fork's: `{id: int, timestamp: ISO str,
backend: str, outcome: "success"|"failure", user: {id: int, username: str}|null, username: str (as asserted),
ip: str, error: str, details: object|null}`. Pro's docs also send rejected sign-ins to **Connect › Diagnostics** with
the reason.

**Current state.** Nothing records sign-ins. `dojo/pro/diagnostics/constants.py::Source` already has `SSO`, `SAML`,
`LDAP` and `SCIM`; `record_event` is `dojo/pro/diagnostics/services.py:138`; `redact`/`redact_text` are at `:94`/`:84`.
The proxy-aware IP rule (first `X-Forwarded-For` entry, else `REMOTE_ADDR`) is in `PgHistoryMiddleware.get_context`
(`dojo/middleware.py:290-299`).

**Build.**
1. Models in `pro_identity`: `LoginAttempt` (`timestamp` indexed with `backend`; `backend` CharField(32): `oidc`,
   `saml`, `ldap`, or the OAuth key; `outcome`; `user` FK null SET_NULL `related_name="+"`; `username` CharField(150);
   `ip` GenericIPAddressField null; `user_agent` CharField(512); `error` TextField; `details` JSONField null) and
   `DebugCapture` (`backend` unique, `expires_at`, `enabled_by` FK null).
2. Services `dojo/pro/identity/ledger.py`: `client_ip(request)` (same rule as `PgHistoryMiddleware`, shared, not
   copied); `record_login_attempt(request, backend, outcome, user=None, username="", error="", details=None)` that
   never raises, stores `details` only while capture is on for that backend (passed through `redact`), and for
   failures also calls `record_event(source=..., operation="login", status=Status.FAILED, summary=..., remote_ip=...)`;
   `capture_state(backend)`; `set_capture(backend, enabled, user)` (expires 60 minutes later; Pro's duration was not
   captured); `attempts_payload(backend, limit, offset)`.
3. Views: `settings/login/login-attempts` → `pro_login_attempts` (GET JSON, superuser, `?backend=` required and
   validated against the provider registry, `limit` capped at 100); `settings/login/login-attempts/capture` →
   `pro_login_attempts_capture` (POST, superuser, CSRF). Partial `pro/identity/_login_attempts.html` and its renderer
   in `identity.js` (DDPro fetch; cells filled with `textContent`; outcome as `dd-tag` success/danger; time formatted
   with DDPro).
4. Beat entry in the single `CELERY_BEAT_SCHEDULE.update({...})` block: `dojo.pro.identity.tasks.purge_login_attempts`
   daily, deleting attempts older than 90 days and clearing `details` on attempts recorded under an expired capture.

**Done when.**
- Both routes: 200 for a superuser, 403 for staff/readers; unknown `backend` → 400.
- `unittests/pro/test_identity_ledger.py`: `test_contract_shape`, `test_details_only_while_capture_on`,
  `test_capture_expires`, `test_failure_also_records_diagnostic_event`, `test_secrets_redacted_in_details`,
  `test_purge_task`, `test_get_writes_nothing`, `test_list_query_count_is_constant`.
- The card renders on each provider page built later, matching Pro in both themes; ruff, check, makemigrations clean.

**Watch for.** Never store raw tokens, assertions or IdP response bodies outside an active capture, and redact them
inside one.

## SSO core with OIDC and OAuth 2.0 providers

**Pro reference.**
- **Gallery** `/ui/connections/authorization` (superusers). Contract `GET authorization_connections/` →
  `{providers: [{key, name, protocol, kind: "authentication"|"provisioning", beta: bool, enabled: bool, configured:
  bool, settings_route: str}], configured_count: int, enabled_count: int}`, never secrets. Providers (key | name |
  protocol | settings_route): saml | SAML | SAML 2.0 | `settings/saml` · oidc | OpenID Connect | OpenID Connect |
  `settings/oidc` · google | Google | OAuth 2.0 | `settings/oauth?provider=google` · azuread | Microsoft Entra ID |
  OAuth 2.0 | `…?provider=azure_ad` · okta | Okta | `…?provider=okta` · keycloak | Keycloak | `…?provider=keycloak` ·
  auth0 | Auth0 | `…?provider=auth_zero` · gitlab | GitLab | `…?provider=gitlab` · github_enterprise | GitHub
  Enterprise | `…?provider=github_enterprise` · ldap | LDAP | LDAP | `settings/ldap` (BETA) · scim | SCIM Provisioning
  | SCIM 2.0 | `settings/scim` (BETA, kind provisioning).
- Gallery layout: breadcrumb "Authorization Connectors"; intro card with an orange rounded-square key tile, title
  **Authorization Connectors**, copy "Connect an identity provider: let users sign in with it, and keep DefectDojo
  accounts in step with it. Each connection is configured once per instance."; card **Configured Providers** + count
  pill + **Search Providers** input (matches name and protocol), empty text "No identity providers are configured
  yet.", full-width rows sorted by name: logo, bold name, italic grey "Manage the <Name> configuration for this
  instance.", chips (protocol, `Authentication`/`Provisioning` in light blue, `Enabled` green / `Disabled` amber,
  optional `BETA`), trailing text "One configuration per provider", blue pencil button **Manage Configuration**; card
  **Available Providers** + count pill, same search, sub-line "Configure <Name> as an identity provider." (SCIM:
  "Configure SCIM Provisioning to provision users from the directory."), orange **+ Configure** going straight to the
  settings route. The split is by *configured*, not enabled; there is no "add another".
- **OIDC page** `/ui/settings/oidc`: card **OIDC Settings** (clock icon): **Endpoint*** (base URL, without
  `/.well-known/openid-configuration`), **Client ID***, **Client Secret*** (password input with eye toggle; never
  shown again; blank keeps it; re-enter when the client ID or endpoint changes), **Claim Mapping** (rows `OIDC Claim`
  text → `DefectDojo Field` select {Username, First Name, Last Name, Email} + bin icon; dashed full-width
  **+ Add Claim Mapping**; empty text "No claims are mapped. The standard claims (preferred_username, email,
  given_name, family_name) will be used."; an unconfigured instance starts with those four rows; a field may be fed
  by one claim only; a missing claim keeps the standard value), **Enable Group Mapping** (reveals **Group Claim
  Name**, **Group Limiter Regex Expression**, **Remove Stale Group Memberships**), **Enable OIDC**; orange **Submit**
  and grey **Validate Config**. Then the ledger card. Contract `GET oidc_settings/initial/` → `{oidc_endpoint: str,
  oidc_client_id: str, oidc_client_secret: "" (always), oidc_enabled: bool}`. Login button **Log In With OIDC**;
  sign-in starts at `/login/oidc/`, callback `/complete/oidc/`.
- **OAuth pages** `/ui/settings/oauth?provider=<p>` (same two-card frame; labels verbatim; the secret field behaves as
  above and is re-entered when the listed fields change; the Enable checkbox unlocks once the key is filled and a
  secret is entered or saved):

  | `provider=` | Backend name (callback `/complete/<name>/`) | Fields → social-core setting | Enable label | Login button |
  |---|---|---|---|---|
  | `google` | `google-oauth2` | Google OAuth Key → `KEY`; Google OAuth Secret → `SECRET`; Whitelisted Domains → `WHITELISTED_DOMAINS`; Whitelisted Email Addresses → `WHITELISTED_EMAILS` (both comma-separated, no spaces; at least one required) | Enable Google OAuth | Login With Google |
  | `azure_ad` | `azuread-tenant-oauth2` | Application (Client) ID; Client Secret (re-enter on client/tenant change); Directory (Tenant) ID → `TENANT_ID`; Application ID URI (default `https://graph.microsoft.com`) → the backend's resource setting; Azure AD Groups Filter (regex) | Enable Azure AD OAuth; Enable Azure AD OAuth Grouping | Login With Azure AD |
  | `okta` | `okta-oauth2` | Okta OAuth Key; Okta OAuth Secret; Okta API URL (`https://your-org.okta.com/oauth2`) → `API_URL` | Enable Okta OAuth | Login With Okta |
  | `keycloak` | `keycloak` | KeyCloak OAuth Key; KeyCloak OAuth Secret; KeyCloak Public Key → `PUBLIC_KEY`; KeyCloak Authorization URL → `AUTHORIZATION_URL`; KeyCloak Access Token URL → `ACCESS_TOKEN_URL`; KeyCloak OAuth Login Button Text | Enable KeyCloak OAuth | the configured text |
  | `auth_zero` | `auth0` | Auth0 OAuth Key; Auth0 OAuth Secret; Auth0 Domain → `DOMAIN` | Enable Auth0 OAuth | Login With Auth0 |
  | `gitlab` | `gitlab` | GitLab OAuth Key; GitLab OAuth Secret; GitLab API URL → `API_URL` | Enable GitLab OAuth | Login With GitLab |
  | `github_enterprise` | `github-enterprise` | GitHub Enterprise OAuth Key; GitHub Enterprise OAuth Secret; GitHub Enterprise URL → `URL`; GitHub Enterprise API URL → `API_URL` (both valid URLs) | Enable GitHub Enterprise OAuth | Login With GitHub |

- **Validate Config** (never saves): OIDC fetches the discovery document, verifies the signing keys and issuer, echoes
  the exact redirect URI and cross-checks mapped claims against `claims_supported` (a hint only); Google fetches
  Google's discovery document and checks a whitelist entry exists; Entra checks the tenant's discovery document; Okta,
  GitLab and GitHub Enterprise check their URLs are reachable; Keycloak checks both endpoints and that a public key is
  set; Auth0 fetches the domain's discovery document. Every provider confirms required fields and echoes the redirect
  URI.
- Accounts: existing users are matched by username; new users are created only when **Create User on Successful
  Login** is on, and land with no permissions. Group mapping matches names exactly, creates missing groups, adds
  members as group Reader, and removes stale memberships only for groups that provider created.

**Current state.** `dojo/pro/governance/services.py:432` (`PROVIDERS`) and `provider_catalog()` (`:477`) mark a
provider configured when its backend is in `AUTHENTICATION_BACKENDS`; `providers_payload()` (`:507`) lacks
`settings_route`. Views `authorization_providers`, `authorization_provider` (drawer) and
`authorization_providers_data` (`governance/ui/views.py`), templates `authorization_providers.html`,
`_provider_tile.html`, `_provider.html`. No social-auth package is installed; `AUTHENTICATION_BACKENDS` is
`ModelBackend` only (`settings.dist.py:577-579`); `login.html` has no SSO buttons. `complete/` is already in
`LOGIN_EXEMPT_URLS` (`settings.dist.py:625`) and `login…` paths are exempt through `LOGIN_URL`
(`dojo/middleware.py:67`). Upstream's env-driven version is the reference for the pipeline and buttons:
`git show 952a56d13^:dojo/sso/pipeline.py` (`social_uid`, `create_user`, `sanitize_username`, group helpers),
`…/settings.py`, `…/context_processors.py`, `…/middleware.py` (`CustomSocialAuthExceptionMiddleware`),
`…/templates/dojo/sso_login_buttons.html`; its pins were `social-auth-app-django==5.9.0`, `social-auth-core==4.8.7`.

**Build.**
1. `requirements.txt`: `social-auth-app-django==5.9.0`, `social-auth-core==4.8.7`. `INSTALLED_APPS` += `"social_django"`
   (its own tables). Settings (one `Pro:` block next to the Pro apps): `SOCIAL_AUTH_URL_NAMESPACE = "social"`,
   `SOCIAL_AUTH_SANITIZE_REDIRECTS = True`, `SOCIAL_AUTH_JSONFIELD_ENABLED = True`, `SOCIAL_AUTH_LOGIN_ERROR_URL =
   LOGIN_URL`, `SOCIAL_AUTH_PIPELINE` (step 4), and the eight Pro backends appended to `AUTHENTICATION_BACKENDS`.
2. Model `IdentityProviderConfig` (`pro_identity`): `key` CharField unique (registry keys); `enabled`; `settings`
   JSONField (non-secret values by field name); `secret` TextField blank (`dojo_crypto_encrypt`); `secret_binding`
   CharField (SHA-256 of the fields the secret is bound to); `claim_mapping` JSON list `[{claim, field}]`;
   `group_mapping_enabled`, `group_claim`, `group_filter_regex`, `remove_stale_groups`; `updated_at`, `updated_by`.
   pghistory-tracked with `exclude=["secret"]`.
3. Registry `dojo/pro/identity/providers.py`: move `PROVIDERS`/`Provider` out of governance services and extend each
   entry with `settings_route`, `query_value` (`azure_ad`, `auth_zero`, ...), form class, button text, backend name,
   required fields and secret-bound fields. `configured` = a row with all required fields; `enabled` = its flag.
   Governance's `provider_catalog()`, `providers_payload()` (add `settings_route`) and gallery read the registry; tiles
   link to the settings route; keep the drawer only for providers without a page yet (LDAP, SCIM).
4. Backends `dojo/pro/identity/sso/backends.py`: `ProBackendMixin` overrides `setting(name, default=None)` (values from
   the provider's row, cached per request; secret decrypted on demand) and `request(url, method="GET", *args,
   **kwargs)` (through `dojo.utils_ssrf.make_ssrf_safe_session()` with a 10 s timeout), and refuses a disabled
   provider with `AuthForbidden`. One subclass per backend in `governance/services.py`'s list
   (`social_core.backends.open_id_connect.OpenIdConnectAuth`, `google.GoogleOAuth2`,
   `azuread_tenant.AzureADTenantOAuth2`, `okta.OktaOAuth2`, `keycloak.KeycloakOAuth2`, `auth0.Auth0OAuth2`,
   `gitlab.GitLabOAuth2`, `github_enterprise.GithubEnterpriseOAuth2`), keeping each `name` so callback paths stay.
   Leave ID-token validation (signature, `iss`, `aud`, `exp`, nonce) and `state` checks to social-core. Verify each
   setting name against the pinned social-core source before mapping it.
5. Pipeline `dojo/pro/identity/sso/pipeline.py`: `social_details`, `social_uid`, `auth_allowed`, `social_user`,
   `pro_apply_claim_mapping` (OIDC; reads ID token and userinfo), `pro_associate_existing_user` (the owner's linking
   rule), `pro_create_user` (only when Login Settings' Create User is on; username via upstream's
   `sanitize_username`), `associate_user`, `load_extra_data`, `user_details`, `pro_sync_groups` (no-op unless RBAC mode
   is on), `pro_record_success` (ledger). Exceptions: `dojo/pro/identity/sso/middleware.py::SSOExceptionMiddleware
   (SocialAuthExceptionMiddleware)` records the failure (ledger + Diagnostics) and redirects to `login` with "Sign-in
   with <Provider> failed. Ask an administrator to check Connect › Diagnostics." Never show the IdP's error text.
6. URLs (`identity/ui/urls.py`): `path("", include("social_django.urls", namespace="social"))` (`login/<backend>/` =
   `social:begin`, `complete/<backend>/` = `social:complete`); `settings/oidc` → `pro_sso_oidc_settings` (GET, POST);
   `settings/oidc/initial` → `pro_sso_oidc_settings_data`; `settings/oauth` → `pro_sso_oauth_settings` (`?provider=`
   validated, 404 otherwise); `settings/sso/<slug:key>/validate` → `pro_sso_validate` (POST, returns `{redirect_uri,
   checks: [{check, status: "ok"|"warning"|"error", message}]}`). All superuser-only.
7. Forms `identity/ui/forms.py`: `OIDCSettingsForm` + claim-mapping formset; one `OAuthSettingsForm` subclass per
   provider with the labels above; secret as `PasswordInput(render_value=False)` with help "Leave blank to keep the
   saved secret."; secret required when none is stored or a bound field changed; URL fields validated with
   `validate_url_for_ssrf` (subject to the owner's private-network answer); Google requires one whitelist entry.
8. Validate Config service `dojo/pro/identity/sso/validate.py`: runs inline on the explicit POST through the SSRF-safe
   session (per-request timeout 10 s, total under 30 s), with the checks listed in the Pro reference.
9. Templates: `pro/identity/sso_settings.html` (extends `pro/base_pro.html`; card "<Provider> Settings" with the clock
   icon linking to Audit Logs filtered to `identityproviderconfig`; `?` bubbles; Submit + Validate Config; results
   list; then the ledger partial). Group fields render as unavailable "—" with the reason "Groups grant no access
   while this instance runs legacy authorization." until RBAC mode exists.
10. Login page: `pro/identity/_sso_buttons.html`, one `{# Pro: #}` include in `dojo/templates/dojo/login.html` under
    the form, one button per enabled provider (registry order, texts above), linking
    `{% url 'social:begin' backend %}?next=...`; the list comes from governance's login context processor.
11. Login Settings: Create User and Auto-Redirect become editable (Auto-Redirect targets the single enabled provider's
    begin URL).

**Done when.**
- Gallery, settings pages, data and validate routes: 200 for a superuser, 403 for staff and readers; unknown
  `provider` → 404; validate is POST-only with CSRF.
- `unittests/pro/test_identity_sso.py`: `test_gallery_contract_matches_pro` (with `settings_route`, no secrets),
  `test_secret_write_only_and_encrypted`, `test_secret_required_when_bound_field_changes`,
  `test_disabled_provider_refuses_begin_and_complete`, `test_oidc_login_with_signed_id_token` (local RSA key, mocked
  discovery/JWKS/token endpoints), `test_forged_or_expired_id_token_rejected`, `test_nonce_and_state_mismatch_rejected`,
  `test_claim_mapping_applies_and_missing_claim_keeps_standard`, `test_existing_user_linking_rule`,
  `test_unknown_user_created_only_when_create_user_on`, `test_failure_shows_generic_message_and_records_ledger`,
  `test_buttons_only_for_enabled_providers`, `test_validate_reports_without_saving`,
  `test_private_address_refused` (per the owner's answer), `test_get_writes_nothing_but_the_session`.
- Every sign-in through SSO hits the MFA gate when the user is enrolled (`user_logged_in` fires).
- Existing governance provider tests updated to the new state source; `unittests.test_schema_snapshot` passes.
- Gallery and forms match Pro in light and dark themes; ruff, check, makemigrations clean.

**Watch for.** The earlier attempt hand-rolled OIDC: no ID-token validation, nonce stored but never checked, state
replayable, claims read from the raw token response, accounts linked on IdP-controlled `preferred_username`/`email`,
client secret stored in plain text and echoed back, raw IdP errors shown to users, and a JIT "default role" that
granted every new SSO user a global role. Use the library's validation, link by the provider's stable `uid` once
linked, and grant nothing on creation. Backends must import cleanly with no configuration row.

**Owner decision.** (1) Add `social-auth-app-django` and `social-auth-core`. (2) IdPs on private networks: the SSRF-safe
session refuses private ranges, which blocks an on-premise Keycloak or GitLab; choose between an explicit host
allowlist (e.g. `DD_PRO_SSO_ALLOWED_HOSTS`, consulted before the range check) and public IdPs only. (3) Linking an
existing account on its first SSO sign-in: recommended answer is exact username match (Pro's rule), never
auto-linking superuser or staff accounts, and requiring `email_verified` whenever email is used to match.

## SAML 2.0 provider

**Pro reference.** `/ui/settings/saml`, card **SAML Settings**: read-only rows **Assertion Consumer Service (ACS)
URL**, **SP Metadata URL**, **Single Logout URL (Redirect)**, **Single Logout URL (POST)**; then **Entity ID***,
**Login Button Text** (default "Login with SAML"), **Logout URL**, **Name ID Format** (placeholder "Select a Format":
Transient, Persistent, Entity, Encrypted), **Required Attributes**, **Attribute Mapping*** (rows `SAML Attribute`
free text → `DefectDojo Field` {Username, First Name, Last Name, Email}; empty text "No attributes are mapped yet. At
least one mapping is required."; **Add Attribute Mapping**), **Use Local SAML Metadata** toggle or **Remote SAML
Metadata***, checkboxes **Enable Group Mapping**, **Create Unknown User**, **Allow Unknown Attributes**, **Sign
Assertions**, **Sign Responses**, **Sign Logout Requests**, **Force Authentication**, **Enable SAML Debugging**,
**Enable SAML**; Submit / Validate Config; card **SAML Login Attempts** with **Capture raw responses**. Contract
`GET saml_settings/initial/` → `{default: {name_format_choices: [{value: "urn:oasis:names:tc:SAML:2.0:nameid-format:
transient", label: "Transient"}, ...], user_attribute_choices: [{value: "username", label: "Username"}, ...]},
initial: {entity_id: "", saml_button_text: "Login with SAML", saml_logout_url: "", required_attributes: "",
name_id_format: "", attribute_mapping: [], create_unknown_user: false, allow_unknown_attributes: false,
assertions_signed: true, responses_signed: false, logout_requests_signed: false, force_authentication: true,
saml_enabled: false, saml_debug_enabled: false, saml_metadata: "", saml_group_mapping_enabled: false,
saml_group_filter: null, saml_group_attribute_name: null}, sp_urls: {acs_url: "https://<host>/saml2/acs/",
slo_redirect_url: ".../saml2/ls/", slo_post_url: ".../saml2/ls/post", metadata_url: ".../saml2/metadata/"},
local_metadata_exists: bool}`. The ACS accepts POST only (a GET returns 405, which is expected) and is available
before SAML is enabled. Users are matched by NameID; mapping Username is the minimum, Email strongly recommended.
Login button **Login With SAML**.

**Current state.** No SAML code. `xmlsec1` is already in the images (`Dockerfile.django-debian:20,60`,
`Dockerfile.django-alpine:19,49`). The gallery lists SAML from the registry. Upstream pinned `djangosaml2==1.12.0`.

**Build.**
1. `requirements.txt`: `djangosaml2==1.12.0` (brings `pysaml2`). `INSTALLED_APPS` += `"djangosaml2"`;
   `AUTHENTICATION_BACKENDS` += `dojo.pro.identity.sso.saml.ProSaml2Backend`; add `rf"^{URL_PREFIX}saml2/"` to
   `LOGIN_EXEMPT_URLS` (one `Pro:` line); `SAML_CONFIG_LOADER = "dojo.pro.identity.sso.saml.load_sp_config"`.
2. `dojo/pro/identity/sso/saml.py`: `load_sp_config(request)` builds a pysaml2 `SPConfig` from the `saml` row:
   entity id, endpoints from `sp_urls`, `want_assertions_signed` (default True), `want_response_signed`,
   `logout_requests_signed`, `force_authn`, `allow_unsolicited: False`, `name_id_format`, `required_attributes`,
   metadata `{"inline": [stored_xml]}`, `xmlsec_binary` from `shutil.which("xmlsec1")`. `ProSaml2Backend(Saml2Backend)`
   overrides `authenticate(...)` to pass the stored attribute mapping and the row's Create Unknown User. Subclass
   `djangosaml2.views.AssertionConsumerServiceView` to record ledger attempts (success, and failure in
   `handle_acs_failure`) and show the generic failure message. Verify hook names against djangosaml2 1.12.0.
3. Metadata: remote metadata is fetched by the Celery task `dojo.pro.identity.tasks.refresh_saml_metadata` through
   the SSRF-safe session on save and daily (beat entry), and stored on the row; Use Local SAML Metadata stores an
   uploaded XML file (size-capped, parsed with `defusedxml` before saving). Login requests never fetch metadata.
4. SP key pair (Sign Logout Requests, encrypted assertions): per the owner's answer; without it those options render
   unavailable with the reason.
5. URLs: `saml2/` → `include("djangosaml2.urls")` (`saml2/login/`, `saml2/acs/`, `saml2/ls/`, `saml2/ls/post`,
   `saml2/metadata/`); `settings/saml` → `pro_sso_saml_settings`; `settings/saml/initial` →
   `pro_sso_saml_settings_data`; validate through `pro_sso_validate` with key `saml` (parses the metadata, checks an
   IdP SSO endpoint and signing certificate exist, entity id set, at least one attribute mapping). Debugging output
   goes to the ledger's capture, never to the page.

**Done when.**
- Settings routes 200 for a superuser, 403 otherwise; `GET saml2/acs/` → 405.
- `unittests/pro/test_identity_saml.py` (fixtures signed with pysaml2 test keys): `test_signed_assertion_logs_in`,
  `test_unsigned_assertion_rejected`, `test_expired_assertion_rejected`, `test_wrong_audience_rejected`,
  `test_unsolicited_response_rejected`, `test_replayed_response_rejected`, `test_unknown_user_not_created_by_default`,
  `test_initial_contract`, `test_metadata_never_fetched_during_login`, `test_failure_recorded_in_ledger`.
- Page matches Pro in both themes; ruff, check, makemigrations clean.

**Watch for.** The earlier attempt parsed base64 SAML responses itself with no signature, issuer, audience,
`NotOnOrAfter` or `InResponseTo` checks, so a forged POST logged in as `admin`. Keep all XML validation in
pysaml2/xmlsec, keep `want_assertions_signed=True` as the default, and keep `allow_unsolicited` off.

**Owner decision.** Add `djangosaml2`; where the SP signing key and certificate come from (environment-provided file
paths are recommended; the key never goes into the database or the page).

## RBAC mode with Roles and Groups pages

**Pro reference.**
- Nav **Settings › Users & Permissions › Users / Groups / Roles**.
- **Roles** `/ui/settings/roles`: breadcrumb "Roles", card **Roles**; toolbar orange **+ New Role** (enabled only with
  the "Custom Roles" feature flag, for superusers and global Owners), Keyword Search, Columns. Columns: `⋮` | ID |
  Name | Description | Permissions (orange link-button "106 Permissions" opening a read-only modal) | Users (orange
  link with `global_user_count`; 0 plain) | Type (light-blue chip `Built-in` / `Custom`). Row menu: Edit Role · Clone
  Role · Delete Role · Role History (built-ins: Clone only; a clone is named "<name> (copy)"). Contract
  `GET roles/?offset&limit` → `{count, next, previous, results: [{id, name, description: str|null, is_owner: bool,
  is_owner_tier: bool, is_system: bool, cloned_from: int|null, global_user_count: int, permissions: [{permission: int,
  scope: 1 (object)|2 (global)}]}]}`.
- Read-only modal "<Role>: Permissions" (close ⓧ top-right), legend green check = granted, red x = not granted, grey
  cell = not applicable, dark `?` = view inherited. Sections: *Object Permissions* (Object | View | Add | Edit |
  Delete: Organization, Asset, Engagement, Test, Finding, Finding Group, Risk Acceptance, Location, Component (View
  only), Note (? A E D), Benchmark (? – E D), Language, Technology, Asset API Scan Configuration, Asset Tracking Files,
  Group (V – E D)); *Group & Member Permissions* (Object | View | Manage | Add | Add Owner | Edit | Delete:
  Organization Group, Asset Group, Organization Member, Asset Member, Group Member); *Global Feature Permissions*
  with caption "These apply only when this role is assigned as a global role (they are not scoped per organization or
  asset)."; *Additional Permissions* (checklist with `?` tooltips).
- New/Edit Role modal: **Name***, **Description**, heading **Permissions**, alert "Grant only what this role needs. In
  each row the leftmost permission (View or Manage) is required before the rest can be enabled. See the permissions
  documentation for what each permission grants.", editable grids (non-gate cells disabled until the gate is ticked;
  clearing the gate clears the row), full-width orange **Save Role**. Names unique case-insensitively; built-ins
  cannot be edited or deleted (403); deleting an in-use role needs `?reassign_to=<id>`; a custom global role earns
  the highest built-in tier it fully covers, never Owner.
- Permissions catalog `GET roles/permissions_catalog/` → `{object_permissions: [{group, permissions: [{value, name,
  label, action}], view_help?}], group_member_permissions: [...], global_permissions: [...], standalone: [{value,
  name, label, help}]}`, reusing OSS `Permissions` ids: Product_Type 1002/1006/1007/1008 · Product 1001/1102/1107/1108
  · Engagement 1202/1203/1206/1207 · Test 1302/1303/1306/1307 · Finding 1402/1403/1406/1407 · Finding_Group
  1902/1903/1906/1907 · Location 1502/1503/1506/1507 · Component 1702 · Note 1803/1806/1807 · Benchmark 1606/1607 ·
  Language 2302-2307 · Technology 2402-2407 · Product_API_Scan_Configuration 2502-2507 · Product_Tracking_Files
  2602-2607 · Group 2202/2206/2207 · Product_Type_Group 2002/2003/2005/2006/2007 · Product_Group
  2102/2103/2105/2106/2107 · Product_Type_Member 1003/1004/1005 · Product_Member 1103/1104/1105 · Group_Member
  2203/2204/2205 · standalone 1106 "Configure {asset} Notifications", 1404 "Import Scan Result", 1802 "View Note
  History". Omit Pro-only global rows for features this fork lacks.
- Built-in sets (OSS-range ids, from the live demo): **Reader** 1002 1102 1202 1302 1402 1502 1702 1803 1902 2002
  2102 2202 2302 2402 2502 2602. **API_Importer** 1002 1102 1202 1203 1206 1302 1306 1402 1404 1502 1702 1902 2002
  2102 2402. **Writer** Reader's views + 1203 1206 1303 1306 1403 1404 1406 1503 1506 1606 1802 1806 1903 1906 1907
  2303 2306 2307 2403 2406. **Maintainer** 1001 1002 1003 1004 1006 1102 1103 1104 1106 1107 1202 1203 1206 1207 1302
  1303 1306 1307 1402 1403 1404 1406 1407 1502 1503 1506 1507 1606 1607 1702 1802 1803 1806 1807 1902 1903 1906 1907
  2002 2003 2006 2007 2102 2103 2106 2107 2202 2203 2204 2206 2302 2303 2306 2307 2402 2403 2406 2407 2502 2503 2506
  2507 2602 2603 2606 2607, global 1008. **Owner** = Maintainer + 1005 1007 1105 1108 2005 2105 2205 2207.
- **All Groups** `/ui/group/all`: breadcrumb "All User Groups", card **All Groups**, orange **+ New Group**. Columns
  `⋮` | ID | Group (orange link) | Description | Email Address | Global Role | Members Count | Organizations Count |
  Assets Count; empty "No groups found."; row menu Edit Group · Permissions · Group History · Delete Group (red).
  Contract `GET dojo_groups/?offset&limit` → `{count, next, previous, results: [...]}`. New Group: Name, Description,
  Email Address (weekly digest), Global Role; the creator becomes group Owner. Group page: details, members,
  organizations, assets, configuration permissions ("Update Configuration Permissions" with confirm).
- Roles API (Pro docs): `GET/POST /api/v2/roles/`, `GET/PATCH /api/v2/roles/{id}/`, `GET roles/permissions_catalog/`,
  `POST roles/{id}/clone/`, `DELETE roles/{id}/?reassign_to=`, `GET roles/{id}/history/`.
- SSO group mapping, default group / default group role / default group email pattern (System Settings in Pro) and
  SCIM group sync all build on groups.

**Current state.** OSS authorizes by `is_superuser`, `is_staff` and `Product(.prod_type).authorized_users`
(`dojo/authorization/authorization.py` docstring); object checks (`_user_authorized_for`, `:117`) and list scoping
(`dojo/authorization/query_registrations.py`, `authorized_product_id_set` `:94`) share request-cached id sets with no
role granularity. `Roles` is labels only (`roles_permissions.py:35`); `Permissions` (`:69`) holds the ids above. The
RBAC tables (`dojo_role`, `dojo_global_role`, `dojo_product_member`, `dojo_product_group`, `dojo_product_type_member`,
`dojo_product_type_group`, `dojo_dojo_group`, `dojo_dojo_group_member`) exist as `managed=False` shells
(`dojo/authorization/models.py`; state released by `dojo/db_migrations/0268_release_authorization_to_pro.py`). The
roles/groups/members APIs are absent (`dojo/urls.py:112-140` comments). Upstream documents that Pro "shadows this
module's symbols at startup" (`authorization.py:17`, `:57`, `:169`). The earlier attempt edited
`authorization.py` and `roles_permissions.py` directly and broke 7 upstream tests (3 in
`unittests/authorization/test_authorization.py`, 4 in `unittests/test_permissions_audit.py`).

**Build (only after the owner says yes, and in the shape the owner picks).**
1. New app `dojo/pro/rbac/` (label `pro_rbac`), off unless `DD_PRO_RBAC_ENABLED=True` (read once at start-up; never a
   database toggle, because it changes what every check means).
2. Models: `RoleDetail` (OneToOne to `dojo.Role` with `db_constraint=False`, `description`, `is_system`,
   `cloned_from`), `RolePermission(role, permission int, scope 1|2)`; data migration seeding the five built-ins with
   the sets above. Membership rows use the existing shells.
3. One resolver `dojo/pro/rbac/resolver.py::effective_permissions(user)` → `{product_id: set, product_type_id: set,
   global: set}`, request-cached, a fixed number of queries per request, union of direct, group, product-type and
   global roles plus legacy `authorized_users` (per the owner's coexistence rule), staff semantics per the owner's
   rule. Object checks and list scoping both read it, so a row a user can list is a row they can open.
4. Wire-in per the decision: either the runtime shadow upstream describes (replace the names in every loaded
   `dojo.*` module that bound them, at the end of `ready()`, only when enabled) or a single `Pro:` resolver call in
   `_user_authorized_for` and `authorized_product_id_set`/`authorized_product_type_id_set`.
5. Pages: `settings/roles` → `pro_roles`, `group/all` → `pro_groups`, `group/<int:gid>` → `pro_group`, with JSON
   `settings/roles/data`, `settings/roles/permissions-catalog`, `group/all/data`; API `/api/v2/roles/` via
   `dojo/pro/rbac/api/urls.py::add_urls` (reads for any authenticated user, writes for superusers and built-in global
   Owners). Nav items under `users_permissions` (`navigation.py:275`), visible only when RBAC mode is on.
6. Turn on SSO group mapping and the default-group fields.

**Done when.**
- With `DD_PRO_RBAC_ENABLED` unset, every upstream suite passes unchanged (`./run-pro-unittest.sh rbac
  unittests.authorization unittests.test_permissions_audit unittests.test_rest_framework`) and the new pages 404.
- With it set: `unittests/pro/test_rbac_*.py` covers each built-in set against the live Pro sets, list/object
  agreement for every `get_authorized_*` helper, Reader cannot remove members, a staff user cannot grant themselves
  global Owner, role CRUD rules (built-in 403, reassign, unique names), and a constant query count per request.
- Pages match Pro in both themes; ruff, check, makemigrations clean.

**Watch for.** No runtime DDL (`ensure_table_exists`-style `create_model` from `save()`); no bare `except` that falls
back to legacy; no `Endpoint_*` aliases of Location ids; API_Importer must keep 1206 and 1306 (reimport and closing
old findings need them).

**Owner decision.** Whether this fork should change permission semantics at all. If yes: (1) start-up switch or
permanent; (2) runtime shadow or a marked call in `dojo/authorization/`; (3) how legacy `authorized_users` and
`is_staff` combine with roles (recommended: union with roles, staff keep today's rights).

**Built so far (RBAC mode only).** R1-R4 per `rbac.md` §5. R5a: Unowned Content (Settings › Users & Permissions ›
Unowned Content, superusers; transfer ownerless rules, report templates, blocks, themes, schedules and webhook
receivers to a group or the instance; `dojo/pro/rbac/ownership.py`) and the group parts of Access Administration (Role
column, Via Group, Global Roles, Groups table, the audit's Global Roles and Groups columns and CSV, Add To / Remove From
on the Permission Audit). Deviations and what is not covered: `rbac.md` §5 "R5a: built as follows". R5b: View As (4.5),
read-only, one hour, superusers only, audited, started from a user's Access page (`dojo/pro/rbac/view_as.py`); how
`request.user` is swapped, what is refused and the deviations: `rbac.md` §5 "R5b: built as follows".

## LDAP provider (BETA)

**Pro reference.** `/ui/settings/ldap`, card **LDAP Settings**: **Server URI** (e.g. `ldaps://ldap.example.com:636`;
prefer `ldaps://`), **Bind DN** (blank = anonymous bind), **Bind Password** (never returned; blank keeps it), **User
Search Base**, **User Search Filter** (must contain `%(user)s`, e.g. `(uid=%(user)s)`, `(sAMAccountName=%(user)s)`),
**User Attribute Mapping** (rows `LDAP Attribute` → `DefectDojo Field` {Username, First Name, Last Name, Email}; **Add
Attribute Mapping**; each field once), **Enable Group Mapping** (reveals **Group Search Base**, **Group Type**
{groupOfNames, groupOfUniqueNames, posixGroup}, **Group Limiter Regex Expression**), **Use StartTLS**, **Always Update
User** (default on: refresh mapped attributes each login), **Enable LDAP**; Submit / Validate Config (completeness,
server reachable, bind succeeds, search bases resolve, mapping usable). No login button: users sign in with the
normal username and password form. Ledger card "LDAP Login Attempts".

**Current state.** The registry lists LDAP as BETA (`dojo/pro/governance/services.py`, entry with
`django_auth_ldap.backend.LDAPBackend`); nothing is installed, and the images carry no LDAP client libraries.

**Build.** `django-auth-ldap` (+ `python-ldap`, with `libldap2-dev`/`libsasl2-dev` at build time and the runtime
libraries in both Dockerfiles); `ProLDAPBackend(LDAPBackend)` whose `settings` come from the `ldap` row (bind password
decrypted on demand); appended to `AUTHENTICATION_BACKENDS`; it refuses when disabled and when Login Settings' password
login is off (it uses the password form). Form, page `settings/ldap` → `pro_sso_ldap_settings`, validate through
`pro_sso_validate`; ledger rows with backend `ldap`; group mapping inert until RBAC mode.

**Done when.**
- `pro_sso_ldap_settings` returns 200 for a superuser and 403 for staff and readers; its POST and `pro_sso_validate`
  with key `ldap` refuse non-superusers (403) and GET (405).
- `./run-pro-unittest.sh ldap unittests.pro.test_identity_ldap` passes with a mocked directory (no network):
  `test_bind_and_search_signs_user_in`, `test_attribute_mapping_sets_user_fields`,
  `test_always_update_user_refreshes_fields`, `test_disabled_provider_refused`,
  `test_password_login_off_refuses_ldap`, `test_bind_password_never_rendered` (absent from GET HTML and from the
  validate JSON), `test_failure_recorded_in_ledger_and_diagnostics` (`Source.LDAP`),
  `test_username_escaped_in_filter`, `test_plain_ldap_with_bind_password_refused`.
- The page matches Pro in both themes; ruff, check, makemigrations clean.

**Watch for.** Escape the username before substituting it into the filter (django-auth-ldap does when you use its
`LDAPSearch`); refuse plain `ldap://` without StartTLS when a bind password is set.

**Owner decision.** Add `python-ldap` and its system libraries to the images, and whether LDAP servers on private
networks are allowed (they usually are; LDAP is not HTTP, so `utils_ssrf` does not apply).

## SCIM provisioning (BETA)

**Pro reference.** `/ui/settings/scim`: **Enable SCIM Provisioning** (off: SCIM endpoints answer 404), read-only
**Tenant URL** `https://<host>/scim/v2`, panel **SCIM Tokens** (token name, **Generate Token**, the token shown once in
a dialog and stored only as a hash, last-used time per token, revoke; several tokens may be active), **Allow SCIM to
Deactivate Superusers** (off by default; the last active superuser is never deactivated). Users: `userName`,
`name.givenName`, `name.familyName`, `emails`, `active`, `externalId` (others accepted and ignored); usernames limited
to letters, digits and `@ . + - _` (others rejected with an error naming the problem); never sets passwords, never
grants superuser or staff; deactivation sets the account inactive and deletes its API tokens, and the user record is
kept. Groups: SCIM manages only groups it created; new members get group Reader; roles changed in DefectDojo are kept;
hand-added members of SCIM groups are removed on the next sync; deleting a group never deletes users. Filtering:
single `eq` on `userName`, `displayName`, `externalId`, `id`; no bulk, sort or `/Me`.

**Current state.** Listed as BETA in the registry (`django_scim`); nothing installed.

**Build.** Bearer-token SCIM 2.0 endpoints under `scim/v2/` (Users; Groups only in RBAC mode), tokens hashed in a
`ScimToken` model in `pro_identity`, deactivation through `dojo.user.authentication.revoke_api_token`, settings page
`settings/scim` → `pro_sso_scim_settings`, ledger and Diagnostics (`Source.SCIM`) for rejected calls. The endpoints
are token-only and outside `api/v2/`, so `LoginRequiredMiddleware` would redirect them: add one anchored `Pro:`
line `rf"^{URL_PREFIX}scim/v2/"` to `LOGIN_EXEMPT_URLS` (`dojo/settings/settings.dist.py:617`) and mark the views
`csrf_exempt` (bearer token, no session), as the MCP endpoint and the rules webhook receivers do.

**Done when.**
- `scim/v2/Users` answers 404 while SCIM is disabled and 401 without a valid token; `pro_sso_scim_settings` returns
  200 for a superuser and 403 for everyone else.
- `./run-pro-unittest.sh scim unittests.pro.test_identity_scim` passes: `test_create_user_from_scim`,
  `test_update_user_fields`, `test_deactivate_keeps_user_and_revokes_api_token`, `test_invalid_username_rejected`
  (error names the problem), `test_never_sets_password_staff_or_superuser`,
  `test_superuser_not_deactivated_unless_allowed`, `test_last_active_superuser_never_deactivated`,
  `test_token_stored_hashed_and_last_used_updated`, `test_revoked_token_401`, `test_filter_eq_subset_only`
  (`userName`, `displayName`, `externalId`, `id`; other filters 400), `test_rejected_call_recorded`
  (`Source.SCIM` Diagnostics event), `test_token_request_not_redirected_to_login` (a bearer-token POST gets a SCIM
  response, not a 302), `test_session_cookie_alone_is_401`, and, in RBAC mode only,
  `test_groups_endpoint_manages_only_scim_groups`.
- The page matches Pro in both themes; ruff, check, makemigrations clean.

**Watch for.** Constant-time token comparison; SCIM must never touch groups it did not create.

**R4 (RBAC mode, built).** `scim/v2/Groups` (list with `displayName`, `externalId` and `id` filters, get, POST, PUT,
PATCH members and displayName, DELETE) is served only with `DD_PRO_RBAC_ENABLED` set; otherwise Groups are not
advertised and answer 501. SCIM touches only the groups its provider created (`ScimGroup`), writes memberships through
the RBAC membership services with the token's creator (an active superuser) as the actor of record, never gives Owner,
and never removes a group's last Owner. LDAP and SSO group mapping are built the same way (guide/rbac.md §5 R4).

**Owner decision.** Use `django-scim2` or hand-build the small endpoint subset above; whether SCIM ships before RBAC
mode (users only) or waits for it (users and groups).

## Deliberately not planned

- **Make Providers and Login Settings superuser-only in the nav.** Already done:
  `dojo/pro/shell/navigation.py:163` and `:166` use `visible=_superuser`; Audit Logs and Usage Logs stay `_admin`
  (`:331`, `:333`), matching their configuration-permission check.
- **Pro's "Default" table presets and density toggle on the governance tables.** Not specific to this area: the same
  gap is reported for the remediation, explorer, prioritization and analytics tables, and Pro serves presets from one
  shared contract (`table_preferences/by_table/<TableName>/`). It belongs in one shared building block in
  `dojo/pro/shell` that every table adopts: "Saved table views" in `dojo/pro/guide/remediation-explorer.md` (the
  `TableView` store and its `TABLES` registry). Once it exists, register the Audit Logs and Usage Logs tables there;
  a governance-only copy would fork the behaviour.
- **Audit keyword search over changed values.** Matching inside every event table's snapshot columns is an unbounded
  scan across all tracked tables. Pro's changed-field filter matches column names, which this fork already does
  (`audit.py` `_table_queryset`, `changed_field`).
- **Readable labels for foreign keys to models without a name/title/username field.** Those cells show the id with a
  link, which is the honest value. Deleted users, the case that matters, are covered by the first feature.
- **Public DRF endpoints for the audit and usage JSON.** Pro's `/api/vue/` endpoints are private UI contracts; the
  plain login- and permission-checked GET views (`pro_audit_log_model_names`, `pro_usage_log_summary`,
  `pro_usage_log_records`, `pro_authorization_providers_data`) already serve them, and a DRF surface would change the
  public schema (`unittests.test_schema_snapshot`) for no consumer. The one Pro endpoint documented as public,
  `POST /api/v2/users/{id}/reset_mfa/`, is in the MFA feature.
- **Recomputing model labels per request.** Labels come from `dojo.labels` and are fixed for the life of a process;
  computing them once is correct.
