# Changelog

All notable changes to this project will be documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [2.8.1] - 2026-12-24

- Under `SECURITY_API_PREFIX`, a browser opening a URL as a page goes to the login page again and comes back after signing in. 2.8.0 answered 401 there too, so a download link showed an error once the session had expired.

## [2.8.0] - 2026-12-24

- Add `SECURITY_API_PREFIX`. Under it, `auth_required` answers 401 to every signed-out or stale request. A client that sends no `Accept` header, or `*/*`, was redirected to the login page. Off by default.

## [2.7.0] - 2026-12-24

- Add `sign_in`, `verify_second_factor`, `register_account` and `csrf_token`: the steps behind `/login`, `/tf-validate`, `/register` and the form token, for apps that answer with JSON. The HTML routes now call the same functions and behave as before.

## [2.6.0] - 2026-12-05

- Set `SECURITY_WAN_PREFER_ML_DSA` to offer ML-DSA-44, -65 and -87 during passkey enrollment with classical fallback. Inspect stored keys with `quart_security.webauthn.credential_algorithm`.
- Enforce the algorithms offered for each registration challenge. Registrations in progress during the upgrade may need to restart.
- Require `webauthn>=3.0.1`.

## [2.5.0] - 2026-11-28

### Fixed

- An active user was signed out `PERMANENT_SESSION_LIFETIME` after signing in,
  mid-work. The session's authentication record expired at sign-in plus the
  lifetime and was never extended, and server-side stores (a Redis TTL) and
  signed cookies were only rewritten when the session changed. Requests now
  extend all of them, at most every tenth of the lifetime (five minutes at
  most), so the lifetime is an idle timeout.
- `bcrypt` is a direct dependency. libpass 1.9.5.post0 is a shim with no
  `bcrypt` extra, so a fresh install had no bcrypt and legacy bcrypt password
  hashes could not be verified.

### Added

- `SECURITY_SESSION_MAX_AGE` (default 8 hours, `None` to disable) ends a session
  that long after its last sign-in or `/verify`, however active, so an idle
  timeout that slides never keeps a session open forever.
- `SQLAlchemyStateStore.touch(token, ttl=...)`. Custom state stores may add it to
  get sliding sessions; without it they keep the old behavior.

### Changed

- A session with no sign-in time (`_auth_at`, written by every sign-in since
  1.4.1) is signed out once on upgrade.

## [2.4.0] - 2026-11-17

### Added

- `/verify` asks a signed-in user for their password again before a
  `fresh=True` route, then returns to the page. A stale session visiting
  `/change`, `/tf-setup`, `/mf-recovery-codes` or `/wan-register` lands there
  instead of on a bare 401. Failures count toward the login lockout, a user
  with a passkey can use `/wan-verify` instead, and a user with neither is
  offered a sign-out. Override `security/verify.html` to style it.

### Fixed

- `/wan-verify` keeps `next` when its form is submitted. It always returned to
  `/` before.
- A TOTP secret under 112 bits fails like a wrong code and logs a warning
  naming the user. pyotp 2.12 raises on such secrets, which turned 2FA sign-in
  into a server error.

## [2.3.0] - 2026-11-16

### Changed

- `/login` sends a user who is already signed in to the safe `next` target or
  `SECURITY_POST_LOGIN_VIEW` instead of showing the form, as Devise and
  Flask-Security do.

### Fixed

- `auth_required` keeps `next` only for GET requests. A form posted after its
  session expired kept its POST URL as the target, and login then sent the user
  there as a GET.

## [2.2.1] - 2026-11-14

### Fixed

- `auth_required` answers 401 instead of redirecting to login when the request
  is not a page visit (`Sec-Fetch-Mode` other than `navigate`, or an `Accept`
  header without HTML). An EventSource or XHR that outlived its session
  followed the redirect, and the login form kept its URL as `next`, so the next
  person to sign in landed on that endpoint instead of their page.

## [2.2.0] - 2026-11-01

Emails are now normalized more fully. An account stored with a decomposed
Unicode or punycode email no longer matches its sign-in form; rewrite those rows
with `normalize_email` (no row needs it if every user signed up through
quart-security 2.1 or earlier with an ASCII address).

### Added

- `normalize_email`: lowercased, Unicode NFC, internationalized domains
  decoded. Login, registration, reset and confirmation all use it.

### Security

- Registration no longer creates separate accounts for one mailbox written two
  ways, such as `josé@` composed and decomposed, or `münchen.de` and
  `xn--mnchen-3ya.de`.
- Passkey sign-in now refuses a locked or unconfirmed account, like password
  login. With 2FA on, it asks for the second factor unless the passkey verified
  the user and `SECURITY_WAN_ALLOW_AS_MULTI_FACTOR` allows it.

### Fixed

- `auth_required` sent `next` as an absolute URL, which login rejects, so users
  always landed on `SECURITY_POST_LOGIN_VIEW` instead of the page they asked for.
  It now sends the encoded path and query.
- Passwords are NFKD-normalized, so a password typed in decomposed Unicode
  matches the one set in composed form. Hashes made before still verify. The
  length and breach checks look at the normalized password too, so a
  fullwidth `ｐａｓｓｗｏｒｄ１２３` is caught as `password123`.
- A legacy bcrypt hash and a password over 72 bytes made login fail with a 500
  under bcrypt 5. Only the first 72 bytes are checked, as bcrypt always did.

## [2.1.1] - 2026-10-31

### Security

- WebAuthn failure warnings log the verifier's message with `repr`. The
  message can carry client-supplied text, such as the origin from a forged
  credential, and a raw newline in it could forge a log line.

## [2.1.0] - 2026-10-31

### Added

- Password reset by email (`SECURITY_RECOVERABLE`): `/reset` and
  `/reset/<token>`. Links are single use, expire after one hour, and die if the
  account's email or password changes first. Only token hashes are stored, and
  opening a link does not spend it. A reset signs out every session, clears a
  lockout and confirms the email.
- Email confirmation (`SECURITY_CONFIRMABLE`): self-registered accounts sign in
  only after confirming. The link opens a page with a button, so mail scanners
  cannot confirm an account someone else registered. `/confirm` resends it.
- Links in email come from the new `SECURITY_PUBLIC_URL`, never the Host
  header. Startup fails if a flow that sends mail is on without it.
- `Security(..., send_mail=fn)` replaces how mail is sent.

### Security

- With confirmation on, registering an email and then trying its password no
  longer reveals whether the account already existed.
- A locked account now fails login with the same message as a wrong password,
  after the same work, instead of saying it is locked.
- Failed-login counting, and the lookups, token writes, account creation and
  mail of the new flows, run after the response, so their timing no longer
  depends on whether an email has an account. With confirmation on,
  `user_registered` and `user_register_conflict` therefore fire after the
  response, in an app context without a request.

### Fixed

- Two registrations racing for the same new email no longer fail with a
  unique-constraint error; the loser is treated as a conflict.

## [2.0.6] - 2026-10-31

### Security

- Registration no longer reveals which emails have an account. An existing
  email gets the same redirect and message as a new one, after the same
  password checks and hashing, and nothing is created. The new
  `user_register_conflict` signal fires with the existing user so the app can
  tell the owner out of band.

### Fixed

- `/login?next=/path` returns the user to `/path` after password, 2FA,
  recovery code or passkey sign-in. Before, `auth_required` sent `next` but
  login always went to `SECURITY_POST_LOGIN_VIEW`. Only same-site paths are
  honored, each visit to the login form replaces the target, and a target
  older than 10 minutes is ignored.

## [2.0.5] - 2026-10-31

### Security

- Login verifies a password hash even when the email has no account or the
  account is inactive, so response time no longer reveals which emails are
  registered. A locked account still says it is locked.
- Passkey registration refuses a credential ID that another user already
  holds. Sign-in finds a credential's owner by its ID alone, and a software
  authenticator can choose any ID; before, only the registering user's own
  credentials were checked, leaving the database constraint as the only guard.

## [2.0.4] - 2026-10-31

### Fixed

- Login and registration trim spaces around the email, and
  `SQLAlchemyUserDatastore.find_user(email=...)` matches case-insensitively.
  A user stored as `Admin@Example.com` by host code (an admin page, a CLI) can
  sign in again; registration already stored emails lowercased. When two
  stored emails differ only by case, `find_user` raises `ValueError` rather
  than pick one: give the email column a unique constraint on its lowercased
  value.

### Removed

- The `remember` field on `LoginForm`, which nothing read. A custom login
  template that renders `form.remember` must drop it.
- The unused `SECURITY_FRESHNESS_GRACE_PERIOD` default.

## [2.0.3] - 2026-10-25

### Fixed

- Declare the passkey usage choices with `SelectChoice`, as WTForms 3.3
  expects. The `wtforms` floor is now 3.3.

## [2.0.2] - 2026-10-25

### Changed

- The breach check uses `httpx2` instead of `httpx`.

## [2.0.1] - 2026-10-06

### Security

- Encrypt stored TOTP secrets at rest with Fernet. Keys derive from
  `SECRET_KEY` via HMAC, or come from `SECURITY_TOTP_ENCRYPTION_KEYS` (a
  `MultiFernet` key list) to support rotation. Legacy plaintext seeds stay
  readable and are re-encrypted on load and on login. Pending setup secrets in
  the state store are encrypted as well.

### Fixed

- Generate authenticator QR codes off the event loop.

## [2.0.0] - 2026-10-06

### Security

- Server-side state store (`quart_security_state` table) backs sessions and
  one-time verification state. Cookies carry opaque tokens only; every
  authenticated request validates its token server-side. **Migration
  required**; existing login cookies are invalidated. See README.
- Revoke sessions on password change, MFA profile change, passkey
  registration/deletion, and recovery-code regeneration via atomic
  `fs_uniquifier` rotation. Conflict aborts with 409.
- Accepted TOTP time steps cannot be reused (atomic consumed-step store, per
  PyOTP guidance). WebAuthn challenges and recovery codes are consumed
  atomically.
- Pending TOTP setup secrets are stored server-side with a five-minute expiry
  instead of in the session cookie.
- First-factor passkey sign-in rejects credentials registered with
  `usage="secondary"`.
- `/mf-recovery` enforces `SECURITY_MULTI_FACTOR_RECOVERY_CODES` (404 when
  disabled).
- Passkey step-up refreshes the authentication timestamp, so fresh-required
  endpoints accept the session afterwards.
- Password change verifies the exact submitted current password.
- Force `SESSION_COOKIE_HTTPONLY=True` and `SameSite=Lax`;
  `SECURITY_COOKIE_SECURE` (default `True`) controls `SESSION_COOKIE_SECURE`.
- Fail fast at startup on missing `SECRET_KEY`, missing atomic datastore
  hooks, missing required user-model fields, or a missing state table.
- Inactive users are rejected at MFA completion, not only on the next request.

### Fixed

- Datastore keeps one session per request across commits and closes
  factory-owned sessions at request teardown. `expire_on_commit=False` is
  required and enforced.
- Real QR generation works in a clean install via the declared `qrcode[pil]`.

### Changed

- Custom datastores must provide a shared `state_store` and the atomic hooks
  `rotate_uniquifier`, `record_auth_failure` (lockout), and
  `replace_recovery_codes` (recovery codes) when those features are enabled.

## [1.4.1] - 2026-07-12

### Security

- Revoke authenticated sessions when an account is deactivated.
- Bind discoverable WebAuthn signin to the credential owner stored by the
  server instead of allowing the assertion user handle to select an account.
- Apply account lockout counters and a five-minute expiry to pending MFA
  verification.
- Store new recovery codes as keyed hashes and migrate remaining legacy
  plaintext codes after successful use.
- Require fresh authentication for MFA and passkey management.
- Require POST and CSRF validation for logout.

### Fixed

- Reuse factory-created SQLAlchemy sessions through commit so writes and their
  transactions use the same session.
- Render a valid CSRF token in the default recovery-code form.
- Display raw recovery codes only in the response that generates them.
- Remove the unsupported WebAuthn remember-me field.

## [1.4.0] - 2026-06-12

### Added

- **argon2id default password hash** (OWASP 2025 guidance): `CryptContext` now
  defaults to argon2id with minimum parameters (m=19456 KiB, t=2, p=1).
  `argon2-cffi>=23.1` added as a runtime dependency.
- **Transparent rehash on login**: after a successful password verify, if
  `password_needs_rehash()` returns True, the hash is upgraded in-place and
  committed before completing login. Old pbkdf2_sha512 and bcrypt hashes
  continue to verify and are silently upgraded on next login.
- **HIBP breach check** (NIST 800-63B-4 SHALL): new `quart_security/breach.py`
  with `password_is_breached()` using the k-anonymity range API. Wired into
  register and change-password flows. Fails open on network error.
  `httpx>=0.27` added as a runtime dependency. Config:
  `SECURITY_PASSWORD_BREACH_CHECK` (default `True`),
  `SECURITY_PASSWORD_BREACH_COUNT_MIN` (default `1`).
- **`py.typed` marker** added; package is now PEP 561 compliant.
- `SECURITY_ARGON2_MEMORY_COST` / `_TIME_COST` / `_PARALLELISM` config knobs
  to override argon2 params (e.g. low values for test environments).

### Changed

- `SECURITY_PASSWORD_HASH` default changed from `pbkdf2_sha512` to `argon2`.
  Set `SECURITY_PASSWORD_HASH=pbkdf2_sha512` to preserve old behavior.
- `webauthn` dependency floor bumped to `>=2.7`.
- `respx` added as a dev dependency for HTTP mock testing.

## [1.3.0] - 2024

### Added

- Discoverable passkey-first login (`/wan-signin`): browser picks the
  credential with no email-first step.
- `find_webauthn_credential(credential_id, user=None)` supports global lookup
  for the discoverable flow.
- Registration with `usage="primary"` sets `ResidentKeyRequirement.REQUIRED`.

### Removed

- Email-first passkey flow removed; signin is now discoverable-only.

### Fixed

- Off-loop password hashing via `asyncio.to_thread` (was blocking event loop).
- Session regeneration on login to prevent session fixation.
- Constant-time recovery code verification.
- Redirect and lockout hardening.
