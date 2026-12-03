# Changelog

All Zana packages share one version number and are released together. A release that did
not change this package is not listed.

## 2.41.0 — unreleased

### Added

- Passkeys (FE-87): signing in with the fingerprint, face or screen lock of a phone or computer (WebAuthn).
  - `Passkeys`: `registrationOptions()` and `register()`, `authenticationOptions()` and `authenticate()`,
    `credentials()`, `rename()`, `remove()`. Scoped; built when there is a store.
  - `SessionLogin::signInWithPasskey()`. With `security.passkeys.second_factor`, a user who has a passkey gives it
    after the password: `LoginResult::$secondFactors`, `secondFactorPasskeyOptions()` and
    `completeSecondFactorWithPasskey()`. A refused passkey counts against the client address and dispatches
    `SignInFailed` (`invalid_passkey`); `LoginResult::$failure` says why.
  - `PasskeyStoreInterface`; `DatabasePasskeyStore` with `security.passkeys.store` `database`, its table from
    `PasskeysMigration`, which `security:install-passkeys` writes a migration for.
  - `resources/passkeys.js`, printed by `Passkeys::script($nonce)`: it binds to `data-passkey` forms with no inline
    code, and offers the passkeys in the autofill of a field whose `autocomplete` has `webauthn`.
  - Settings: `security.passkeys.rp_id` and `.origins` (from `app.url` by default), `.rp_name`, `.timeout`, `.table`.
  - The `security.passkeys` check refuses an origin that is not HTTPS (except `localhost`), outside the relying
    party, and a relying party that is an IP address. `security.atomic_cache` counts the passkey challenges.
  - Events: `PasskeyRegistered`, `PasskeyRemoved`; `SignInFailed::INVALID_PASSKEY`, `TwoFactorFailed::INVALID_PASSKEY`.

### Security

- What is checked: a challenge signed with `security.secret`, for one step, for `timeout` seconds, used once (in the
  cache, atomically on a mj-zana/cache store); the origin, exactly as the browser serialises it; not framed; the
  relying party; the user's presence and verification; the signature; a counter that goes up or stays at 0, recorded
  with a compare-and-set; as a second factor, the pending user's own passkey.
- The browser's answers are read by Zana, with no new dependency: a strict subset of CBOR (no tags, floats or
  indefinite lengths; sizes checked before reading; depth 8; no repeated keys; text in UTF-8), COSE keys for ES256 on
  P-256, EdDSA on Ed25519 and RS256 of 2048 to 8192 bits, and authenticator data read to its last byte. Attestation is
  neither asked for nor trusted.
- Tested with a software authenticator for each algorithm and attacks on every check, with the answers of Microsoft
  Edge (virtual authenticator, through passkeys.js under a strict CSP), and with 600,000 random inputs and every bit
  of Edge's answers flipped.

### Changed

- Requires PHP's OpenSSL extension (`ext-openssl`), which Composer itself needs.

## 2.36.0 — 2026-11-21

### Security

- `check` warns (`security.two_factor_swap`) when the user provider holds second factors without
  `TwoFactorStateSwapInterface`: two sign-ins at the same moment can then give a used recovery code back, and count
  a TOTP code twice (S14, a documented limit since 2.20).

## 2.31.0 — 2026-11-21

### Added

- `KnownDeviceMiddleware` and `KnownDevice`: the "known device" cookie of 2.28 without code in the application. On the
  sign-in routes, before `SessionMiddleware`, it gives `SessionLogin` the cookie the browser sent (used when `start()`
  is not given one, so `attempt()` gets it too), and sets the token of a new sign-in as the cookie: `zana_device`
  (`security.login.known_device_cookie`), HttpOnly, SameSite=Lax, Secure on HTTPS, for
  `security.login.known_device_days`, on the base path. Only a value shaped like a signed token, of at most 1 KB,
  reaches the signer. On MMC, with only the middleware added: after 50 guesses from ten addresses, its owner was locked
  out without the cookie (429) and signed in with it (303).

## 2.29.0 — 2026-11-21

### Security

- The spam rules' documented race: two identical posts read within the same instant could both pass the rule for
  repeated text, as it read the cache, then reserved the post. `SpamGuardMiddleware` now claims the post in one step
  after the rules let it through (`SpamGuard::claim()`), and refuses it when another request holds it. On a Zana cache
  (`add()`), twenty identical posts at once pass once; reserved as before, 5 and 20 of 20 passed. On another PSR-16
  cache, the rule reserves as before, and `check` warns (`security.atomic_cache`).
- `ClaimingSpamRuleInterface` (extends `ReservingSpamRuleInterface`): `claim()` reserves, or returns a `Signal` when
  another request holds the same thing. `RepeatedContent` implements it. An application's reserving rule from 2.25
  keeps working: it is reserved as before.
- A request refused by a claim releases only what it held itself, and a later `release()` of a claimed submission
  frees only what it claimed, never another request's hold. A claim that finds what the rules found already is not
  counted twice. A rule that fails to claim is logged, and the post goes on.

## 2.28.0 — 2026-11-21

### Security

- **Lockout:** anyone could lock an account for the window with five wrong passwords, and its owner got a 429 too.
  `SessionLogin` now counts `security.login.max_attempts` per login *from one address*, so a guesser locks out
  only their own address; the login from every address together takes `security.login.max_attempts_per_login`
  (ten times as many by default), so guessing from many addresses is still held. Without a client address, the
  limit is per login, as before.
- **Known devices:** each sign-in gives `LoginResult::$knownDevice`, a signed token for a "known device" cookie
  (`security.login.known_device_days`, 90 by default). Passed back as `start(…, knownDevice: $cookie)`, it lets
  that browser through the limit per login, for that login only, while others are locked out of it; it never
  replaces the password, and the limit from its own address still holds. It names the user by a hash of their
  identifier, and no other token of Zana's counts as one. Remembering a device for the second factor keeps it.
- **CSRF tokens tied to the session,** opt-in with `security.csrf.bind_to_session`: CSRF tokens are stateless, so one
  visitor's token passed for another's. With it, a visitor who has a session gets tokens tied to it (`CsrfBinding`),
  and a request that has a session is accepted only with such a token: another visitor's, or one printed before the
  session existed, is refused. A visitor without a session keeps stateless tokens, so no session or cookie is started
  for a form. `CsrfMiddleware` sets the session for its request, so it goes after `SessionMiddleware`, and on the pages
  that show the forms too. Off by default: nothing changes until it is turned on.

## 2.26.0 — 2026-11-20

### Security

- Rate limits held only one request at a time: the count was read, then written, so requests at the same instant all
  read the same count. Twenty sent at once passed a limit of five, the limit on sign-in attempts included. On a cache
  implementing mj-zana/cache's `AtomicCacheInterface` (every Zana store), `RateLimiter` now increments first and a
  refused attempt takes its count back, so attempts take turns and limits count as before.
- A single-use CSRF token could be accepted more than once by requests at the same instant. On such a cache it is now
  claimed with `add()`, once.
- The `security.atomic_cache` check, a warning: the application's cache cannot add or count atomically while a rate
  limit, sign-in, single-use tokens or the spam rules rely on it. With such a cache the old behaviour remains.

## 2.25.1 — 2026-11-15

The owner's review of FE-64, each point first shown on 2.25.0.

### Fixed

- A misconfiguration is always refused, whatever `security.bot.on_unavailable` says: `BotVerdict::misconfigured()`
  (no or a wrong secret, no HTTP client, no provider) and a verifier that throws. `allow` lets requests through a
  provider's outage only, never a missing secret.
- A verifier's exception message is no longer logged: a custom verifier could put the token in it, as one did in a
  test against 2.25.0. Only structured facts are logged: the kind, the path, the action, the reason codes, the score.
- The three kinds of failure are logged apart: misconfigured (error), the provider out of reach (warning), not a
  person (notice, which 2.25.0 did not log).
- An expected action, or with `security.bot.hostnames` a hostname, that the provider reports but does not return is
  refused (`action-missing`, `hostname-missing`); 2.25.0 accepted it.

### Added

- `BotClaimsInterface`, optional: whether a verifier's provider reports actions and hostnames. A verifier without it,
  as written for 2.25.0, keeps working and is held to both. `check` warns where an expected action or hostname cannot
  be enforced. `FakeBotVerifier` takes `reportsAction` and `reportsHostname`.

## 2.25.0 — 2026-11-14

### Added

- Bot verification (FE-64), with no provider code: `#[VerifyHuman(action: …, minimumScore: …)]` on a handler,
  enforced by `BotVerificationMiddleware` on its route, asks a `BotVerifierInterface` about the token sent in its form
  field or the `X-Bot-Token` header before the handler runs. Refused with 403 without a token, when the provider says
  it is not a person's, below `minimumScore`, for another action, or, with `security.bot.hostnames`, from another site.
  When the provider cannot be asked, refused too, unless `security.bot.on_unavailable` is `allow`; logged either way.
  Each refusal dispatches `BotVerificationFailed`, never with the token. `NullBotVerifier` for development,
  `FakeBotVerifier` for tests; mj-zana/captcha has the providers.
- The `security.bot_verification` check: `#[VerifyHuman]` with no middleware on its route, no verifier registered, a
  verifier that asks nobody in production, unusable settings; warnings for `minimumScore` with a provider that gives no
  score. `security.global_middleware` now also reports `BotVerificationMiddleware` in `http.middleware`.
- Spam rules: the text is reserved as soon as the rules let a post through and released if the handler fails, so the
  same text sent while the first is still being handled is caught (FE-63 follow-up). A new optional
  `ReservingSpamRuleInterface`; rules implementing only `RecordingSpamRuleInterface` keep their meaning.

### Changed

- A cache failure in the repeat rule is logged as a read, a write or a delete, each with what it means.

## 2.24.1 — 2026-11-14

### Fixed

- An application's spam rule could put the visitor's text in `SpamRefused`, and so in the audit log, through its
  reason. `SpamRefused` now records Zana's rules with their reasons (counts, the configured term) and an application's
  rule by name and points only; a name that does not read as one (`/^[a-z][a-z0-9_.-]{0,39}$/`) is replaced by the
  rule's class. `Verdict::recordable()` is what may be recorded; `Verdict::reasons()` keeps every reason for the
  application's own code.
- A cache that failed after a form post was accepted made the visitor's request fail, though the handler had taken
  the message. A rule that fails after acceptance is now logged, never thrown. A cache that cannot be read makes the
  repeat rule find nothing for that post, logged, while the other rules still apply: a real message is not refused
  because a cache server is down. `SpamGuard` takes the application's PSR-3 logger.

## 2.24.0 — 2026-11-14

### Added

- Spam rules per form (FE-63), beside the honeypot and the time trap: `#[SpamRules('contact')]` on the handler that
  receives a form, `SpamGuardMiddleware` on its route, and the rules in `security.spam.forms.contact`:
  - `max_links`: more links than that (http(s)://, www., [url], <a>) is spam;
  - `blocked_terms`: words or phrases found as whole words, whatever their case, spacing or invisible characters;
  - `duplicate_minutes`: the same text accepted within those minutes, from the same client or, with
    `duplicate_scope: everyone`, from anyone, however typed, with a fresh token; a hash in the PSR-16 cache, never
    the text, kept only when the handler answered without an error, so a corrected form goes through;
  - `rules`: the application's own `SpamRuleInterface` classes; `threshold`, the points that make a post spam;
    `fields`, the fields read; `redirect`, a path on the site.

  Spam is treated as a filled honeypot: sent to the form's `redirect` or `security.csrf.spam_redirect` with 303, as if
  it had succeeded, otherwise refused with 403, in the same words. The form is named on the server, never by the
  request. Each refusal dispatches `SpamRefused`, with the rules that found something and never the text.
  `FixedScore` makes every post spam, or none, in tests.
- The `security.spam_rules` check: settings that cannot be used (an unknown setting, a wrong value, a rule that is
  not one, a redirect off the site, no rule, `duplicate_minutes` without a cache), `#[SpamRules]` with no
  `SpamGuardMiddleware` on its route, or naming a form without settings: errors with `security.strict`, warnings
  otherwise. A form without usable settings refuses every post rather than accept them unchecked.
  `security.global_middleware` now also reports `SpamGuardMiddleware` in `http.middleware`.

## 2.23.0 — 2026-11-14

### Added

- The reviewed baseline of what an application exposes (FE-68, layer 4 of ADR-033), `security/exposure.json`: who
  may reach each route, one line a route. Each route is recorded as what it does, read through `RouteAccess` as
  `check` and the attacks read it: `public` with its reason, `user`, `permission` with the permissions, the
  application's sign-in middleware when that is what counts, and `anyone` with the problem, for a route that says
  nothing or whose rule nothing enforces, kept apart from a declared public route. The file is deterministic: routes
  sorted by path then methods, permissions sorted, nothing from the environment or the machine.
- `php bin/console security:exposure` shows who may reach each route against the baseline, and writes nothing: it exits
  with 1 while anything differs, so running it again never approves a change. Recording is explicit: `--init` writes
  the first baseline and is refused when one exists; `--update` records the changes into the existing one, listing
  each, and is refused when the baseline cannot be read. Needs mj-zana/console, now suggested.
- The `security.exposure` check compares, and never writes: a route that is new, or whose access changed, including
  a permission changed on a route that stays protected, is an error with `security.strict`, a warning otherwise;
  `release:build` refuses to build on it in strict mode. A route that is gone is a warning. Without the baseline, a
  warning, in strict mode too, so a project that upgrades fails nothing.
- Only a baseline the command writes is accepted: a known access, with the fields it needs and no other, format 1, and
  exactly the command's layout. A hand edit, a reordering, a route named twice (which could hide an entry), an
  unknown access or field, or a file over 2 MB is an error in strict mode. A byte order mark and CRLF line endings, as
  Git and Windows editors write them, are accepted.

## 2.22.0 — 2026-11-14

### Added

- `Inspection\RouteAccess`: who may reach one route, as its declarations and middleware say: public with its reason,
  a Zana access rule and whether `AuthorizationMiddleware` enforces it, the application's declared sign-in middleware,
  session sign-in, CSRF protection, the enforced rate limit and the permissions it names; `needsUser()`, `claimsUser()` and
  `declared()` (FE-68). The security
  rules of `check` and the attacks of mj-zana/testing read it, so they judge every route alike.

## 2.21.0 — 2026-11-14

### Security

- `check` reports, for every route (FE-68, ADR-033), as errors with `security.strict: true` and warnings otherwise:
  - `security.route_access`: the route does not say who may reach it: `#[RequiresAuthentication]`,
    `#[RequiresPermission]`, or `#[PublicRoute(reason: '…')]` (mj-zana/routing 2.21);
  - `security.access_unenforced`: it requires a user, but `AuthorizationMiddleware` is not on the route, so anyone
    reaches it. Authentication middleware alone does not count: it lets anonymous requests through;
  - `security.global_middleware`: `AuthorizationMiddleware` or `RateLimitMiddleware` in `http.middleware`, where it runs
    before routing and enforces nothing;
  - `security.csrf`: a route that changes data with session sign-in, and no `CsrfMiddleware` or `#[WithoutCsrf]`.
- An application's own sign-in middleware counts as needing a user when it is declared in `security.access_middleware`,
  with the reason it refuses anonymous visitors: `[App\Web\SignedIn::class => 'Sends visitors without an API session to
  sign in']` (ADR-033 amendment). It counts only on the routes it runs on as route middleware, never in
  `http.middleware`, and never as a permission check: `#[RequiresPermission]` still needs `AuthorizationMiddleware`.
  `check` lists the routes that rely on it (`security.application_access`, info), warns when it runs on none, and
  refuses (`security.access_middleware`) a declaration without a reason, a class that is not a middleware, or Zana's
  own middleware, none of which refuses anonymous visitors by itself.
- `security.rate_limit`, always a warning: a public route that changes data without `#[RateLimit]` and
  `RateLimitMiddleware`.
- Requires mj-zana/core 2.21, and mj-zana/routing 2.21 or later when it is installed (`conflict`).

## 2.20.0 — 2026-11-14

### Security

- `DatabaseRoleAssignmentStore` compares a scope by type and id, not as one `type:id` string, as the in-memory store
  already did (S32).
- `TwoFactorStateSwapInterface`, optional for user providers: with it, a second-factor code is accepted only if the
  stored state is still the one it was checked against, so two sign-ins at the same moment cannot give back a used
  recovery code or count one TOTP code twice (S14). Without it, behaviour is unchanged.
- `CsrfMiddleware` compares the port of an `Origin` that names one, so another service on the same host is another site
  (S16). Browsers leave default ports out, so sites behind a proxy are not affected.

## 2.19.2 — 2026-11-07

### Security

- `CsrfTokens::isBearerToken()` refuses any subject with a colon, such as a back-office preview link's.

## 2.19.1 — 2026-11-07

### Security

- A stored second factor that cannot be opened, because `security.two_factor.key` changed or the state was
  damaged, now counts as a second factor that no code passes. Before, it counted as none, and the password alone
  signed in. `TwoFactorFailed` has a new reason, `unreadable`.
- `SessionLogin` stores a fingerprint of the password hash in the session, and `SessionAuthenticationMiddleware`
  signs out a session from before a password change. Sessions from 2.19.0 and earlier have no fingerprint, so
  everyone signs in again once after upgrading.
- `CsrfMiddleware` skips its checks only for a valid bearer token signed by the application. Any other
  `Authorization` header is checked like a request without one, so it no longer bypasses the honeypot and the time
  trap.
- The sign-in limit per address counts failed attempts only, so a successful sign-in no longer resets it, and it
  applies only when an address is given, so callers that pass none no longer share one limit.
- Added `RateLimiter::peek()` and `CsrfTokens::isBearerToken()`.

## 2.17.0 — 2026-11-06

### Added

- Roles in a scope (FE-57, ADR-032):
  - `Scope` and `RoleAssignmentStoreInterface`, with `DatabaseRoleAssignmentStore` (with
    mj-zana/database, `security.role_assignments: database`), `RoleAssignmentsMigration` and
    `InMemoryRoleAssignmentStore`;
  - `RoleAssignments` (scoped) and its events, `RoleAssigned` and `RoleRevoked`, which name who made
    the change.
- The `Authorizer` counts the roles assigned everywhere, and those in the subject's scope and its
  parents:
  - the subject is a `Scope` or `HasAuthorizationScope`;
  - parents come from a registered `ScopeHierarchyInterface`;
  - `rolesOf()` and `scopesOf()` are public.
- `#[RequiresPermission(permission, scope:, parameter:)]` checks the permission in the scope named by
  a route parameter.
- The `security.role_assignments` check.

### Changed

- `mj-zana/database` is an optional dependency (`suggest`); without a store, nothing changes.

## 2.16.0 — 2026-11-06

### Added

- Second factors (FE-56, ADR-031):
  - `Totp` (RFC 6238) and `TwoFactor`, which enrols, confirms, verifies and disables second factors,
    with recovery codes and "remember this device" tokens;
  - `TwoFactorUserProviderInterface`, whose state is sealed with libsodium under
    `security.two_factor.key`;
  - the `security.two_factor_key` check.
- `SessionLogin::start()`, `completeSecondFactor()` and `hasPendingSecondFactor()`, with
  `LoginResult`. A user with a second factor is never signed in by the password alone; `attempt()`
  then returns null and leaves the sign-in pending.
- `OneTimeCodes`: numeric codes for a subject and a purpose. They are stored as HMACs, expire, work
  once, and limit attempts and issuing.
- Events: `TwoFactorEnabled`, `TwoFactorDisabled`, `TwoFactorFailed` and `RecoveryCodeUsed`.
  `SignInSucceeded::$method` names the second step.

### Changed

- Requires `mj-zana/core` ^2.11, for the check.

## 2.15.0 — 2026-11-06

### Added

- Security events (FE-58): with an event dispatcher, `SessionLogin` dispatches `SignInSucceeded`,
  `SignInFailed` (`invalid_credentials` or `throttled`) and `SignedOut`. `PasswordResetTokens`
  dispatches `PasswordResetRequested` and `PasswordResetTokenUsed`. All of them implement
  `SecurityEvent`, and mj-zana/audit records them in its security audit log.
- `SessionLogin::logout()` takes the client address, for the `SignedOut` event.

### Changed

- Requires `psr/event-dispatcher` ^1.0. The provider gives the dispatcher to `SessionLogin` and
  `PasswordResetTokens` when one is registered; without one, nothing changes.

## 2.9.0 — 2026-11-01

### Fixed

- Without a PSR-16 cache, `RateLimiter` and `PasswordResetTokens` can be created and fail only when
  they are used, so `check` and `doctor` no longer report the rate limiter in applications that do
  not rate-limit (ADR-024).

## 2.4.0 — 2026-10-26

### Changed

- `PasswordResetTokens` is registered scoped, so the user provider may be scoped like other
  repositories; a singleton that receives it now fails the build, naming both (FE-40).
- Factory registrations declare the services they resolve with `uses()`.
- Requires `mj-zana/core` ^2.4.

## 2.3.0 — 2026-10-26

### Changed

- Tests and tooling (`tests/`, `phpunit.xml.dist`, `phpstan.neon.dist`) are no longer in Composer
  archives, so they stay out of production `vendor/` folders (FE-17).

## 2.2.0 — 2026-10-26

### Added

- Rate limiting: `RateLimiter` (fixed and sliding windows), `#[RateLimit]` and
  `RateLimitMiddleware`, with `RateLimit-*` headers and 429 responses (FE-10).
- Anti-spam for public forms: a honeypot field and a minimum form age in `CsrfTokens`
  (`security.csrf.honeypot`, `security.csrf.minimum_age`), and `security.csrf.spam_redirect`
  (FE-22).
- Session sign-in for a back office: `SessionLogin` with attempt limits,
  `SessionAuthenticationMiddleware` with a redirect to `security.login.path`,
  `PasswordUserProviderInterface`, `PasswordUpgraderInterface` and `PasswordResetTokens` (FE-28).
  The session classes are registered when `mj-zana/session` is installed.

## 2.1.0 — 2026-10-26

### Added

- Stateless CSRF protection: `CsrfTokens`, `CsrfMiddleware` and `#[WithoutCsrf]` (FE-05).

## 2.0.0 — 2026-10-26

The final 2.0 release. No changes since 2.0.0-rc.1.

## 2.0.0-rc.1 — 2026-10-25

### Security

- `PasswordHasher`: bcrypt reads only the first 72 bytes of a password and stops at a NUL byte, so
  two passwords sharing a 72-byte prefix verified against each other. For bcrypt, such passwords are
  now pre-hashed with SHA-384. **bcrypt hashes of such passwords made by a beta no longer verify;**
  Argon2id hashes are unaffected.

## 2.0.0-alpha.3 — 2026-10-24

First release of the 2.0 line. Password hashing, signed bearer tokens, request authentication, and authorization by roles, permissions and policies. Requires PHP 8.5 or later.

Documentation: [the security guide](https://github.com/mjnable/zana-docs/blob/main/guides/security.md).
