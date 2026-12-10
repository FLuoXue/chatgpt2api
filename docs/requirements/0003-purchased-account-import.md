# 0003: Purchased Upstream Account import and relogin

Status: pending-verification

- Owner: AccountService, the Accounts page, and the account import runtime
- Created: 2026-12-09
- Updated: 2026-12-09
- Related ADRs: 0001, 0004

## Problem and user outcome

Administrators who buy ChatGPT accounts receive batches of email/password/TOTP
credentials. They need to paste or load that text, preview every row before
contacting upstream, import valid rows as Upstream Accounts, and keep those
accounts recoverable when an Access Token expires or a Refresh Token becomes
unusable.

## Current behavior and evidence

The Accounts page already owns account import, target Account Group selection,
selection and the common operation drawer. `AccountService` owns Upstream
Credentials, account persistence, Account Processing Concurrency and account
quota synchronization. `AccountService` already renews Access Tokens through
Refresh Tokens. The new adapter adds password/TOTP login after that renewal
path is unavailable; it does not add another account service.

The source format follows the public behavior documented by
[`yang0/magpie-gptfree`](https://github.com/yang0/magpie-gptfree): three fields
are the standard form, and an optional fourth field is either an email-link
metadata URL or an Access Token. An optional fifth field is a Refresh Token.
The importer never fetches the email link.

## Scope

- Paste text or read a TXT file up to 1 MiB and 100 unique accounts per batch.
- Accept `---` and `----` separators, with `email----password` as a supported
  no-2FA form.
- Preview masked email, line number, 2FA presence, format, existing-account
  state, invalid rows and duplicate-email rows.
- Allow skipping invalid rows, selecting a target Account Group and an optional
  HTTP(S)/SOCKS proxy.
- Run bounded per-account login. One failed row does not stop the batch.
- Save Access Token, Refresh Token, ID Token, email, password and TOTP secret
  through `AccountService`; reuse existing account/quota synchronization.
- Prefer Refresh Token renewal. If it is absent or terminally invalid, use the
  saved email/password/TOTP credentials.
- Prevent a login result from overwriting credentials changed while the login
  was in flight.

## Non-goals

- No automatic retrieval of the email-link metadata URL.
- No browser automation for this import mode.
- No new database, repository or parallel account service.
- No plaintext credential exposure through account list/detail APIs, logs,
  operation events or frontend previews.
- No claim that every purchased account can pass upstream verification; login
  failure and later quota/account verification remain visible failures.

## Domain language and unique owners

| Concern | Authoritative owner | Interface | Forbidden mirror |
| --- | --- | --- | --- |
| Text parsing and row preview | `account_purchase_import` | Parse and preview result | Vue-side credential parsing |
| Password/TOTP protocol | `account_password_login` | `authenticate` | Router or page HTTP calls |
| Credential mutation and relogin | `AccountService` | Import, save, ensure/force Access Token | Separate account pool |
| Quota/account synchronization | `AccountService` | Existing sync method | Frontend quota calculation |
| Progress and event projection | `AccountService`, `account_operation_events`, `api/accounts.py` | Existing operation progress | Frontend-invented success |
| Drafts, confirmation and polling | Accounts import runtime | Page interaction state | Backend browser state |

## Interfaces and persistence

`POST /api/accounts/purchase-import/preview` accepts `{text}` and returns
counts plus masked rows. `POST /api/accounts/purchase-import` accepts `text`,
`skip_invalid`, `target_group_id` and `proxy`; it returns the existing operation
`progress_id`, which the page polls through
`GET /api/accounts/operations/{progress_id}`.

The Account Repository stores `email`, `password`, `totp_secret`, AT, RT and ID
Token in the existing account JSON record. No schema migration is introduced.
Password and TOTP are not part of account list/detail projections. Full account
export includes them because the existing full export is an explicit backup of
the Account Repository; that export must be treated as sensitive.

## Concurrency, security and failure behavior

Login uses the process-wide Account Processing Concurrency limiter. Account
writes use the existing credential compare-and-swap path. Password relogin
additionally compares password and TOTP snapshots before applying tokens.
Email is the stable account identity for this import; a changed AT is moved to
the existing account record instead of creating a duplicate.

Passwords, TOTP secrets, Access Tokens, Refresh Tokens and ID Tokens are
redacted from diagnostics and operation events. They are not sent to the
browser preview. The current Account Repository stores the complete account
record as plaintext JSON in the Application Database; database access, backups
and filesystem permissions are therefore part of the credential security
boundary. Encryption at rest is not introduced by this change.

## Frontend interaction and responsive behavior

The existing Accounts import modal gains a first-class purchase-account mode.
The textarea and TXT picker own drafts. Format checking owns preview state.
Confirmation includes the valid-account count and the plaintext storage warning.
The common operation drawer shows backend events and the summary. Mobile uses
the same stacked modal and wrapped preview rows; no new page-level scroll owner
is introduced.

## Acceptance criteria

- [ ] A valid mixed-format text produces a masked, line-ordered preview with
  accurate valid, invalid, duplicate and existing counts.
- [ ] Import rejects invalid rows unless skipping is enabled, and a single
  failed login does not prevent later accounts from being attempted.
- [ ] Successful imports persist AT/RT/ID Token, email, password and TOTP and
  enter the existing quota synchronization path.
- [ ] RT renewal is attempted before password relogin; password/TOTP relogin
  updates the account when RT is missing or terminally invalid.
- [ ] Concurrent password/TOTP changes reject the stale login result.
- [ ] List/detail APIs and operation events contain no password, TOTP or token
  values.
- [ ] Desktop and narrow-screen import views retain one overlay and one relevant
  scrolling region.

## Verification matrix

| Acceptance criterion | Verification level | Evidence | Status |
| --- | --- | --- | --- |
| Parsing, duplicate and masked preview | Unit | `tests/test_purchase_account_import.py` | passed |
| Password/TOTP and single auth URL | Unit | `tests/test_purchase_account_import.py` | passed |
| Failed row isolation | Unit | `tests/test_purchase_account_import.py` | passed |
| Password relogin and credential race | Unit | `tests/test_purchase_account_import.py` | passed |
| Existing-email AT rotation | Unit | `tests/test_purchase_account_import.py` | passed |
| Credential-free account projection | Unit | `tests/test_purchase_account_import.py` | passed |
| Frontend transport and draft behavior | Runtime contract + TypeScript build | `web-vue/tests/purchase-account-import-runtime.mjs`, `npm run build` | passed |
| Real purchased-account login and quota | Manual upstream verification | Requires owner-approved test accounts | pending |
| Responsive visual inspection | Browser | Accounts import modal at desktop and mobile widths | pending |

## Documentation and CHANGELOG impact

Update `CONTEXT.md`, the backend/frontend maps, the control-panel data contract,
the storage security boundary and the Unreleased changelog. The reference
catalogue gains this project only as a format/protocol comparison, not as
architecture authority.

## ADR requirement

No new ADR is required. The change uses the existing Account Repository,
AccountService ownership and process-wide account-processing limiter. It does
not change persistence ownership.

## Rollback

Remove the new import route and page mode. Existing imported accounts remain
valid Upstream Accounts; password/TOTP fields can be removed from account JSON
only by an explicit data migration, not as an automatic rollback.

## Unresolved questions

- Real upstream login and quota verification require the owner to provide
  approved disposable accounts.
