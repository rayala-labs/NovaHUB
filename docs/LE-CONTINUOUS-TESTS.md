# LVSI continuous tests

**Author:** Kaveen Rayala

The Hub drives LVSI (Login VSI) continuous tests and reports their results to **Microsoft Teams** through the Monitoring alert path.
UI: Monitoring > LoginVSI (`#/monitoring/lvsi`) for tests, results, payloads and logs. Monitoring > Configuration > LVSI for the connection, the connection check and accounts. LVSI Public API v7 only (`/publicApi/v7`), documented endpoints only.

## What it does

- **Poll** (GET only), every `pollSeconds` (default 60) while a test is on, a disable is pending or a one-off is due/running;
  every 5 minutes otherwise; nothing while LVSI is off. Read now = one poll.
  Per added test: `GET /tests/{id}`, `/tests/{id}/test-runs`, then events and user sessions per run since the watermark
  (oldest open session, else the last poll) minus 5 minutes. First import: 45 days.
  A continuous test has one open run whose id is the test id, so sessions are tracked by time, not by run.
- **Sessions** come from both sources: Hub starts / one-offs and LVSI's own schedule. Source: `hub_kick`, `hub_schedule` (one-off),
  `le_schedule` (no Hub start within 2 minutes of the session).
- **Kick**: `PUT /tests/{id}/start` (comment `hub:<source>:<action id>`). LVSI turns the schedule on with it. Refused while a session
  is in flight (or a Hub start in the last 10 minutes has no finished session yet), and when no launcher is online.
- **Enable / Disable**: `PATCH /tests/enable|disable` (array body; non-empty `failedIds` = failure; re-read `isEnabled` after).
  Disable defaults to after the current session (`pending_disable`, applied on the poll after the session ends);
  Disable now needs `confirm: true` and aborts the session in flight.
- **LVSI time slots**: `GET/PUT /tests/{id}/active-time-slots`: `alwaysOn`, `daily` (96 slots), `weekly` (672 slots), 15 minutes each.
  The interval is never changed.
- **One-off runs** (hub.db `le_schedules`): at the time, if the test is already on: `skipped_already_enabled`. Else kick, watch the
  first new session to the end, then disable: `done`. No finished session by start + engine start timeout + 15 min:
  `needs_attention`, the test is left on (never disabled blind) and Teams is told. State survives a restart.
- Writes to LVSI (start, stop, enable, disable, time slots) are never retried. GETs retry 3 times on no response / 5xx.

## Status

| Latest scored sessions | Hub state | Teams alert severity |
| --- | --- | --- |
| Pass | ok | operational (recovery / pass notification when configured) |
| Login over the time threshold (`loginTimeThresholdExceeded`) | warning | degraded_performance |
| 1-2 failed in a row | warning | unchanged |
| 3+ failed in a row | down | major_outage (partial_outage when sessions per run > 1 and some passed) |
| Rig problem (`launcherOffline`, `accountDisabled`, `licenseSessionLimit`) | infra | unchanged; Teams alert once per session |
| LVSI not reachable 3 polls | unknown | unchanged; Teams alert |

Aborted sessions are ignored. Teams is notified on a change, and every 15 minutes while the test is on, only for a session that ended
in the last 24 h. Summary (120 characters max): `FAIL connectionInitializationTimeout | session 3dc848d9 | 11-16 13:05 CT | login 0s / total 59s | le_schedule`.
Tile key `lvsi:<first 8 of the test id>`. **Staged** (logged in the payload log, not sent) unless Sending and Teams are on and the
test's Teams switch is on.

## Tests in LVSI, load tests, accounts

- **Tests in LVSI** (`GET /api/app/le/catalog`, reads `GET /tests`): every test with type (continuous, load, application), state,
  schedule and whether the Hub follows it. Add comes from this list (the Hub reads the test first, so the id and the token are
  proven). Application tests are listed, not supported.
- **Load tests** are followed per run, not per session: each poll reads the last 10 runs (`GET /tests/{id}/test-runs`, then
  `GET /test-runs/{id}` for the counts). Run: `loginCounts`, `engineCounts`, `appExecutionCounts`, `euxScore`, `vsiMax`, state, result.
  Pass = completed with every login succeeded. Fail = any failed login, or no login. Aborted / abandoned are ignored.
  Teams: pass = operational; fail = partial_outage when some logins succeeded, major_outage when none did.
  One notification per finished run (`le_runs.status_page_send_state`). **Run now** = `PUT /tests/{id}/start`; a load test has no schedule, so
  Enable, Disable and LVSI time slots are refused. A one-off run starts the test, watches the run to its end (duration + 30 min)
  and does not touch enable/disable; it is skipped when a run is already going.
- **Send on** (per test): Every result (default; a failure reports an outage) or Pass only (a failure is recorded as
  `skipped`, nothing goes to Teams). Staging and the per-test Teams switch still apply.
- **Accounts and launchers** per followed test come from `GET /tests/{id}?include=all` (`connectionResources.accountGroups` and
  `launcherGroups`): account, domain, enabled, in use; launcher, online, version. Only that summary is kept. The connector
  (its command line can carry a TOTP seed placeholder) and the workload are never read into the Hub's tables or sent to the UI.
- **Accounts** (`GET /api/app/le/accounts`): every account in LVSI (`GET /accounts`) with enabled, in use, groups and the followed
  tests that use it.
- **Settings > Test** probes real reads: Version, Tests, Accounts, Launchers. `GET /auth/permissions/self` is not used: it answers
  403 for a System Access Token whatever its role.

### What LVSI exposes (v7), by object

| Object | Endpoints | Fields worth using |
| --- | --- | --- |
| Test (continuous / load / application) | `GET /tests`, `/tests/{id}` | name, type, schedule, interval, sessions, ramp/test/ramp-down minutes, state, time slots, `connectionResources` |
| Run | `/tests/{id}/test-runs`, `/test-runs/{id}` | created / started / finished, state, result, counter, comment |
| Load run result | `/test-runs/{id}` | login / engine / app-execution counts, EUX score, VSImax, active sessions |
| User session | `/test-runs/{id}/user-sessions` | login and session state, login start / end, session end, account, launcher |
| Events | `/test-runs/{id}/events` | event type, title, time, session (the failure reason) |
| Measurements | `/test-runs/{id}/user-sessions/{sid}/measurements` | per-session timers, EUX |
| Metrics and statistics | test-run `metrics` and `statistics` endpoints | aggregated series per run |
| Reports and screenshots | report, PDF and screenshot endpoints | not read by the Hub |
| Accounts, account groups | `/accounts`, `/account-groups` | username, domain, enabled, in use, groups |
| Launchers, launcher groups | `/launchers`, `/launcher-groups` | machine name, online, version, sessions |
| Applications, environments, notifications | `/applications`, `/environments`, `/notifications` | configuration only |

The Hub uses tests, runs, sessions, events, accounts and launchers.

## Where it sits

- **Monitoring > LoginVSI** (`#/monitoring/lvsi`): one row per followed test (status, last result). Header: Polling / Poll off (links to the
  configuration), Sending / Staged, page, Refresh (reads LVSI now), Add (LVSI test list inside the app).
- **Selected test**: Run now, After session, Disable now, Enable, Remove (confirm inside the app); Schedule, Time slots, Detail,
  Teams (last sent), Last read. Tabs:
  - **Results**: sessions (continuous) or runs (load). Login / session state and end time are in the row tooltip.
  - **Payload**: next Teams card preview (`GET /api/app/le/tests/{id}/payload`: body, Sends / Held, reason) and sent history.
  - **Log** (`GET /api/app/le/tests/{id}/log?kind=`): reads, errors, state changes, results, Teams sends / skips and actions.
  - **Schedule**: one-off runs (add / cancel) and LVSI time slots (Show, Always on / Daily / Weekly).
  - **Accounts**: the test's account and launcher groups.
- **Monitoring > Configuration > LVSI:** URL, token, certificate, poll, Test (connection check) and all LVSI accounts.
- **Run now** and one-off runs are refused (409) while Poll LVSI is off, because results are read only while polling is on.

## Settings and secrets

- `baseUrl` https only, no path or user info. Token: an API key / token credential set (`set:<id>`) or `env:NAME`; the token
  is an LVSI System Access Token created for the Hub. It is never returned by the API, logged or put in an error.
- TLS: exact SHA-256 pin of the LVSI certificate (LVSI ships a self-signed one) or a CA bundle. Verification is never off.
  Read certificate shows the certificate the URL presents (no token sent) for the operator to trust.

## Data

hub.db: `le_settings`, `le_tests`, `le_runs`, `le_sessions`, `le_events`, `le_schedules`, `le_log`, `le_actions` (every action, with actor,
request summary, HTTP status and result). Every action is also in the Hub audit log (`le.*`).

To remove the LVSI data, stop the service and run `deploy\Remove-HubLeTables.ps1` (counts only) or
`deploy\Remove-HubLeTables.ps1 -Apply` (copies hub.db to `hub.db.pre-le-drop-<time>`, then drops only the `le_*` tables).

## Permissions

| Action | Permission |
| --- | --- |
| View tests, sessions, schedules, time slots | `reach.config.read` or `settings.write` |
| Settings, add/remove tests, kick, enable, disable, time slots, one-offs, Read now, Test | `settings.write` |

## Threat model (STRIDE)

- **Spoofing**: LVSI is trusted only by its pinned certificate or a CA bundle; redirects are not followed. Hub users sign in as for every
  other route; LVSI actions need `settings.write`.
- **Tampering**: LVSI responses are parsed as JSON and stored as typed columns; test ids must be UUIDs; time-slot arrays are length- and
  type-checked; one-off times 1 minute to 90 days ahead.
- **Repudiation**: `le_actions` + the Hub audit log record actor, action, request summary and result for every write and setting.
- **Information disclosure**: the token lives in a DPAPI credential set (or the service environment), is masked in logs and errors and
  never returned. The Teams summary carries outcome, error type, session id prefix, times and source only (no account names).
- **Denial of service**: one poll per interval, paged reads capped at 5 pages, 15 s timeouts, no retries on writes; kick refused while a
  session is in flight. No new Connection Server load.
- **Elevation of privilege**: viewers can read only. Disable now needs an explicit confirm. No LVSI interval or test definition
  edits.
