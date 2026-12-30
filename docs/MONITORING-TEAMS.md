# Monitoring and Microsoft Teams alerts

**Author:** Kaveen Rayala

Nova Hub scores Omnissa Horizon infrastructure and VDI components on every alarm poll, debounces worse statuses, and sends **Microsoft Teams** webhook messages when alerting is enabled. Monitoring runs entirely on-premises.

## What Monitoring does

| Capability | Description |
| --- | --- |
| **Components** | Connection Servers, gateways (UAG), vCenter, ESXi clusters, RDS farms, desktop pools, AD, SAML, True SSO, event database, service accounts, and custom feeds |
| **Health rules** | Shipped in `monitoring_rules.json`; operators may override levels, secondary levels, ignore lists, and pool low-water marks in the UI |
| **Site roles** | Primary vs secondary (DR) per discovered Horizon site; secondary failures are informational while the primary site is available |
| **Debounce** | A worse status is sent only after N consecutive scored polls (default 3 × alarm poll interval) |
| **Run check now** | Live read-only poll for one component or all; never sends alerts |
| **Poll log** | 24 h retention of scoring traces, staged payloads, and Teams delivery results |
| **How it works** | Generated from the same rules file and live settings the scorer uses (`#/monitoring/how`) |
| **Environment Health** | Overview of component status from the last poll |

## Microsoft Teams

Teams is the **only** outbound alert channel for Monitoring component status, Hub alarms (per-type rules), Critical Pools capacity, compliance CVE discovery, and LoginVSI continuous-test results.

### Webhooks

- Add one or more named webhooks under **Monitoring › Configuration** (`#/monitoring/connection`).
- URLs are encrypted at rest (DPAPI on Windows; appliance secret store on Linux) and shown masked in the UI.
- Each component and each Teams rule selects which webhooks to use; an empty list means all enabled webhooks.

### Card formats

Nova Hub posts **Adaptive Card** JSON when the webhook accepts it, and falls back to **MessageCard** (Office 365 Connector) when needed. Titles include component name, severity, and environment context from the poll snapshot.

### Component alert lifecycle

| Phase | When | Teams behaviour |
| --- | --- | --- |
| **Outage start** | Status moves from Operational to Degraded, Partial, or Major | New card with summary and key facts |
| **Change** | Severity changes while non-operational | Update card |
| **Repeat** | Still not Operational after `teamsRepeatMin` (default 30 min) | Repeat reminder (configurable globally and per component) |
| **Recovery** | Returns to Operational | Recovery card when `postRecovery` is on (default) |
| **Stale data** | No readable poll longer than `maxDataAgeMin` | One stale-data warning (when enabled) |

Hub alarms and CVE rules follow the same start / change / repeat / recovery pattern where applicable.

### Sending gates

Nothing is delivered unless **all** of the following pass:

1. **Sending** (master toggle) is on.
2. **Teams** is enabled globally.
3. The component (or Teams rule) is enabled for Teams at the configured minimum severity.
4. At least one webhook is enabled and selected.
5. Data is not Unknown or stale (component rules).
6. The component is not inside a **local maintenance window** (mute only).

**Dry run** and **Staging** build the same payloads and write them to the poll log without HTTP delivery.

### Retries

Teams posts retry on no response, HTTP 408, 429, and 5xx with configured backoff. HTTP 400, 401, 403, and 404 are not retried.

## Health rules

Rules live in `backend/hhd/notify/monitoring_rules.json`. The UI stores overrides in `hub.db` (levels, secondaryLevels, ignore, pool lowWater).

- Levels are evaluated **top to bottom**; first match wins; no match = Operational.
- **Major outage** requires a level that states user impact, or every site down for that component.
- **Secondary sites** use `secondaryLevels` and are capped; while the primary site is available, secondary results are Teams-informational only.
- **ESXi** scoring is Teams-only (warning / critical thresholds per cluster); it does not raise a component outage status.
- **Pools** are scored only on pods in the restricted environment; elsewhere pool components show as not applicable.

Edit thresholds: **Monitoring › Health rules** (`#/monitoring/rules`).

## Local maintenance windows

Maintenance is **local to Nova Hub**: it mutes Monitoring and Teams output.

| Window type | Effect |
| --- | --- |
| **Component** | Suppresses outage and Teams alerts for that component for the window duration |
| **Server** | Excludes that server from scoring and Teams alerts until the window ends |
| **Change request** | Planned VDI change: requires a change id; use dry run first |

Component maintenance uses `under_maintenance` / `maintenance_complete` semantics in scoring traces only (for operator clarity in logs and How it works).

## Permissions

| Action | Permission |
| --- | --- |
| View Monitoring tabs, poll log, How it works | `reach.config.read` or `settings.write` |
| Change settings, components, rules, maintenance, Teams webhooks, Sending | `settings.write` |

Changes are audited in **Settings › Access control › Audit log**.

## CLI

Export or import component configuration (tiles, Teams mappings):

```text
python -m hhd monitoring-export --file tiles.json
python -m hhd monitoring-import --file tiles.json
```

## Related docs

- [ALARMS.md](ALARMS.md) — Hub alarm engine and Teams alarm rules
- [LE-CONTINUOUS-TESTS.md](LE-CONTINUOUS-TESTS.md) — LoginVSI continuous tests and Teams
- [COMPLIANCE.md](COMPLIANCE.md) — CVE compliance and Teams CVE alerts
- [APP-ROLES.md](APP-ROLES.md) — roles that gate Monitoring settings
