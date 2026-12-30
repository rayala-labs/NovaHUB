# Monitoring › Compliance

**Author:** Kaveen Rayala

One list of the monitored components, with the version each one runs, the vendor's latest, and every reported CVE that hits a product in use (exploited ones marked).

Viewing needs `reach.config.read` or `settings.write`. Every change needs `settings.write` and is audited.

## Components

Built from the last poll snapshot only (`tree_snapshot.pods()`). No extra Connection Server, vCenter or OME calls.

| Type | Version from |
|---|---|
| Connection Server | CS row `version` / `build` |
| Windows (CS) | CS row `osVersion` (Windows build) |
| UAG | gateway row `version`; also address, gateway type, gateway status, last contact (same snapshot) |
| vCenter | vCenter row `version` / `build` |
| ESXi | vCenter direct `hardware.version` / `build`, else the Horizon ESXi row `version` |
| Dell BIOS / iDRAC | Dell OME firmware rows of the host |
| Windows (Image) | golden image of a pool or farm (listed without a version) |

A component that stops answering stays on the list with its last good data and age (Seen).

## Status

- Up to date: running is at or above the newest Latest versions row on the component's own line (and model for Dell). A 7.0 / 8.0 host is never measured against 9.x; the newest release on any line shows as Newest release (a hidden column).
- Patch behind: a newer row exists in the same line (ESXi / vCenter 8.0.3, Horizon major.minor, UAG YYMM, Windows OS build, Dell model).
- Release behind: the newest row on the line is in a newer train.
- Unknown: version not read, no Latest versions row for the line, or the running build not read while the row has one (Build not read).

## Risk

One word per component, and per CVE on the CVEs tab.

- Critical: an open CVE that is exploited (CISA KEV) or CVSS 9.0+.
- High: an open CVE with CVSS 7.0+.
- Medium: any other open CVE, or a release behind.
- Low: a patch behind, no open CVE.
- OK: up to date, no open CVE.
- Unknown: no open CVE and the version could not be compared.

Open = Affected or Check build. Action is the one thing to do: Patch to <Fixed in>, Apply vendor fix, Verify build, Update to <latest>, or the reason it is Unknown.

## Pages

- Overview (default): risk tiles, risk by type (with patch / release behind and exploited counts), and what to do first (one line per risk, type and action, with the number of components). Type links open the Components tab for that type.
- Components: Risk, Name, Running, Fixed in, Latest, CVEs, Exploited, Action. Status, Max CVSS and Newest release are in Columns. Every list shows 10 rows with Show more / Show all / Show less.
- Latest versions: one table, Manual rows and Advisory rows (Source).

Amber (warn) means a CISA KEV CVE hits the running version. Being behind is information only.

- Fixed in: the highest fix the vendors name for the component's open CVEs. ESXi / vCenter only look at the running 7.0 / 8.0 line, so it is the patch to apply without a major upgrade. Empty when no open CVE names a fix (CVE-2024-37085 on ESXi 7.0: none from Broadcom).
- Latest: newest version known for the product (reference).
- Latest in line: newest known on the running line (ESXi / vCenter major.minor, Horizon 8, every UAG, Windows OS build, Dell model), shown only when newer than running.

## CVE matching

In scope (a CVE is listed when it hits a product in use, not only when it is exploited):

- CISA KEV entries for VMware ESXi, vCenter, Horizon, UAG, Microsoft Windows and Dell BIOS / iDRAC (Exploited: Yes, amber).
- Any NVD CVE with a CPE on those products (Exploited: No).
- NVD keyword hits (Horizon / Connection Server, UAG, vCenter, ESXi) that have no CPE, once the CVE record names the product.
- Omnissa security advisories (Horizon, UAG; "Multiple Omnissa Products" counts for both). Advisories carry no version table the Hub reads, so the row is Check build "See OMSA-…" until a Decision sets Fixed in / Not affected. Advisory-only CVEs older than last year are left out.
- CVEs found with Search and kept on the list (Keep on list; Remove to drop). Up to 200; re-read on every refresh.

Per component and CVE, in this order:

1. Decision Not affected: Accepted.
2. Decision Fixed in: Fixed when running is at or above it, else Affected.
3. The vendor's CVE record (`cveawg.mitre.org`, CVE 5 `affected[].versions`): exact fixed builds.
   - ESXi: `ESXi80U3d-24585383` = Update 3, fixed in build 24585383. Same Update: Affected below that build. Older Update than any listed: Affected. Newer: not affected.
   - vCenter: `8.0 U3b` names a release, not a build. The build comes from a Latest versions row whose Note says `8.0 U3b`; without one the CVE shows Check build "Add 8.0 U3b with its build to Latest versions". vCenter 9 lists plain numbers (`9.1.1.0200`).
   - A product written as free text in the record (`7.x before 7.0 U1c`) is left to NVD.
4. NVD CPE ranges (Windows build ranges, older VMware records). Affected rows say Fixed in <end-excluding bound>.
   - ESXi: NVD lists vulnerable patch letters (`7.0` `update_3g`). The CVE records name builds for later letters (`ESXi70U3p-23307199`); a running build at or after a later named letter is not affected. Otherwise Check build "Fixed in <that letter> or earlier". Two-letter security patches (`U3sq`) are not used to place letters.
   - vCenter NVD hits stay Check build (NVD only knows the Update).
   - Horizon 8.16 and later (newer than the 8.x to YYMM map, ends 8.15 = 2503) compare as after 2503; Check build only against a YYMM bound after 2503.
   - Dell iDRAC: the NVD CPE decides the generation (firmware 3.x and later iDRAC9, 2.x iDRAC7 / 8); the CVE record is not used, it doesn't say the generation. Record version `unspecified` = no lower bound.

A failed CVE record read keeps the last good ranges for that CVE.

## Search

CVEs tab › CVE: any CVE id, any vendor (Microsoft, Broadcom, Nutanix, Oracle...). Shows the record (CVSS, assigner, affected products, summary), whether the Hub tracks the product, the Omnissa advisory when one exists, and the components it hits. Needs feeds on; one search every 3 s. Keep on list adds it to the CVEs tab.

## Teams: new CVE

Monitoring › Configuration › Teams › Compliance › New CVE reported. Disabled by default. Needs Teams on and a webhook (same as the other alerts).

- Sent for a CVE that starts to hit a monitored component (Affected or Check build). Checked once a day at 02:00 CT (and on Refresh / Check now) against the last feed read, hub.db and the poll snapshot only.
- No flood: while the rule is Disabled, and on the first run, every CVE that already hits is recorded without a message. Turning it on sends nothing for those.
- Severity: Critical = exploited (CISA KEV) or CVSS 9.0 and above; Warning = the rest. Scope limits it to named components or pods.
- Message: CVE and name, severity and CVSS, exploited (KEV added / due, ransomware), published, the components it hits by type (count, names, running version), Fixed in per type, State, summary, required action, advisory id. Reference links as buttons and in Links: NVD, CVE record (cve.org), CISA KEV (exploited only), Omnissa advisory (only `https://www.omnissa.com/` links), the Compliance page.
- At most 10 messages per run, the rest on the next run (next day, or Refresh). A rejected post is retried on the next runs, 3 tries. With Teams off the message is staged in the poll log.
- Send test posts a sample CVE ([TEST]).
- Data sent to Teams: CVE ids and public text, host names, versions; the same kind of data the Hub alarm messages carry. State (`teams_cve_watch` in hub.db settings) holds CVE ids only.

## Latest versions

Manual rows (Latest versions tab) outrank rows derived from the vendor CVE records (newest "fixed before" version per product and line, source Advisory). Derived: ESXi, vCenter, Horizon, UAG. Not derived: Windows, Dell.

## Feeds

Off by default (Feeds tab › Turn on). Read in the daily check at 02:00 CT; Check now (or page Refresh) at most every 10 minutes while feeds are on.

The daily check covers components seen, feeds (when on), CVE match, Teams new-CVE message, once a day at 02:00 in the display zone, or on Refresh. Between checks the page shows the last result (Checked / Next); edits to Latest versions, decisions and notes show at once.

| Feed | URL | Cap |
|---|---|---|
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | 16 MB |
| NVD (KEV only) | `https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev` (paged, 6.5 s apart, no API key) | 96 MB |
| NVD (products) | same API: `virtualMatchString=<CPE>` per product in use, `keywordSearch` (product names, 119-day window), `cveId=` for a search | 96 MB |
| Omnissa advisories | `https://www.omnissa.com/omnissa-security-response/` (listing table only) | 6 MB |
| CVE record | `https://cveawg.mitre.org/api/cve/<CVE id>` (in-scope non-Windows only, ~22, 0.3 s apart) | 2 MB each |

A failed KEV read keeps the last good list. A failed NVD read keeps the last NVD ranges.

## Tables (hub.db)

`compliance_cve`, `compliance_feed`, `compliance_catalog` (Latest versions, 500 rows max), `compliance_decision`, `compliance_seen` (last-good components, 30 days), `compliance_watch` (kept CVEs, 200 max), `compliance_note` (per CVE: Change made 1000 chars, Notes 2000 chars).

## Notes

CVE window › Notes: Change made and Notes per CVE (`PUT /api/compliance/note`, `settings.write`). Both empty removes the note. Shown in the window, as optional CVEs list columns and in Export.

## Audit

`compliance.settings`, `compliance.refresh`, `compliance.latest.add`, `compliance.latest.delete`, `compliance.decision`, `compliance.decision.clear`, `compliance.watch.add`, `compliance.watch.remove`, `compliance.note`.

## Threat model

The feeds make outbound internet reads from the Hub server.

- Spoofing. HTTPS with certificate checks (`tlstrust.verify_arg`, system / configured CA store). Hosts are fixed in code (`www.cisa.gov`, `services.nvd.nist.gov`, `cveawg.mitre.org`, `www.omnissa.com`); any other host is refused before connecting. Redirects off.
- Tampering. Responses are parsed as JSON only (no code, no pickle, no YAML). A tampered feed can at worst show wrong CVE states; it cannot change Hub settings or reach Horizon. CVE ids are checked against `CVE-YYYY-NNNN` before they go into a URL. The Omnissa page is read for its embedded JSON table only (never rendered, no script run).
- Repudiation. Feeds on/off, Check now, Latest versions and decisions are audited with the user. Feed results (time, count, error) are kept per feed.
- Information disclosure. GET only, no credentials, no cookies, User-Agent `NovaHub-compliance`. What is sent is a CVE id, or a public product name / CPE prefix (for example `unified_access_gateway`); no host names, versions or addresses leave the server. The page shows host names and versions to users who can already see them on Infrastructure.
- Denial of service. Off by default; one check a day; Check now limited to every 10 minutes and one at a time; size caps per response; 30 to 120 s timeouts; NVD paced under its public rate limit. Runs in a worker thread, not on the event loop. No Connection Server calls.
- Elevation. Read-only API for users with `reach.config.read`; writes need `settings.write`. Search (`GET /api/compliance/lookup`) makes an outbound read per call, so it needs the same permission and is throttled. The Hub never pushes anything to a vendor or a component.

## Limits

- The Broadcom and Nutanix support portals are not read. VMware / Broadcom CVEs come from NVD and the CVE records; Nutanix CVEs are found with Search only, and Nutanix products are not in the inventory.
- Microsoft CVEs come from NVD, for the Windows builds the Hub reads.
- Latest versions for Windows and Dell BIOS / iDRAC are entered by hand.
- The Windows build of golden images is not read.
