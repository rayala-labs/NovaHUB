# Nova Hub Relay

**Author:** Kaveen Rayala

Nova Hub Relay is a small Windows service for collecting from infrastructure that the Hub server cannot reach. It supports fixed, read-only profiles only: Horizon, UAG, vCenter, Dell OME and Events DB.

## Boundaries

- One collection owner per component/profile: component override, then environment default, then direct Hub.
- The Relay works in outbound mode: it leases jobs and uploads results through Hub HTTPS.
- The Relay has no arbitrary command, PowerShell, WMI, WinRM, guest-collection or Help Desk action API.
- Collection defaults to five minutes. A Relay replaces the direct read; it never creates a second Connection Server poll.
- One collector per pod: either one Relay or the Hub. The pod's primary Connection Server decides which. When several Relays, or a Relay and the Hub, are assigned to Connection Servers of the same pod, only the owner of the primary reads it.
- For a Relay-owned pod the Hub's poll, light checks and monitoring pages do not read the pod. Help Desk lookups and lists that a Relay does not collect are still read by the Hub on demand, when it can reach the pod.
- A pod id the Hub reads itself outranks one a Relay reports, and a Relay's sample joins only Connection Servers assigned to that same Relay. When two Relays report the same new pod, the Connection Server listed first becomes its primary; an administrator can change it in the collector settings. A Relay's word about a pod is dropped when the server is taken away from it. Approve only Relays you trust: between two Relays the Hub can't tell which one reports a new pod correctly.
- One sample is recorded once. A late, older sample never replaces a newer one from the same Relay.
- One Events DB is collected by one connection. A second enabled connection to the same server, database and prefix is refused.
- Configured components remain visible with last-good data, source and age when a Relay or target is unavailable.
- Hub keeps one copy of the collected data per component and profile (last good). Finished jobs and result records are removed after 7 days. Removing a component, or deleting a Relay, removes its records.
- Changing a route cancels only the jobs of a Relay that no longer owns them. Other environments keep collecting.

## Authorization

Relay status is available through `relay.read`. Every mutation, installer download and enrollment action is enforced server-side for a signed-in local Nova Hub account holding the built-in Administrator role. AD, Entra, API-key and custom-role identities receive HTTP 403 even if they otherwise hold broad permissions.

The generic installer contains no credential or enrollment token. The local Administrator separately creates a random, single-use enrollment code that expires within 15 minutes. An enrolled Relay remains pending until approved.

## Agent protocol 1.0

Requests use TLS and these headers:

- `X-Relay-Id`
- `X-Relay-Timestamp` (Unix seconds)
- `X-Relay-Nonce` (16–96 URL-safe characters)
- `X-Relay-Sequence` (strictly increasing positive integer)
- `X-Relay-Signature` (HMAC-SHA-256)

The canonical signature input is:

```text
METHOD
/exact/path
relay-id
timestamp
nonce
sequence
sha256(body)
```

The 256-bit shared key is shown once to the enrolling Relay. It is DPAPI-protected on Windows. Hub also DPAPI-protects its copy and exposes only a SHA-256 fingerprint.

Replay controls are a five-minute timestamp window, one-time nonce and strictly increasing sequence. Revocation immediately disables the key and queued jobs.

Jobs and results use `schemaVersion: "1.0"`. Unknown fields, profiles and target fields are rejected. Targets contain a host and numeric port selected by Hub from an assigned component; the Relay never accepts a user-supplied URL.

Relay runner 1.1 supports full Events DB collection; the protocol does not accept arbitrary SQL. An Events DB job contains
only the assigned source, a numeric Hub-owned EventID cursor and a maximum of 500 events. The adapter internally builds
the allowlisted MAX/event/event-data SELECTs and returns at most 10,000 rows / 2 MiB. Hub retains watermark, session and
pending state. Relay-owned sources require an explicit SQL credential set and never fall back to Hub-local SQL.
Relay 1.0 supports the other profiles and an Events DB connection probe, but not full Events DB collection.

Limits:

- 2 MiB request/result body
- 10,000 rows
- 300 seconds per job
- 4 concurrent jobs
- 500 offline result records
- 5-minute default collection floor
- 500-character sanitized error text

## Threat model (STRIDE)

- Spoofing: one-time enrollment, pending approval, per-Relay key, HMAC, TLS and immediate revocation.
- Tampering: body hash, strict schemas, fixed profiles, assignment-bound component IDs, bounded target fields and idempotent sample IDs.
- Repudiation: audit enrollment creation/use, approval, assignment, credential delivery, accepted/rejected result metadata, rotation, revocation, download and deletion. Secret bodies are never audited.
- Information disclosure: least-scope component credentials, TLS transport, DPAPI at rest, field allowlists and no payload/auth body logging.
- Denial of service: rate/body/row/time/concurrency limits, stale rejection, bounded queue and no duplicate direct/Relay collection.
- Elevation of privilege: dedicated service identity, fixed adapters and no generic execution surface. Local Hub Administrator enforcement is authoritative at every mutation route.

## Windows Relay runner

The runner is `python -m hhd.relay.runner`. Its service host is `python -m hhd.relay.winservice`.
The separate installer registers `NovaHubRelay`; do not register it manually on production servers. Build output is
unsigned. Sign `NovaHub-Relay-Setup-<version>.exe` with your code-signing certificate, then an elevated local Administrator runs
`Publish-NovaHubRelayInstaller.ps1` with the exact approved certificate subject and thumbprint. The publish step validates
Authenticode and writes hash-bound release metadata. Hub refuses to list or download unsigned, mismatched or modified
packages, with one exception: an unsigned installer shipped inside the Hub release itself.

To ship an unsigned installer, pass `-RelayInstallerPath` and `-RelayUnsignedSha256 <hash>` to the Hub build. The hash is
stored in the application folder, which the Hub service cannot change, and the file is checked against it at every
request. Packages published under the data folder always need a valid signature. Windows shows "Unknown publisher" for
an unsigned installer, and its origin cannot be proven once it has left the Hub.

When embedding the Relay package in a Hub build, pass `-RelayInstallerPath`, the exact
`-RelayExpectedSignerSubject`, and the pinned `-RelayExpectedSignerThumbprint`. The Hub package builder independently
revalidates Authenticode, certificate identity and file hash; it does not trust the release sidecar by itself.
The build embeds the approved thumbprint in the Hub application tree. For a separately published package on an
existing Hub, set the service environment value `HHD_RELAY_SIGNER_THUMBPRINT` to the approved certificate thumbprint
and restart the Hub. At every metadata/download request, Hub revalidates Authenticode and the pinned thumbprint; the
publish folder ACL grants write only to SYSTEM and local Administrators and read-only access to the Hub service.

The local Hub Administrator downloads the package from **Settings › Monitored components › Relays**. The download is
authenticated, audited and sent with `Cache-Control: no-store` plus its SHA-256 header. The generic installer contains
no Hub URL, enrollment code or infrastructure credential.

Enrollment uses the console prompt so the one-time code is not placed on the command line:

```text
"C:\Program Files\NovaHubRelay\NovaHubRelay.cmd" enroll --hub https://hub.example:9443
```

Run it from an elevated prompt on the Relay server. The Relay service performs the enrollment, so the key is encrypted
for the service account and no other account can decrypt it. The one-time code waits in the access-controlled data
folder for a few seconds and is deleted before it is used.

The Relay always verifies the Hub certificate. A certificate from a public or company CA that Windows trusts needs
nothing more. For a self-signed Hub certificate, add `--hub-sha256 <fingerprint>`: the Relay then accepts exactly that
certificate. **Create code** shows the full command, with the fingerprint when the Hub certificate is self-signed.
Enroll again after a pinned certificate is replaced.

The Relay stores non-secret status in `%ProgramData%\NovaHubRelay\relay-state.json`. The HMAC key and bounded offline result queue are separate DPAPI-protected files readable only by the service identity and local Administrators after installer ACLs are applied.

Setup requires elevation and installs versioned runtime files under `%ProgramFiles%\NovaHubRelay`. Only SYSTEM and
local Administrators can modify the install tree; only SYSTEM, local Administrators and the `NovaHubRelay` virtual
service account can access the state tree. Upgrades preserve the DPAPI state. Removal is available only through the
elevated installer script; `-KeepData` preserves enrollment for a later reinstall.

The EXE launches like the Nova Hub installer. Its immutable IExpress command verifies a content-addressed bootstrap
before execution. The bootstrap reads and verifies its own bytes once, carries those exact trusted bytes into the
Windows Administrator elevation request, and runs them in memory. The elevated bootstrap creates an
Administrator-only staging directory directly under Windows Program Files, copies the embedded ZIP through a read
handle that denies writers, and verifies that private copy before expansion. Setup verifies every runtime, wheel,
script and application file against the immutable manifest hash and refuses extra files before executing packaged
Python.
This prevents both a writable `%TEMP%` elevation race and direct execution of a tampered standalone ZIP.

Each outbound cycle:

1. Uploads queued results.
2. Leases at most four jobs over verified HTTPS.
3. Runs only the fixed adapter for the assigned profile.
4. Clears delivered credentials from its in-memory job map.
5. Uploads results or retains them in the encrypted queue.

The runner backs off to five minutes while Hub is unavailable or rejects authentication. Revocation therefore stops new collection at the next lease/upload attempt. The Relay opens no listening port.
