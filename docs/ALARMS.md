# Alarms

**Author:** Kaveen Rayala

**Alarms** lists what the background poller found: Horizon components down or warning, certificates and the
license close to expiry, Pools short on capacity or failing to provision, RDS hosts over the load limit, low datastores and
down machines. Each alarm keeps its start time, last-seen time, clear time and who acknowledged it.

- **Read-only.** The poller signs in with a read-only service account and makes GET calls only (plus Horizon's sign-in/sign-out). Acknowledge
  and threshold edits are saved on the Nova Hub server; nothing is written to Horizon.
- **Teams.** Alarm messages to Microsoft Teams are off by default; see [MONITORING-TEAMS.md](MONITORING-TEAMS.md). There is no email.
- **Store:** SQLite at `%ProgramData%\NovaHub\data\hub.db` (or `HelpDesk:DataDirectory`, or `Reach:Alarms:DatabasePath`).
  Alarms are kept until an administrator purges them in Settings > Backup & restore > Data retention.
- **An alarm clears** when a later poll reads the same list completely and the condition is gone. If a list can't be read, its alarms
  stay open.
- **Thresholds** (Settings > Alarms): certificate 30 days, license 60 days, datastore under 10% free, Pool available under 5%, RDS host
  at or above 90%. Defaults come from `Reach:Thresholds`; saved edits apply to Infrastructure and the poller right away.
- **Snapshot:** CSV or JSON download from the Alarms view (`GET /api/reach/alarms/snapshot?format=csv|json`).
- **Permissions:** Nova Hub roles decide who may view (`alarms.read`), acknowledge (`alarms.acknowledge`) and change thresholds
  (`reach.settings.write`). The built-in Viewer role can only view. See [APP-ROLES.md](APP-ROLES.md).

## Turn the poller on

The poller needs at least one Connection Server and a read-only account. Without them it stays off and the Alarms view says so.

1. Create a read-only Horizon service account (Horizon role with read-only privileges, all access groups).
2. In Settings > Monitored components > Credential sets, save the account.
3. Add each Connection Server and assign the credential set.

### Account from the configuration file

A Connection Server without a credential set uses the account in `Reach:Alarms:Poller`, when one is configured (Windows only
for the password file):

1. On the server, elevated: `deploy\Set-NovaHubAlarmCredential.ps1` (prompts for the password; writes a DPAPI LocalMachine
   file readable only by Administrators, SYSTEM and the service account).
2. In `%ProgramData%\NovaHub\appsettings.Local.json`:

```json
{ "Reach": { "Alarms": { "Poller": {
  "Servers": [ "https://<connection-server>" ],
  "Domain": "<DOMAIN>", "Username": "<service account>",
  "PasswordFile": "%ProgramData%\\NovaHub\\secrets\\alarm-poller.bin" } } } }
```

3. Restart the service.

The password can also come from the environment variable named by `Reach:Alarms:Poller:PasswordEnvironmentVariable`
(`HHD_ALARM_POLLER_PASSWORD`). Never put a password in an `appsettings` file.
