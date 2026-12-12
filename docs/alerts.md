# Alerts

`nasctl alert` looks at the NAS once and reports what needs attention. Run it every few
minutes from a scheduler; with `--push` it tells a webhook only what changed.

```
nasctl alert [--since TIME] [--failed-threshold 20] [--window 60] [--no-update] [--push]
```

Exit status: `0` nothing needs attention, `1` at least one `critical` or `warning` finding
(or the webhook or the baseline file failed), `3` to `7` the NAS could not be checked at all
(input needed, sign-in rejected, address blocked by auto block, unreachable, certificate
changed). With `--json` the whole result is printed as JSON.

## Findings

Every finding is `{level, code, subject, kind, message}`. `level` is `critical`, `warning` or
`info`. `code` and `subject` identify a finding from run to run, so the message may contain
numbers that change. Text that comes from the NAS (disk names, accounts, folders) is escaped
on the terminal; the JSON keeps it as it is.

**Conditions** are true now and are reported on every run as long as they stay true.

| Code | Level | Meaning |
|---|---|---|
| `firewall_off` | warning | The DSM firewall is off. |
| `dsm_vulnerable` | critical | An advisory that `nasctl` knows applies and is not patched. |
| `dsm_no_fix` / `dsm_advisory_unknown` | warning | Affected without a fix, or the advisory says nothing about this version. |
| `dsm_outdated` | warning | Older than `nas.latest_dsm`. |
| `dsm_update_available` | warning | `SYNO.Core.Upgrade.Server check` reports an update. |
| `disk_not_normal`, `pool_not_normal`, `volume_not_normal` | critical or warning | State other than `normal`; critical when it says crash, fail, degrad, missing or lost. |
| `disk_smart` | warning | SMART status is not `normal`. |
| `ups_on_battery` / `ups_low_battery` | warning / critical | The UPS runs on battery or is low. A NAS without UPS support reports nothing. |
| `failed_signins` | warning | More than `--failed-threshold` failed sign-ins within `--window` minutes. |
| `package_volume` | warning | A package is not on `alert.package_volume`. |
| `folder_stale` | warning | A folder of `alert.folders` has no file newer than `max_age_minutes`. Subfolders are searched two levels down. |
| `snapshot_no_schedule`, `snapshot_off`, `snapshot_none`, `snapshot_stale` | warning | A shared folder has no schedule, it is off, it took no snapshot yet, or the newest one is older than `snapshots.max_age_hours`. |
| `snapshot_lock_unsupported` | critical | The snapshot lock is on, DSM does not list support for it, and there is no recent scheduled snapshot: the lock can silently stop them. |
| `snapshots_unavailable` | info | Snapshot Replication is not installed or the model has no snapshots. |

**Events** happened since the last run. They need the baseline, so the first run only writes
it.

| Code | Level | Meaning |
|---|---|---|
| `nas_restarted` | warning | The start time computed from the uptime moved. |
| `disk_gone` | critical | A disk of the last run is not listed now. |
| `disk_power_cycle` | warning | The SMART attribute named Power Cycles / Power_Cycle_Count rose without a restart. |
| `external_signin` | critical | A successful sign-in from outside `nas.allowed_networks` (without that setting: outside private addresses). |
| `signin_log_truncated` | warning | The sign-in log has more than 20 000 entries since the last run, so the oldest were not checked. Reported once; the next run starts from here. |
| `state_corrupt` | warning | The baseline file could not be read; it was set aside and a new one started. |

**What could not be read** is never reported as fine. Each check that fails produces
`<name>_unreadable` (a `warning`) with the reason, for example `firewall_unreadable`,
`storage_unreadable`, `smart_unreadable`, `signin_log_unreadable`, `clock_unreadable`,
`uptime_unreadable`, `config_unreadable`. A sign-in log that has entries but none that reads as a sign-in (another wording or language) is `signin_log_unreadable`, too. An answer of the wrong shape counts as unreadable,
too. When the NAS cannot be reached or signed in to, the single finding `nas_unreachable`,
`signin_rejected`, `auto_blocked`, `certificate_changed` or `access_unavailable` (all
`critical`) says that no check could run.

## The baseline

Events are found by comparing with `alert-<name>-<hash>.json` in the state folder
(`$NASCTL_STATE_DIR`, else the per-user data folder). It is written atomically after each run
and only one run works at a time (a lock file; a lock older than 30 minutes is taken over).
`--no-update` looks without writing anything (it does not even set a corrupt baseline aside),
so the next normal run still reports the events. `--since` looks for outside sign-ins since a
NAS time (`2026-12-13 08:00`) or an age (`30m`, `2h`, `1d`); it never starts later than the
last run, so a manual look cannot make sign-ins that nobody has seen disappear.

A run without `--push` moves the baseline, and so uses up the events of that run. When
`alert.webhook_file` is set, those events are kept for the next `--push` run (unless you used
`--no-update`), so a manual look does not take them away from the webhook.

The baseline moves only as far as it was read: when the sign-in log cannot be read, the
period is read again next time. Sign-ins that were reported once are remembered and not
reported again.

## Webhook

`alert.webhook_file` names a JSON file:

```json
{
  "url": "https://hooks.example.com/nasctl/TOKEN",
  "header": "Authorization: Bearer TOKEN"
}
```

`header` is optional: a string `Name: value`, or an object `{"Name": "value"}`. Both `url` and
`header` are secrets: keep the file readable only by you (`chmod 600`); `nasctl` never prints
them or puts them into an error. `url` must be https (http only for `localhost`,
`127.0.0.0/8` and `::1`). Redirects are not followed.

`--push` tells the webhook:

- **new** conditions (`warning` or `critical`) that it was not told about, or that got worse;
- **reminders** for conditions that are still there 24 hours after the last message;
- **events**, once;
- **resolved** conditions it was told about before;
- one **heartbeat** a day (`"heartbeat": true`, in the same message if there is one).

If nothing needs saying, nothing is sent. A condition of a check that could not be read is
neither resolved nor forgotten. If the POST fails (network, a status other than 2xx) the run
exits with status 1 and everything stays for the next run; events wait in the baseline (the
newest 200 are kept).

Body, `POST`, `Content-Type: application/json`:

```json
{
  "schema": "nasctl.alert/1",
  "nas": "home-nas",
  "sent_at": "2026-12-13T10:20:30Z",
  "summary": "home-nas: 1 new, 0 resolved, 1 event(s), 2 open",
  "text": "home-nas: 1 new, 0 resolved, 1 event(s), 2 open\nNew:\n  [warning] firewall: the DSM firewall is off\nEvents:\n  [warning] home-nas: home-nas restarted since the last run; it has been up for 5 minutes",
  "heartbeat": false,
  "open": 2,
  "new": [
    {"level": "warning", "code": "firewall_off", "subject": "firewall", "kind": "condition",
     "message": "the DSM firewall is off"}
  ],
  "reminders": [],
  "events": [
    {"level": "warning", "code": "nas_restarted", "subject": "home-nas", "kind": "event",
     "message": "home-nas restarted since the last run; it has been up for 5 minutes",
     "detected_at": "2026-12-13T10:20:30Z"}
  ],
  "resolved": [
    {"level": "warning", "code": "dsm_update_available", "subject": "dsm",
     "message": "DSM offers an update", "since": "2026-12-10T08:00:00Z"}
  ],
  "dropped_events": 0
}
```

`text` is for receivers that display one field; control characters from the NAS are escaped
in it. Whether a given chat service accepts this body has not been tried.

## Configuration

```toml
[nas]
name = "home-nas"                      # label in alerts; also part of the baseline file name
origins = ["https://192.0.2.10:5001"]
allowed_networks = ["192.0.2.0/24"]
latest_dsm = "7.4.1-90080-1"           # optional

[alert]
webhook_file = "/etc/nasctl/webhook.json"
package_volume = "/volume1"            # optional

[[alert.folders]]
path = "/surveillance/camera"          # a File Station path
max_age_minutes = 30

[snapshots]
shares = ["docs"]                      # empty: all shared folders
max_age_hours = 26
```

## Refused sign-ins

Every run signs in, and DSM's auto block counts wrong passwords. When DSM refuses the sign-in
(exit status 4) or blocks this address (5), unattended runs (`--no-input`, or no terminal)
stop trying: the pause is 10 minutes after the first refusal, doubled after each further
one, at most 6 hours. During the pause the run does not contact the NAS; it reports the same
finding and exit status and says until when it waits. A run in a terminal tries at once. A
successful sign-in ends the pause. The pause is kept in the baseline file, so `--no-update`
runs neither start nor end one. An unreachable NAS or a changed certificate does not start a
pause.

## Running it every 10 minutes

The scheduler's account needs a way to sign in without a prompt (`auth.password_command`,
the credential store, or `NASCTL_PASSWORD`); with `--no-input` a missing password is exit
status 3 instead of a hang. After changing the password, fix the credential: the pause above limits the damage but
does not replace that.

Cron (`crontab -e`):

```
*/10 * * * * /usr/local/bin/nasctl alert --push --no-input
```

systemd (`~/.config/systemd/user/nasctl-alert.service` and `.timer`; enable with
`systemctl --user enable --now nasctl-alert.timer`):

```ini
[Service]
Type=oneshot
ExecStart=/usr/local/bin/nasctl alert --push --no-input
SuccessExitStatus=1
```

```ini
[Timer]
OnBootSec=2min
OnUnitActiveSec=10min

[Install]
WantedBy=timers.target
```

Windows Task Scheduler (PowerShell):

```powershell
$action  = New-ScheduledTaskAction -Execute 'C:\Tools\nasctl.exe' -Argument 'alert --push --no-input'
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) `
  -RepetitionInterval (New-TimeSpan -Minutes 10) -RepetitionDuration (New-TimeSpan -Days 3650)
Register-ScheduledTask -TaskName 'nasctl alert' -Action $action -Trigger $trigger
```

The task runs as your account, so the credential store of that account is available while you
are logged on.

## Not tried on a real NAS

The field names behind the following come from public information about DSM 7.1 to 7.4 and are not
checked against a device: the uptime and clock format of `SYNO.Core.System info`, the UPS
`status` text, where `SYNO.Core.Package list` puts the install volume, the shape of the SMART
answer, `update.available`. When one of them differs the check reports `..._unreadable`
instead of passing.
