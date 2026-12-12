# Ransomware on a Synology NAS: what is known, and what to do

Last checked: 2026-12-13.

## If files are being encrypted right now

1. **Do not switch the NAS off, do not restart it, do not uninstall anything.** The keys may exist
   only in the memory of the running process. Victims report that the key was recovered from the
   memory of a process that was paused but not ended ([V2EX][v2ex], *reported by a victim, not
   confirmed by anybody else*). A restart destroys that chance.
2. **Cut the internet connection** (unplug the router from the provider, not the NAS from power).
   Keep the local network if you need it for the next step.
3. **Freeze the process:** `nasctl incident contain --stop-sync`. It lists suspicious processes,
   asks, and pauses them with `SIGSTOP`. It never ends them. It also stops Cloud Sync, Synology
   Drive and Hyper Backup, so that encrypted files do not replace good copies elsewhere.
   `nasctl incident contain --release` undoes exactly this.
   Freezing needs [`deploy.stage_dir`](configuration.md#staging-folder). Without it only the sync
   packages are stopped, and nasctl ends with exit status 1. Set it now if you have not been attacked:
   `nasctl setup --stage-dir /docker/.nasctl`.
4. If the process that writes encrypted files is DSM's own file service, another computer is
   encrypting over the network. Disconnect that computer.
5. **Get professional help** before anything else is changed. nasctl does not capture memory and
   does not decrypt.

### What to preserve

- The running, frozen process: its memory, its program file and `/proc/PID`.
- `/var/log`, above all `auth.log`, `synoplugin.log` and `synoscgi.log`, and DSM's connection log.
- `/etc/crontab` and `/etc/cron.d`.
- The ransom note and a few encrypted files together with their unencrypted originals.
- **Old snapshots.** Do not let a retention policy run and do not create many new snapshots.
  `nasctl incident fix` refuses to set a retention while it finds encrypted files or cannot search
  everywhere, and also when snapshots exist that are older than `snapshots.retain_days`, because DSM
  would delete them at once. `--accept-snapshot-rotation` overrides both.

### Afterwards

- Report the crime to the police and, if personal data is affected, check your duty to notify the
  data protection authority.
- Restore only from snapshots or backups from before the attack, on a NAS that was reinstalled:
  an update closes the hole but does not remove what an attacker left behind. That is general
  incident practice; Synology has not published removal instructions that we know of.
- Change every password that was stored on or used with the NAS.

## What is known about the campaign ("C3RB3R")

| Claim | Source |
|---|---|
| Attackers exploit a vulnerability that was patched in December 2024 on outdated DSM versions, encrypt data and demand a ransom | [Synology, 2026-10-29][syno] |
| That statement refers to SA-24:20, whose critical entry is CVE-2024-10441 (remote code execution in the system plugin daemon) | [Synology][syno], [SA-24:20][sa2420] |
| The entry points are CVE-2026-13639 and CVE-2026-13684, fixed in September 2026 | [360][360], [SA-26:13][sa2613] |
| Encrypted files end in `.L0CK3D`; the note is `read-me3.txt` in every encrypted folder | [360][360] |
| Each file has its own ChaCha8 key, protected with a public RSA-2048 key | [360][360] |

Synology and 360 name **different** vulnerabilities. Nobody has explained the difference publicly,
so install every fix. Synology has not published file names, addresses or hashes.

### Only reported by victims or bloggers

These are what `nasctl incident --deep` looks for. They are unconfirmed, and their absence does not
prove that a NAS is clean.

- The ending `.LOCK3D` (letter O) ([Solar][solar]).
- A process named `libgld` ([V2EX][v2ex]).
- `/bin/libgld`, `/bin/qnetd`, `/bin/l0ck.enc`, a script `xdy5.sh` from `46.8.78.122`, cron files
  named `synotade.PID` in `/etc/cron.d`, and sign-in requests that contain `PLUGIN_VALUE_END`,
  `LD_PRELOAD` and `LD_DEBUG_OUTPUT` ([AFeng Blog][afeng]).
- An infected NAS with DSM 7.4.1-90080 Update 1 ([Solar][solar]). How the attackers got in is not
  known; they may have been there before the update.

## Closing the holes

`nasctl incident` shows what is open, `nasctl incident fix --dry-run` what would be changed.
`nasctl incident` and `nasctl ransom-scan` end with exit status 1 when something is wrong **or could
not be checked**; `skip` is never good news. Two cases that need your own eyes:

- DSM answers the question for its router rules with an error when no router is set up, and Synology
  documents no code for that. nasctl therefore reports the check as skipped: look at Control Panel >
  External Access > Router Configuration.
- `ransom-scan` looks for the files of this one campaign, in what the account may read. It names
  shared folders, and folders right below them, that are closed to the account. File Station does
  not tell about closed folders deeper down.

`incident fix` turns an immutable-snapshot lock off only when scheduled snapshots stopped coming and
DSM does not list support for the lock, or when you ask for it with `--only snapshot-lock`.

Update DSM first. Builds that fix the advisories nasctl tracks (all pages read on 2026-12-13):

| Branch | Needed | Because of |
|---|---|---|
| DSM 7.4 | 7.4.1-90080-2 | [SA-26:20][sa2620], [SA-26:21][sa2621] |
| DSM 7.3 | 7.3.2-86009-6 | same |
| DSM 7.2.2 | 7.2.2-72806-11 | same |
| DSM 7.2.1 | 7.2.1-69057-14 | same |
| DSM 7.1 | 7.1.1-42962-10 | same |
| DSM 6.2 | 6.2.4-25556-9 | same |

Packages: [SA-26:14][sa2614] and [SA-26:22][sa2622] (Calendar, Mail Station, PHP),
[SA-26:17][sa2617] (Plex Media Server).

## If the firewall shut you out

`incident fix` adds your own address and the expected networks first, reads the stored rules back,
and only then turns them on. Then it opens a new connection. If that fails three times, it switches
the firewall back over the connection that was open before the change, which the rules do not cut.

**That undo happens only while nasctl runs.** If nasctl is killed, or your computer sleeps, restarts
or loses its network between the change and the end of the test (usually some seconds), the new
rules stay active. They normally let you in, because your address is in them.
If they do not:

1. Try again from a computer in one of the allowed networks (`nas.allowed_networks`; without that
   setting all private networks are allowed), in the same network as the NAS and without a VPN.
2. Sign in to DSM there and switch the firewall off in Control Panel > Security > Firewall, or
   correct the rules named `nasctl`.
3. As the last resort hold the RESET button of the NAS for about 4 seconds until it beeps: that
   disables the firewall rules and auto block, but also resets the `admin` account and the network
   settings ([Synology][reset]). Do **not** do this while files are being encrypted.

[syno]: https://www.synology.com/en-global/company/news/article/C3RB3R
[360]: https://www.360.cn/n/13055.html
[v2ex]: https://www.v2ex.com/t/1252851
[solar]: https://bbs.kanxue.com/thread-293361.htm
[afeng]: https://afengblog.com/blog/synology-nas-c3rb3r-ransomware-rescue-guide.html
[reset]: https://kb.synology.com/en-us/DSM/tutorial/How_to_reset_my_Synology_NAS_7
[sa2420]: https://www.synology.com/en-global/security/advisory/Synology_SA_24_20
[sa2613]: https://www.synology.com/en-global/security/advisory/Synology_SA_26_13
[sa2614]: https://www.synology.com/en-global/security/advisory/Synology_SA_26_14
[sa2617]: https://www.synology.com/en-global/security/advisory/Synology_SA_26_17
[sa2620]: https://www.synology.com/en-global/security/advisory/Synology_SA_26_20
[sa2621]: https://www.synology.com/en-global/security/advisory/Synology_SA_26_21
[sa2622]: https://www.synology.com/en-global/security/advisory/Synology_SA_26_22
