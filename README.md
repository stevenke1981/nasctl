# nasctl

`nasctl` audits, hardens and operates a Synology NAS from the command line, over the DSM 7 Web
API. It also runs as a Model Context Protocol (MCP) server, so that an AI assistant can look at
the NAS with read-only tools.

nasctl is an independent project. It is not affiliated with, endorsed by or supported by
Synology Inc. Synology and DSM are trademarks of their owner.

## Install

Ready-made programs for Windows, Linux and macOS are on the
[releases page](https://github.com/stevenke1981/nasctl/releases/latest): unpack the archive and
put `nasctl` on your `PATH`.

To build it yourself instead:

You need a recent stable Rust toolchain (Rust 1.95 or newer).

```
git clone https://github.com/stevenke1981/nasctl.git
cd nasctl
cargo install --path .
```

## Five-minute start

```
nasctl setup          # write the configuration, sign in once, pin the certificate
nasctl doctor         # check configuration, address, certificate, sign-in and permissions
nasctl status         # model, DSM version, uptime, security advisories
nasctl health         # disks, pools, volumes, UPS, CPU, memory
nasctl incident       # audit against known attacks (read-only)
nasctl alert --no-update   # one pass over all checks, nothing stored
```

`nasctl <command> --help` lists the options of a command. Add `--json` for machine-readable
output. `--yes` answers confirmations, `--no-input` never asks (status 3 instead).

For regular checks see [docs/alerts.md](docs/alerts.md); for an AI assistant see
[docs/mcp.md](docs/mcp.md).

## Commands

| Command | What it does |
|---|---|
| `setup` | Write the configuration, sign in once and pin the certificate |
| `doctor` | Check configuration, address, certificate, sign-in and permissions |
| `login`, `logout` | Keep or end a session; optionally store or delete the password |
| `whoami` | Show how nasctl is signed in |
| `trust` | List or reset trusted TLS certificates |
| `config` | Create or show the configuration |
| `api` | Call any DSM Web API |
| `status` | Model, DSM version, uptime and security advisories |
| `health` | Disks, pools, volumes, UPS, CPU and memory |
| `storage` | RAID members, missing disks and why a pool is degraded |
| `services` | File services, SSH, QuickConnect and auto block |
| `inventory` | Shared folders, packages, users, containers and tasks |
| `logs` | Sign-ins by account and address |
| `beep` | Why the NAS beeps, and silence it |
| `discover` | Find Synology devices on the local network |
| `exposure` | Test which ports answer on the LAN and public address |
| `volume` | List volumes or change their access-time setting |
| `pkg` | List, start, stop, install or uninstall packages |
| `incident` | Audit against known attacks; fix and contain |
| `ransom-scan` | Search the shared folders for ransomware traces |
| `docker` | Containers, images, logs and compose projects |
| `fs` | List, upload, download and delete files |
| `root-exec` | Run a script once as root |
| `net` | Show the network or change an interface |
| `time` | Show or set time zone and time server |
| `task` | Scheduled tasks |
| `upgrade` | Check for, download and install DSM updates |
| `alert` | Check health and security; push changes to a webhook |
| `mcp` | Model Context Protocol server on stdio |

## Safety rules

- Commands that change the NAS, or are hard to undo, ask first. With `--no-input` that is exit
  status 3; `--yes` answers the question.
- The MCP server and `alert` without `--push` never write to the NAS. The MCP connection
  refuses writes whatever a command does.
- Passwords, tokens, session ids and webhook addresses are secrets: they are not printed,
  logged or put into error messages or process arguments.
- Names, log lines, file and container names come from the NAS and are escaped before they are
  shown in a terminal. Serial numbers and MAC addresses are not printed.
- A setting is read back after it was changed; "DSM said success" is not taken as proof.
- A part that cannot be read is shown as unreadable with the reason, never as good, and it does
  not hide the rest of a report. `alert` follows the same rule.
- Exit status: 0 ok, 1 failed or needs attention, 2 usage, 3 input needed, 4 sign-in rejected,
  5 blocked by auto block, 6 unreachable, 7 certificate changed.
- No telemetry. nasctl only talks to the addresses you configure (and, for `upgrade`, to
  Synology's download service, and for `alert --push`, to your webhook).

## Not tried on a real NAS

No command of nasctl has been run against a real NAS. The code was written from Synology's
public documentation and other public information about DSM 7.1 to 7.4 and tested only against a simulated
DSM. Field names, answer formats and DSM's behaviour may differ on your model and version; a
check that cannot read an answer says so instead of passing, but a command that changes
something can still do the wrong thing.

Start with the commands that only read: `doctor`, `status`, `health`, `storage`, `services`,
`inventory`, `logs`, `incident` (the audit), `ransom-scan` and `alert --no-update`. Be careful
with the commands that change things, in this order of risk: `upgrade` (the NAS restarts),
`net` (a wrong address can cut your own connection), `incident fix` (the firewall step),
`root-exec` and the other root scripts, `pkg` and `volume`. Before one of them have a current
backup and physical access to the NAS (a screen or at least the power button and a way to
reach it from the LAN).

Root scripts (`root-exec`, `net`, `incident contain` and the `admin` step of `incident fix`)
need `deploy.stage_dir` in the configuration: a File Station folder the account can write,
for example `/docker/.nasctl`. Administrators can read a root script while it runs, so never
put a secret in one.

## License

MIT, see [LICENSE](LICENSE).
