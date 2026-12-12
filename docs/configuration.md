# Configuration

`nasctl setup` writes the configuration, `nasctl config init` writes a commented file with every
setting, `nasctl config show` prints what is in use, and `nasctl doctor` checks it.

## Files

| What | Where |
|---|---|
| Configuration | `--config FILE`, else `NASCTL_CONFIG`, else the file `nasctl config path` prints |
| State | `NASCTL_STATE_DIR`, else the user's local data folder |

The state folder holds:

| File | Content |
|---|---|
| `certificates.json` | SHA-256 fingerprints of trusted certificates, one per address |
| `session.json` | **Secret.** The session `nasctl login` keeps |
| `devices.json` | **Secret.** Tokens of a trusted device, per account and address |

On Linux and macOS nasctl creates these files and the configuration with mode 600. On Windows it
sets no permissions of its own: the files are protected by the user's profile folder. If you move
the state folder elsewhere with `NASCTL_STATE_DIR`, protect that folder yourself.

## Setup

```bash
nasctl setup --origin https://192.0.2.10:5001 --username ops \
  --password-command op read "op://Private/NAS/password"
```

Setup signs in once and writes the file only if that worked. It changes only the settings you
named. Comments in an existing file are lost; the previous file is kept as `config.toml.bak`.
`--password-command` takes everything after it, so it must be the last option. Instead of it, use
`--keyring` (store the password in the system's credential store) or `--env` (read
`NASCTL_PASSWORD` each time). With `--no-input`, exit status 3 lists everything that is missing.

## Address

`nas.origins` is a list such as `["https://192.0.2.10:5001", "https://nas.example:5001"]`. The first
address that accepts a connection within `nas.connect_timeout_secs` is used. Proxy settings of the
system are ignored, and redirects are reported but not followed. `http://` works, with a warning:
the password and all data are readable on the network.

## Certificate

With `tls.verify = false` (the default) nasctl stores the certificate it sees first and from then on
accepts only that one. Compare the fingerprint printed on the first connection with the one in DSM;
a first connection from an untrusted network proves nothing. If the certificate changes, nasctl
sends nothing and ends with exit status 7. After you replaced or renewed the certificate yourself:

```bash
nasctl trust --reset https://192.0.2.10:5001
```

With `tls.verify = true` the certificate must be valid for the system's certificate authorities.
Use that with a certificate that is renewed automatically, for example from Let's Encrypt.

## Account and password

The account is `NASCTL_USERNAME`, else `auth.username`, else you are asked. The password comes from
`auth.source`:

| Value | Password |
|---|---|
| `command` | First line that `auth.password_command` prints |
| `keyring` | Credential Manager, Keychain or Secret Service; stored with `nasctl login --save` |
| `env` | `NASCTL_PASSWORD` |
| `prompt` | Asked for in the terminal |
| `auto` (default) | The first of these that is set up, in this order |

Never write a password into the configuration file. Commands are a program and its arguments; no
shell is involved, and they must finish within 60 seconds. On Windows, name scripts with their
extension (`tool.cmd`). If a configured command fails, nasctl stops instead of trying another
source. Entries of the credential store are found by `auth.keyring_service` and account: use
another service name for each NAS.

One run of nasctl never sends a rejected password again, because DSM blocks an address after a few
failures. A scheduled job starts anew each time, so stop it before you change the password.

## 2-step verification

The code comes from `auth.otp_command`, else you are asked. To need a code only once, run
`nasctl login --trust-device`. The computer then appears in DSM's list of trusted devices as
`session.device_name`.

## Staging folder

Some commands need root: `incident contain`, `incident --deep`, the step of `incident fix` that
disables the account `admin`, and `root-exec`. DSM offers no call for that. nasctl uploads a script
to the folder `deploy.stage_dir`, runs it once through Task Scheduler, fetches the result and
removes everything again.

The setting is **empty by default**, and these commands then do nothing but say so. Set it before
you need it; an attack is a bad moment for that:

```bash
nasctl setup --stage-dir /docker/.nasctl
```

It is a File Station path: a shared folder, then folders below it. nasctl creates the last folder if
it is missing. Use a folder that only administrators can write to. The script and its result are
readable there for a short time, so nasctl never puts a secret into them. `nasctl doctor` warns while
the setting is empty.

## Sessions

Normally each run signs in and out again. `nasctl login` keeps the session for later runs; when it
has expired, nasctl signs in again once and keeps the new one. `nasctl logout` ends it, and
`nasctl logout --forget` also deletes the stored password and all device tokens.
