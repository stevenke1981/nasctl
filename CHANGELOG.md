# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0] - 2026-12-13

### Fixed (review)

- `alert`: a first run that could not read the sign-in log no longer disables outside
  sign-in events for good; a log without any recognisable sign-in is unreadable and keeps the
  baseline; `--since` never starts later than the last run; a run without `--push` queues its
  events for the push job; a log over 20 000 entries is reported once and the baseline goes
  on; refused sign-ins pause unattended runs (10 minutes, doubling, at most 6 hours);
  `--no-update` no longer renames a corrupt baseline; `health` and `alert` judge the UPS
  state alike (`OL CHRG` is fine).
- `mcp`: a time limit of 5 minutes per call, `ransom_scan` limited to 1 minute per search,
  and a second scrub of secrets and control characters in results.
- `root-exec` and every command that runs a script as root: the output no longer comes back
  empty where `dd` is the one of uutils coreutils (Ubuntu since 25.10), which truncates its
  output when it reads nothing.

### Added

- `nasctl alert`: one pass over firewall, DSM version and advisories, updates, disks, pools,
  volumes, UPS, failed sign-ins, package volume, watched folders and snapshots. Events since
  the last run (restart, disk gone, power cycles, sign-ins from outside the expected networks)
  come from a baseline file. What cannot be read is reported as `..._unreadable`.
- `nasctl alert --push`: sends new conditions, reminders, events, resolved conditions and a
  daily heartbeat to a webhook; a failed POST keeps everything for the next run.
- `nasctl mcp`: a Model Context Protocol server on stdio (protocol versions 2025-06-18 and
  2025-11-25) with read-only tools generated from the command line definition.
- Documentation: `docs/alerts.md`, `docs/mcp.md`; CI for Windows, Linux and macOS.
