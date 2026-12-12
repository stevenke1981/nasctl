# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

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
