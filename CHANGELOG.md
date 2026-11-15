# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `daemon.status` reads what pssid-daemon 2.0+ publishes in
  `/run/pssid/status.json`. It warns when the probe refused a delivered config,
  when the config on disk is not adopted yet (its digest differs from the one
  the daemon runs), when the daemon's status stops updating, when some batches
  cannot run, and when a target has failed three times in a row; it is critical
  when the daemon runs no batch at all. It does not apply to an older daemon,
  which publishes no status, so those probes report as before.
- A check may return None when it does not apply to a probe.

### Fixed

- `$placeholders` are resolved with the daemon's rule: a reference is `$`
  followed by letters, digits and underscores, and is replaced only by the
  metadata key of exactly that name. Before, a key that was part of another
  (`name` inside `$ifacename`) could supply the value, so `interfaces` could
  report a missing interface the daemon never uses.
- A host group whose `hosts`, `hosts_regex` or `batches` is not a list is
  ignored for that field, as the daemon does. Before, a bare string was
  searched as text (`"probe-10"` matched probe-1) and `null` made the check
  raise.
- `interfaces` resolves `$placeholders` in `test_interface` from host and
  group metadata the way the daemon does (host `data` first, then each matched
  group's, first key wins). Before, every probe on the GUI's default
  `$ifacename` + group-data setup got a false "unresolved placeholder" warning.

## [0.1.0] - 2026-10-21

First release as a standalone repository. Previously developed under
`projects/pssid-probe-health` in `pssid-wpa-credential-manager`.

### Added
- `pssid-probe-health` CLI: seven checks (`config.present`, `config.age`,
  `host.known`, `wpa.configs`, `daemon.running`, `interfaces`, `credmgr.sync`),
  human and `--json` output, Nagios-style exit codes 0 / 1 / 2.
- `--root` to run against a directory as `/`, and `--post` to send the report
  to a collector.
- systemd service and timer (`systemd/install.sh`), every 15 minutes with a
  2-minute random delay.
- 63 tests (unit and real-filesystem integration) and a seven-scenario demo.

[0.1.0]: https://github.com/chhabrashilin/pssid-probe-health/releases/tag/v0.1.0
