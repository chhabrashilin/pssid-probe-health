# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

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
