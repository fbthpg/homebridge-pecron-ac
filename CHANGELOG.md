# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/).

## [1.1.2]

### Added
- **Adaptive burst cloud polling**: the device→HomeKit direction now updates
  within seconds of changes made outside HomeKit (e.g. toggling the AC in the
  Pecron app). While observed state is changing, the cloud is polled at
  `cloudFastPollSeconds` (default 30s) for `cloudActiveWindowSeconds`
  (default 5 min), then relaxes back to the idle `cloudPollIntervalSeconds`
  cadence. Idle quota usage is unchanged.

## [1.1.1]

### Fixed
- **HomeKit switch flipping itself back off after toggling**: status read-backs
  that contradict the plugin's own successful writes are now ignored during a
  grace window (`toggleGraceSeconds`, default 90s). If the device persistently
  reports a bogus AC-switch state (F5000LFP-style firmware behaviour), the
  plugin escalates after 3 contradictions and stops mirroring the reported
  value, following its own writes instead.

### Added
- `toggleGraceSeconds` config option (also in the UI form).

## [1.1.0]

### Added
- **Automatic credential hygiene**: after first-run login the plugin removes
  `email`/`password` from the Homebridge config (backup kept as
  `config.json.pecron-backup`), shows a read-only *credential status* field in
  the UI form, and supports one-tick **"Reset stored credentials"** to wipe the
  encrypted store and re-run setup.
- Optimistic switch state: toggling the Outlet mirrors instantly in HomeKit
  instead of waiting for the next poll.

### Changed
- Cloud poll interval default raised from 70s to **600s (10 min)** — ~144
  polls/day, comfortably under Pecron's ~1280/day rate limit. Toggling costs
  one write plus one quick verification read regardless of this setting.

## [1.0.1]

### Fixed
- **Homebridge 2.x compatibility**: resolve `PlatformAccessory`/`Service`/
  `Characteristic` from the platform api (`api.hap`, `api.platformAccessory`)
  instead of removed `require('homebridge')` root exports; de-duplicate the
  auto-attached Accessory Information service.
- **Cloud login on fallback-domain accounts** (error code 5420): re-sign the
  request with the fallback domain's secret, mirroring the reference client.
- LAN transport now accepts 16/24/32-byte auth keys (devices ship AES-128
  keys); cipher chosen by key length.
- F5000LFP firmware support: its local TCP service completes the handshake but
  silently drops reads/writes; the plugin now detects empty local reads and
  switches to cloud control/status automatically (also fixed a failure-counter
  reset that prevented the fallback from ever engaging).

## [1.0.0]

### Added
- Initial release: HomeKit Outlet switch for the AC output, Battery service for
  charge level, LAN-first TTLV transport (TCP/6607) with one-time cloud
  bootstrap for the device auth key, LAN auto-discovery, optional cloud
  fallback polling, encrypted machine-bound credential store (AES-256-GCM),
  Homebridge UI settings form via `config.schema.json`.