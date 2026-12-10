'use strict';

/**
 * Homebridge platform plugin: exposes a Pecron power station's AC output as
 * a HomeKit switch (Outlet service) with the station battery level exposed
 * as a standard Battery service.
 *
 * Control path priority:
 *   1. Local LAN - WiFi TCP port 6607 (encrypted TTLV protocol). No internet
 *      required in steady state.
 *   2. Optional cloud fallback (Pecron/Quectel REST API) when the LAN path is
 *      unreachable, e.g. while the Pi is on a different subnet/VPN.
 *
 * First run requires the Pecron app email + password once: the plugin logs in,
 * fetches the device list and the local auth key, then stores everything in an
 * AES-256-GCM encrypted file bound to this machine (see credentials.js).
 * After that the password is never needed again for normal operation.
 */

const os = require('os');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
// HAP classes are resolved at runtime: Homebridge 2.x exposes them via the
// platform api object (api.hap.*, api.platformAccessory()); Homebridge 1.x
// exported Service/Characteristic/PlatformAccessory from the 'homebridge'
// module itself. Keep both paths working.
let hbModule = {};
try { hbModule = require('homebridge') || {}; } catch (_) { /* resolved via api.hap */ }

const cloud = require('./cloud');
const credStore = require('./credentials');
const discover = require('./discover');
const { PecronLocalClient } = require('./localClient');
const { DATA_POINTS, normalizeRegion, resolveProductKey } = require('./regions');

const PLUGIN_NAME = 'homebridge-pecron-ac';
const PLATFORM_NAME = 'PecronAC';

const DEFAULT_MODEL = 'F5000LFP';
const LOW_BATTERY_THRESHOLD = 20;
// How many read-backs may contradict our own successful writes before we stop
// trusting the device's reported AC-switch state (some firmwares report a bogus
// constant value for the local status DP while still honouring control writes).
const READBACK_DISTRUST_THRESHOLD = 3;

function clampNumber(value, min, max, fallback) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

function toBool(value) {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return value !== 0;
  if (typeof value === 'string') {
    const v = value.trim().toLowerCase();
    if (['true', '1', 'on', 'yes', 'open'].includes(v)) return true;
    if (['false', '0', 'off', 'no', 'close'].includes(v)) return false;
  }
  return undefined;
}

/** Deterministic UUID (v4 shape) derived from a seed string. */
function deterministicUuid(seed) {
  const hex = crypto.createHash('sha256').update(seed, 'utf8').digest('hex');
  // Force version 4 and RFC-4122 variant bits.
  const v = hex.slice(0, 12) + '4' + hex.slice(13, 16) +
    (((parseInt(hex[16], 16) & 0x3) | 0x8).toString(16)) + hex.slice(17, 32);
  return `${v.slice(0, 8)}-${v.slice(8, 12)}-${v.slice(12, 16)}-${v.slice(16, 20)}-${v.slice(20, 32)}`;
}

class PecronACPlatform {
  /**
   * @param {import('homebridge').API} api
   */
  constructor(log, config = {}, api) {
    this.log = log || console;
    this.config = config || {};
    this.api = api;

    // --- configuration -------------------------------------------------
    this.platformName = this.config.name || 'Pecron';
    this.email = (this.config.email || '').trim();
    this.plainPassword = this.config.password ? String(this.config.password) : undefined;
    this.region = normalizeRegion(this.config.region || 'US');
    this.model = (this.config.model || DEFAULT_MODEL).trim();
    this.configuredIp = String(this.config.ip || '').trim();
    this.pollIntervalMs = clampNumber(this.config.pollIntervalSeconds, 3, 3600, 15) * 1000;
    this.cloudPollIntervalMs = Math.max(65, clampNumber(this.config.cloudPollIntervalSeconds, 65, 3600, 600)) * 1000;
    // Adaptive burst polling for the device->HomeKit direction: while observed
    // state is changing (app toggles, charge level moves), poll the cloud at a
    // fast cadence; once quiet for the activity window, relax back to baseline.
    this.cloudFastPollMs = Math.max(5, clampNumber(this.config.cloudFastPollSeconds, 5, 3600, 30)) * 1000;
    this.cloudActiveWindowMs = clampNumber(this.config.cloudActiveWindowSeconds, 0, 86400, 300) * 1000;
    this.cloudFallbackEnabled = this.config.cloudFallback !== false;
    // Optimistic-toggle grace window (seconds): read-backs that disagree with a
    // write we just successfully issued are ignored inside this window; repeated
    // disagreement flips the plugin into "trust our own writes" mode.
    this.toggleGraceSeconds = clampNumber(this.config.toggleGraceSeconds, 0, 3600, 90);
    // After first-run bootstrap the password lives in the encrypted credential
    // file; by default we then strip email/password from the Homebridge config.
    this.removeCredentialsFromConfig = this.config.removeCredentialsFromConfig !== false;
    this.credentialsFile = this.config.credentialsFile ||
      path.join(os.homedir(), '.homebridge', 'pecron-credentials.enc');

    // --- runtime state ---------------------------------------------------
    this.entry = null;          // credential-store entry for this platform
    this.client = null;         // PecronLocalClient once connected
    this.currentHost = null;    // IP we talk TTLV to
    this.mode = 'local';        // 'local' | 'cloud'
    this.localFailures = 0;
    this.cloudConsecutiveSuccesses = 0;
    this.cloudToken = null;
    this._stopped = false;
    this._timers = [];
    this._rescanAt = 0;
    this._busy = false;
    this._lastWrite = null;          // { value, at } — most recent successful AC write
    this._writeDisagreements = 0;    // contradicting read-backs observed since that write
    this._readbackUntrusted = false; // firmware persistently disagrees with writes
    this._lastCloudChangeAt = 0;     // last time an observed value actually changed
    this._lastBatteryPct = null;
    this._cloudTimer = null;

    const onReady = () => {
      this._start().catch((err) => {
        this.log.error(`Pecron AC: startup failed: ${err.message}`);
      });
    };
    if (api && typeof api.on === 'function') {
      api.on('didFinishLaunching', onReady);
      api.on('shutdown', () => this._stop());
    } else {
      setImmediate(onReady);
    }
  }

  // -----------------------------------------------------------------------
  // Startup / bootstrap
  // -----------------------------------------------------------------------

  async _start() {
    this.log.info(`Pecron AC platform starting (region=${this.region}, model=${this.model})`);

    try {
      await this._bootstrapCredentials();
    } catch (err) {
      this.log.error(`Pecron AC: credential bootstrap failed: ${err.message}`);
      this.log.error('Pecron AC: fix the issue and restart Homebridge.');
      return;
    }

    if (!this.entry) {
      this.log.error(
        'Pecron AC: no credentials available. Set "email" and "password" in the ' +
        'platform config for first-time setup (they are stored encrypted afterwards ' +
        'and can then be removed from the config).'
      );
      return;
    }

    // Resolve LAN address.
    if (this.configuredIp && this.configuredIp.toLowerCase() !== 'auto') {
      this.currentHost = this.configuredIp;
      this.log.info(`Using configured device IP ${this.currentHost}`);
    } else if (this.entry.lanIp) {
      this.currentHost = this.entry.lanIp;
      this.log.info(`Using previously discovered device IP ${this.currentHost}`);
    } else {
      await this._tryDiscover(rescanReason => this.log.warn(`Pecron AC: ${rescanReason}`));
    }

    this._createAccessory();
    this._startPolling();
    this.log.info('Pecron AC platform ready.');
  }

  async _bootstrapCredentials() {
    // User asked for a credential reset via the HB UI form checkbox: wipe the
    // encrypted store first, then re-bootstrap below if fresh credentials were
    // supplied in the same save.
    if (this.config.resetStoredCredentials === true) {
      this.log.warn('Pecron AC: "reset stored credentials" requested — clearing the encrypted credential file.');
      try { credStore.saveStore(this.credentialsFile, { entries: [] }); } catch (_) { /* best effort */ }
      this.entry = null;
    }

    const store = credStore.loadStore(this.credentialsFile);
    let entries = store.entries || [];

    // Merge/refresh password from config if provided.
    if (this.email && this.plainPassword) {
      const idx = entries.findIndex((e) => (e.email || '').toLowerCase() === this.email.toLowerCase());
      const entry = {
        email: this.email,
        password: this.plainPassword,
        region: this.region,
        updatedAt: new Date().toISOString(),
      };
      if (idx >= 0) entries[idx] = { ...entries[idx], ...entry };
      else entries.push(entry);
      credStore.saveStore(this.credentialsFile, { entries });
      this.log.info('Stored account credentials in the encrypted credential file.');
    }

    // Select the entry for this platform.
    let entry;
    if (this.email) {
      entry = entries.find((e) => (e.email || '').toLowerCase() === this.email.toLowerCase());
    } else if (entries.length === 1) {
      entry = entries[0];
    } else if (entries.length > 1) {
      throw new Error('Multiple accounts in the credential file; set "email" in the platform config to choose one.');
    }
    this.entry = entry || null;

    // If we have no auth key yet but have credentials, do the one-time cloud setup.
    if (this.entry && !this.entry.authKey) {
      if (!this.entry.password) {
        throw new Error(
          'No device auth key cached and no password available. Provide "password" in the platform config once.'
        );
      }
      await this._cloudBootstrap(this.entry);
      // Persist merged entry.
      const store2 = credStore.loadStore(this.credentialsFile);
      let entries2 = store2.entries || [];
      const idx = entries2.findIndex((e) => this._sameEntry(e, this.entry));
      if (idx >= 0) entries2[idx] = { ...entries2[idx], ...this.entry };
      else entries2.push(this.entry);
      credStore.saveStore(this.credentialsFile, { entries: entries2 });
      this.log.info(
        'One-time cloud setup complete: device auth key cached in the encrypted credential file.'
      );
    }

    // Credential hygiene: keep the Homebridge config free of the password once
    // it is safely stored, and mirror a human-readable status into the config so
    // it is visible in the HB UI settings form.
    this._syncConfigFile();
  }

  /** Locate the live Homebridge config.json that contains our platform block. */
  _locateConfigFile() {
    const candidates = [];
    const argv = process.argv || [];
    for (let i = 0; i < argv.length; i++) {
      const a = argv[i];
      let dir = null;
      if ((a === '-U' || a === '--user' || a === '--storage') && argv[i + 1]) dir = argv[i + 1];
      else if (typeof a === 'string' && a.startsWith('--user=')) dir = a.slice(7);
      else if (typeof a === 'string' && a.startsWith('--storage=')) dir = a.slice(10);
      if (dir) candidates.push(path.join(dir, 'config.json'));
    }
    candidates.push(path.join(os.homedir(), '.homebridge', 'config.json'));
    for (const c of candidates) {
      try {
        if (!c || !fs.existsSync(c)) continue;
        const parsed = JSON.parse(fs.readFileSync(c, 'utf8'));
        const list = Array.isArray(parsed.platforms) ? parsed.platforms : [];
        if (list.some((p) => p && p.platform === PLATFORM_NAME)) return c;
      } catch (_) { /* try next candidate */ }
    }
    return null;
  }

  /**
   * Rewrite the live config.json so that: email/password are removed (once the
   * encrypted store holds them), a credentialStatus line is visible in the HB UI
   * form, and a checked "reset stored credentials" box is unticked again.
   */
  _syncConfigFile() {
    try {
      const file = this._locateConfigFile();
      if (!file) return;
      const raw = fs.readFileSync(file, 'utf8');
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed.platforms)) return;
      let dirty = false;
      for (const block of parsed.platforms) {
        if (!block || block.platform !== PLATFORM_NAME) continue;
        if (this.removeCredentialsFromConfig && ('email' in block || 'password' in block)) {
          delete block.email;
          delete block.password;
          dirty = true;
          this.log.info(
            'Pecron AC: removed email/password from the Homebridge config — they are stored encrypted at ' +
            this.credentialsFile
          );
        }
        if ('resetStoredCredentials' in block && block.resetStoredCredentials) {
          block.resetStoredCredentials = false;
          dirty = true;
        }
        const status = this._credentialStatusText();
        if (block.credentialStatus !== status) {
          block.credentialStatus = status;
          dirty = true;
        }
      }
      if (!dirty) return;
      // Keep a one-time backup of the pre-scrub config next to the original.
      try { fs.writeFileSync(file + '.pecron-backup', raw); } catch (_) { /* best effort */ }
      const tmp = file + '.pecron-tmp';
      fs.writeFileSync(tmp, JSON.stringify(parsed, null, 2) + '\n');
      fs.renameSync(tmp, file);
      // Keep the in-memory copy consistent so logs/UI agree with disk.
      for (const block of [this.config]) {
        if (block.platform === PLATFORM_NAME) {
          delete block.email;
          delete block.password;
          block.resetStoredCredentials = false;
          block.credentialStatus = this._credentialStatusText();
        }
      }
    } catch (err) {
      this.log.debug(`Pecron AC: could not sync config file (${err.message}); continuing.`);
    }
  }

  _credentialStatusText() {
    if (this.entry && this.entry.password) {
      return `Credentials stored (encrypted): ${this.entry.email || 'account'} — file: ${this.credentialsFile}. Use the "Reset stored credentials" checkbox to clear.`;
    }
    if (this.entry && this.entry.authKey) {
      return `Device auth key stored (encrypted): ${this.credentialsFile}. No password on file.`;
    }
    return 'No credentials stored.';
  }

  _sameEntry(a, b) {
    if (!a || !b) return false;
    if (a.deviceKey && b.deviceKey) return a.deviceKey === b.deviceKey;
    return (a.email || '').toLowerCase() === (b.email || '').toLowerCase();
  }

  /** One-time cloud login: find our device, fetch its local auth key. */
  async _cloudBootstrap(entry) {
    this.log.info(`Logging in to Pecron cloud (${this.region}) as ${entry.email}...`);
    const { token } = await cloud.login(entry.email, entry.password, entry.region || this.region);
    entry.region = entry.region || this.region;

    const devices = await cloud.getUserDevices(token, entry.region);
    if (devices.length === 0) {
      throw new Error('No Pecron devices are bound to this account (per the cloud API).');
    }

    let chosen;
    if (this.config.productKey && this.config.deviceKey) {
      chosen = devices.find((d) => d.productKey === this.config.productKey && d.deviceKey === this.config.deviceKey);
      if (!chosen) throw new Error('Configured productKey/deviceKey not found on the account.');
    } else {
      const wantedPk = resolveProductKey(this.model) || (this.config.productKey ? String(this.config.productKey) : undefined);
      if (wantedPk) {
        const matches = devices.filter((d) => d.productKey === wantedPk);
        if (matches.length === 1) chosen = matches[0];
        else if (matches.length > 1) {
          this.log.warn(`Pecron AC: ${matches.length} devices match product key ${wantedPk}; using the first.`);
          chosen = matches[0];
        }
      }
      if (!chosen && devices.length === 1) chosen = devices[0];
      if (!chosen) {
        const listing = devices.map((d) => `${d.name} (pk=${d.productKey}, dk=${d.deviceKey})`).join('; ');
        throw new Error(
          `Could not identify which account device is the ${this.model}. Devices on account: ${listing}. ` +
          'Set "productKey" and "deviceKey" in the platform config to disambiguate.'
        );
      }
    }

    this.log.info(`Found device: ${chosen.name} (pk=${chosen.productKey}, dk=${chosen.deviceKey})`);
    const authKey = await cloud.getAuthKey(token, entry.region, chosen.productKey, chosen.deviceKey);

    entry.productKey = chosen.productKey;
    entry.deviceKey = chosen.deviceKey;
    entry.deviceName = chosen.name;
    entry.authKey = authKey;
    entry.updatedAt = new Date().toISOString();
    this.entry = entry;
  }

  // -----------------------------------------------------------------------
  // Accessory
  // -----------------------------------------------------------------------

  _createAccessory() {
    const seed = `${this.entry.productKey || 'pk'}:${this.entry.deviceKey || this.currentHost || 'unknown'}`;
    const uuid = deterministicUuid(seed);
    const displayName = this.config.accessoryName || `${this.entry.deviceName || this.model} AC`;

    // Resolve HAP classes: prefer the api-provided surface (HB 2.x), fall back
    // to the legacy 'homebridge' module exports (HB 1.x).
    const hap = (this.api && this.api.hap) || hbModule;
    const Service = hap && hap.Service;
    const Characteristic = hap && hap.Characteristic;
    if (!Service || !Characteristic) {
      throw new Error('Homebridge HAP classes are unavailable (expected api.hap or homebridge module exports).');
    }

    let accessory;
    if (this.api && typeof this.api.platformAccessory === 'function') {
      // Homebridge 2.x: api.platformAccessory is the PlatformAccessory class.
      accessory = new this.api.platformAccessory(displayName, uuid);
    } else if (typeof hbModule.PlatformAccessory === 'function') {
      // Homebridge 1.x style constructor.
      accessory = new hbModule.PlatformAccessory(displayName, uuid, {});
    } else {
      throw new Error('Cannot create a PlatformAccessory: no accessory factory available.');
    }

    // Homebridge 2.x may attach its own Accessory Information service; reuse it
    // instead of adding a duplicate (duplicate UUIDs are rejected by HAP).
    let info = null;
    try {
      if (typeof accessory.getService === 'function') {
        info = accessory.getService(Service.AccessoryInformation) || null;
      }
    } catch (_) { info = null; }
    if (!info) {
      info = accessory.addService(new Service.AccessoryInformation());
    }
    info.setCharacteristic(Characteristic.Manufacturer, 'Pecron');
    info.setCharacteristic(Characteristic.Model, this.entry.deviceName || this.model);
    info.setCharacteristic(Characteristic.SerialNumber, this.entry.deviceKey || 'unknown');

    // AC output switch.
    const outlet = accessory.addService(new Service.Outlet('AC Output'));
    outlet.getCharacteristic(Characteristic.On)
      .on('set', (value, callback) => this._handleSetAC(value, callback));
    this.outletChar = outlet.getCharacteristic(Characteristic.On);

    // Battery level (standard HomeKit battery indicator).
    const battery = accessory.addService(new Service.Battery());
    this.batteryChar = battery.getCharacteristic(Characteristic.BatteryLevel);
    this.lowBatteryChar = battery.getCharacteristic(Characteristic.StatusLowBattery);

    if (this.api && typeof this.api.registerPlatformAccessories === 'function') {
      this.api.registerPlatformAccessories(PLUGIN_NAME, PLATFORM_NAME, [accessory]);
    }
    this.accessory = accessory;
    this.log.info(`Registered HomeKit accessory: ${accessory.displayName}`);
  }

  async _handleSetAC(value, callback) {
    try {
      await this._setAC(Boolean(value));
      // Remember what we just commanded so later read-backs are judged against it
      // (grace window + distrust escalation), then mirror optimistically so the
      // switch feels instant.
      this._noteAcWrite(Boolean(value));
      this._applyState({ acOn: Boolean(value) });
      callback();
    } catch (err) {
      this.log.warn(`Pecron AC: failed to set AC output to ${value}: ${err.message}`);
      callback(err);
    }
  }

  async _setAC(on) {
    let localError = null;
    // Attempt 1: local LAN (skipped once we know this firmware ignores local reads).
    if (this.currentHost && !this._localReadsUseless) {
      try {
        await this._localSet(on);
        this.mode = 'local';
        this.localFailures = 0;
        this.log.info(`AC output set to ${on ? 'ON' : 'OFF'} via local LAN (${this.currentHost})`);
        return;
      } catch (err) {
        localError = err;
        this._noteLocalFailure();
      }
    }

    // Attempt 2: cloud fallback.
    if (this.cloudFallbackEnabled && this.entry && this.entry.password) {
      try {
        await this._cloudSetAC(on);
        this.mode = 'cloud';
        this.log.info(`AC output set to ${on ? 'ON' : 'OFF'} via cloud fallback`);
        // Refresh state shortly after the write so HomeKit reflects it quickly
        // instead of waiting for the next scheduled cloud poll.
        setTimeout(() => this._cloudTick().catch(() => {}), 4000);
        return;
      } catch (err) {
        this.log.warn(`Pecron AC: cloud fallback also failed: ${err.message}`);
        throw localError || err;
      }
    }

    throw localError || new Error('No transport available');
  }

  async _localSet(on) {
    if (!this.client || !this.client.connected) {
      const client = new PecronLocalClient(this.currentHost, this.entry.authKey);
      await client.connect();
      // Replace any previous client.
      if (this.client) this.client.close();
      this.client = client;
      this.log.info(`Connected to Pecron at ${this.currentHost}:6607 (local LAN control)`);
    }
    await this.client.setBool(DATA_POINTS.AC_SWITCH, on);
    // Verify via read-back, mirroring the reference implementation. On firmwares
    // that silently drop local writes (F5000LFP) the read-back carries no fields
    // at all — treat that as unverified and let the caller fall back to cloud.
    await new Promise((r) => setTimeout(r, 600));
    const state = await this.client.readAcState();
    if (typeof state.acOn !== 'boolean') {
      throw new Error('device provided no local read-back to verify the write');
    }
    if (state.acOn !== Boolean(on)) {
      throw new Error(`Device did not apply AC switch change (read-back says ${state.acOn ? 'ON' : 'OFF'})`);
    }
  }

  async _cloudSetAC(on) {
    const token = await this._getCloudToken();
    await cloud.setDeviceProperty(token, this.entry.region, this.entry.productKey, this.entry.deviceKey, {
      ac_switch_hm: Boolean(on),
    });
  }

  async _getCloudToken() {
    if (this.cloudToken && this.entry && this.entry.password) return this.cloudToken;
    const result = await cloud.login(this.entry.email, this.entry.password, this.entry.region);
    this.cloudToken = result.token;
    return this.cloudToken;
  }

  // -----------------------------------------------------------------------
  // Polling / state sync
  // -----------------------------------------------------------------------

  _startPolling() {
    const localTimer = setInterval(() => this._localTick().catch(() => {}), this.pollIntervalMs);
    if (localTimer.unref) { localTimer.unref(); }
    this._timers.push(localTimer);
    this._cloudLoop();
    // First tick immediately.
    setImmediate(() => this._localTick().catch(() => {}));
  }

  _stop() {
    this._stopped = true;
    for (const t of this._timers) clearInterval(t);
    if (this._cloudTimer) clearTimeout(this._cloudTimer);
    this._cloudTimer = null;
    this._timers = [];
    if (this.client) { this.client.close(); this.client = null; }
  }

  async _localTick() {
    if (this._stopped || this._busy || !this.entry || !this.entry.authKey) return;
    this._busy = true;
    try {
      if (!this.currentHost) {
        await this._tryDiscover((reason) => this.log.warn(`Pecron AC: ${reason}`));
        if (!this.currentHost) return;
      }
      if (!this.client || !this.client.connected) {
        const client = new PecronLocalClient(this.currentHost, this.entry.authKey);
        await client.connect();
        if (this.client) this.client.close();
        this.client = client;
        // NOTE: do not reset the failure counter here — a successful TCP connect
        // says nothing about whether reads return data. Only a successful read
        // below resets it.
        this.log.info(`Connected to Pecron at ${this.currentHost}:6607`);
      }
      const state = await this.client.readAcState();
      if (!state._fields || state._fields.size === 0) {
        // Some firmwares (documented for F5000LFP) complete the LAN handshake and
        // encrypted channel but silently ignore local read requests. Treat an empty
        // read as a failure so the failure counter can move us to cloud polling.
        if (!this._localReadsUseless) {
          this._localReadsUseless = true;
          this.log.warn(
            'Pecron AC: device completes the local LAN handshake but returns no data ' +
            'fields — this matches the documented F5000LFP firmware behaviour. Control ' +
            'and status will use the Pecron cloud API instead.'
          );
        }
        throw new Error('local read returned no data fields (firmware ignores local reads)');
      }
      this._applyState(state);
      this.localFailures = 0;
      if (this.mode === 'cloud') {
        this.cloudConsecutiveSuccesses += 1;
        if (this.cloudConsecutiveSuccesses >= 2) {
          this.log.info('Local LAN path recovered; switching back from cloud fallback.');
          this.mode = 'local';
          this.cloudConsecutiveSuccesses = 0;
        }
      } else {
        this.cloudConsecutiveSuccesses = 0;
      }
    } catch (err) {
      this._noteLocalFailure(err);
      if (this.client) { this.client.close(); this.client = null; }
    } finally {
      this._busy = false;
    }
  }

  _noteLocalFailure(err) {
    this.localFailures += 1;
    if (err && typeof this.log.debug === 'function') {
      this.log.debug(`Pecron AC: local read failed (${this.localFailures}): ${err.message}`);
    }
    if (this.localFailures >= 3 && this.mode !== 'cloud') {
      this.log.warn(
        `Pecron AC: local LAN reads failing (${err ? err.message : 'unknown'}). ` +
        (this.cloudFallbackEnabled ? 'Falling back to cloud polling.' : 'Will keep retrying local.')
      );
      if (this.cloudFallbackEnabled) {
        this.mode = 'cloud';
        // Pull state immediately rather than waiting out the (possibly long)
        // cloud poll interval.
        setTimeout(() => this._cloudTick().catch(() => {}), 2000);
      }
    } else if (this.localFailures > 0 && this.localFailures % 10 === 0 && !this.configuredIp) {
      // Periodically re-scan the LAN in case the device got a new DHCP address.
      this._tryDiscover((reason) => this.log.warn(`Pecron AC: ${reason}`)).catch(() => {});
    }
  }

  async _cloudTick() {
    if (this._stopped || !this.cloudFallbackEnabled || this.mode !== 'cloud') return;
    if (!this.entry || !this.entry.password) return;
    try {
      const token = await this._getCloudToken();
      const kv = await cloud.getDeviceProperties(token, this.entry.region, this.entry.productKey, this.entry.deviceKey);
      const state = {};
      const ac = toBool(kv.ac_switch_hm);
      if (ac !== undefined) state.acOn = ac;
      for (const key of ['battery_percentage', 'host_packet_electric_percentage']) {
        const v = Number(kv[key]);
        if (Number.isFinite(v)) { state.batteryPercent = v; break; }
      }
      this._applyState(state);
    } catch (err) {
      this.log.warn(`Pecron AC: cloud poll failed: ${err.message}`);
      this.cloudToken = null; // force re-login next cycle
    }
  }

  _tryDiscover(rescanLogger) {
    return (async () => {
      try {
        rescanLogger('Scanning local network for Pecron devices (TCP/6607)...');
        const result = await discover.discoverPecronDevices();
        if (result.confirmed.length === 1) {
          this.currentHost = result.confirmed[0];
          this._rescanAt = Date.now() + 15 * 60 * 1000;
          this.log.info(`Discovered Pecron device at ${this.currentHost}`);
          // Persist discovered IP.
          try {
            const store = credStore.loadStore(this.credentialsFile);
            let entries = store.entries || [];
            const idx = entries.findIndex((e) => this._sameEntry(e, this.entry));
            if (idx >= 0) {
              entries[idx].lanIp = this.currentHost;
              credStore.saveStore(this.credentialsFile, { entries });
              if (this.entry) this.entry.lanIp = this.currentHost;
            }
          } catch (_) { /* non-fatal */ }
        } else if (result.confirmed.length > 1) {
          rescanLogger(`Found ${result.confirmed.length} Pecron devices (${result.confirmed.join(', ')}); set "ip" in config to disambiguate.`);
        } else {
          rescanLogger('No Pecron devices found on the local network. Set "ip" in the platform config if this device is on another subnet/VLAN.');
        }
      } catch (err) {
        rescanLogger(`LAN discovery failed: ${err.message}`);
      }
    })();
  }

  /** Self-rescheduling cloud poll loop with adaptive burst cadence. */
  _cloudLoop() {
    if (this._stopped) return;
    const delay = this._nextCloudDelayMs();
    this._cloudTimer = setTimeout(() => {
      Promise.resolve(this._cloudTick()).catch(() => {}).then(() => this._cloudLoop());
    }, delay);
    if (this._cloudTimer.unref) { this._cloudTimer.unref(); }
  }

  /** Fast cadence while state is actively changing, baseline cadence when quiet. */
  _nextCloudDelayMs() {
    const active = (Date.now() - this._lastCloudChangeAt) < this.cloudActiveWindowMs;
    return active ? this.cloudFastPollMs : this.cloudPollIntervalMs;
  }

  /** Called whenever an observed value actually changes; opens the burst window. */
  _noteActivity() {
    this._lastCloudChangeAt = Date.now();
  }

  _noteAcWrite(value) {
    this._lastWrite = { value, at: Date.now() };
    this._writeDisagreements = 0;
  }

  /**
   * Mirror a read-back AC value onto the HomeKit characteristic, applying the
   * write-grace window: values contradicting our own recent successful write
   * are ignored, and persistent contradiction escalates to distrust mode.
   */
  _mirrorAC(acOn) {
    const w = this._lastWrite;
    if (w && acOn !== w.value) {
      if (!this._readbackUntrusted &&
          (Date.now() - w.at) <= this.toggleGraceSeconds * 1000) {
        this._writeDisagreements += 1;
        this.log.debug(
          `Pecron AC: read-back says AC ${acOn ? 'ON' : 'OFF'} but we just wrote ` +
          `${w.value ? 'ON' : 'OFF'} — ignoring (${this._writeDisagreements}/` +
          `${READBACK_DISTRUST_THRESHOLD}).`
        );
        if (this._writeDisagreements >= READBACK_DISTRUST_THRESHOLD) {
          this._readbackUntrusted = true;
          this.log.warn(
            `Pecron AC: status read-backs keep contradicting our own successful writes ` +
            '(firmware reports a bogus AC-switch state). The HomeKit switch will now follow ' +
            'the plugin\'s own writes; physical button presses on the unit may not be mirrored ' +
            'until Homebridge restarts.'
          );
        }
        return;
      }
    }
    const current = this.outletChar.value;
    if (current !== acOn) {
      this._noteActivity();
      this.outletChar.updateValue(acOn, undefined, undefined);
    }
  }

  _applyState(state) {
    if (!this.outletChar) return;
    if (typeof state.acOn === 'boolean') {
      if (this._readbackUntrusted) {
        this.log.debug('Pecron AC: ignoring read-back AC state (readback untrusted).');
      } else {
        this._mirrorAC(state.acOn);
      }
    }
    if (typeof state.batteryPercent === 'number' && Number.isFinite(state.batteryPercent)) {
      const pct = Math.round(Math.min(100, Math.max(0, state.batteryPercent)));
      if (pct !== this._lastBatteryPct) { this._lastBatteryPct = pct; this._noteActivity(); }
      this.batteryChar.updateValue(pct, undefined, undefined);
      this.lowBatteryChar.updateValue(pct < LOW_BATTERY_THRESHOLD ? 1 : 0, undefined, undefined);
    }
  }
}

module.exports = { PecronACPlatform, PLUGIN_NAME, PLATFORM_NAME };