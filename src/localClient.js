'use strict';

/**
 * Local LAN client for Pecron power stations (WiFi TCP, port 6607).
 *
 * Protocol (reverse-engineered; mirrored from attractify-logan/pecron-monitor
 * local_transport.py):
 *   1. Connect to device on TCP/6607.
 *   2. Send cmd 0x7032 (empty payload) -> device replies cmd 0x7033 carrying
 *      a random string (TTLV BYTES field id=1). Handshake frames are plaintext.
 *   3. Reply cmd 0x7034 with TTLV bytes field id=2 containing
 *      sha256(authKeyHex + ";" + randomString) hex -> device replies 0x7035.
 *   4. All subsequent status payloads (cmd 0x0014 responses to a cmd 0x0011
 *      read request) are AES-CBC encrypted with key=authKey (base64,
 *      16/24/32 bytes) and IV=random string ASCII padded/truncated to 16 bytes.
 *   5. Writes use cmd 0x0013 with an encrypted payload holding a single
 *      u16be tag word: (dataPointId << 3) | lowBitForBool; the device answers
 *      with a plaintext cmd 0x7036 write result.
 */

const net = require('net');
const crypto = require('crypto');
const ttlv = require('./ttlv');
const { DATA_POINTS } = require('./regions');

const CMD_GET_RANDOM = 0x7032;
const CMD_RANDOM_RESPONSE = 0x7033;
const CMD_LOGIN = 0x7034;
const CMD_LOGIN_RESPONSE = 0x7035;
const CMD_READ = 0x0011;
const CMD_READ_ACK = 0x0012;
const CMD_READ_DATA = 0x0014;
const CMD_WRITE = 0x0013;
const CMD_WRITE_RESULT = 0x7036;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

class PecronLocalClient {
  /**
   * @param {string} host device IP/hostname on the LAN
   * @param {string} authKeyB64 base64-encoded device auth key (16, 24 or 32 bytes)
   * @param {object} [opts] { port, connectTimeoutMs, readGapMs, writeResultTimeoutMs }
   */
  constructor(host, authKeyB64, opts = {}) {
    this.host = host;
    this.port = opts.port || 6607;
    this.connectTimeoutMs = opts.connectTimeoutMs || 10000;
    this.readGapMs = opts.readGapMs || 3000;
    this.writeResultTimeoutMs = opts.writeResultTimeoutMs || 8000;

    this.authKey = Buffer.from(authKeyB64, 'base64');
    if (![16, 24, 32].includes(this.authKey.length)) {
      throw new Error(`Auth key must decode to 16, 24 or 32 bytes (got ${this.authKey.length})`);
    }
    // Payload cipher adapts to the key length (the cloud hands out AES-128 keys
    // for some devices; the reference client feeds whatever length it gets). 
    this._cipherName = this.authKey.length === 16 ? 'aes-128-cbc'
      : this.authKey.length === 24 ? 'aes-192-cbc' : 'aes-256-cbc';

    this._socket = null;
    this._iv = null;
    this._encrypted = false;
    this._connected = false;
    this._packetId = 0;
    this._firstReadDone = false;

    // Incremental receive buffer and frame queue.
    this._rx = Buffer.alloc(0);
    this._frames = [];
    this._frameWaiters = [];
    this._closedError = null;

    // Simple async mutex so read/write operations serialize on one socket.
    this._lockChain = Promise.resolve();
  }

  get connected() {
    return this._connected && this._encrypted;
  }

  _nextPacketId() {
    this._packetId = (this._packetId + 1) & 0xffff;
    if (this._packetId === 0) this._packetId = 1;
    return this._packetId;
  }

  // ------------------------------------------------------------------
  // Connection + handshake
  // ------------------------------------------------------------------

  async connect() {
    if (this.connected) return;
    this._closeSocket();
    this._closedError = null;

    await this._tcpConnect();

    // Step 1: request the random string / IV from the device.
    this._sendFrame(ttlv.buildPacket(CMD_GET_RANDOM, Buffer.alloc(0), this._nextPacketId()));
    let frame = await this._waitForFrame(this.connectTimeoutMs);
    let parsed = ttlv.parsePacket(frame);
    if (parsed.cmd !== CMD_RANDOM_RESPONSE) {
      throw new Error(`Unexpected response to random request (cmd=0x${(parsed.cmd || 0).toString(16)})`);
    }
    const randomFields = ttlv.parseFields(parsed.payload);
    const randomField = randomFields.find((f) => f.id === 1 && f.type === 'BYTES');
    if (!randomField) throw new Error('No random/IV field in 0x7033 response');
    const randomStr = randomField.value.toString('utf8');
    if (!randomStr) throw new Error('Empty random string in handshake');

    // Step 2: login with sha256(authKeyHex + ";" + randomString).
    const authHex = this.authKey.toString('hex');
    const loginHash = crypto.createHash('sha256').update(`${authHex};${randomStr}`, 'utf8').digest('hex');
    const loginPayload = ttlv.buildBytesField(2, Buffer.from(loginHash, 'utf8'));
    this._sendFrame(ttlv.buildPacket(CMD_LOGIN, loginPayload, this._nextPacketId()));

    frame = await this._waitForFrame(this.connectTimeoutMs);
    parsed = ttlv.parsePacket(frame);
    if (parsed.cmd !== CMD_LOGIN_RESPONSE) {
      throw new Error(`Login failed - unexpected response cmd=0x${(parsed.cmd || 0).toString(16)}`);
    }
    const loginFields = ttlv.parseFields(parsed.payload);
    for (const f of loginFields) {
      if (f.type === 'NUM' && f.value !== 0) {
        throw new Error(`Login rejected by device (result=${f.value})`);
      }
    }

    // Step 3: encryption is active from here on.
    let iv = Buffer.from(randomStr, 'utf8');
    if (iv.length < 16) {
      iv = Buffer.concat([iv, Buffer.alloc(16 - iv.length, 0)]);
    } else if (iv.length > 16) {
      iv = iv.slice(0, 16);
    }
    this._iv = iv;
    this._encrypted = true;
    this._connected = true;
    this._firstReadDone = false;
  }

  _tcpConnect() {
    return new Promise((resolve, reject) => {
      const socket = net.createConnection({ host: this.host, port: this.port });
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          socket.destroy();
          reject(new Error(`Connect timeout to ${this.host}:${this.port}`));
        }
      }, this.connectTimeoutMs);

      socket.on('connect', () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.setNoDelay(true);
        this._socket = socket;
        this._attachSocketHandlers(socket);
        resolve();
      });
      socket.on('error', (err) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          socket.destroy();
          reject(new Error(`Connect failed to ${this.host}:${this.port}: ${err.message}`));
        }
      });
    });
  }

  _attachSocketHandlers(socket) {
    socket.on('data', (chunk) => this._onData(chunk));
    const onGone = (err) => {
      this._connected = false;
      this._encrypted = false;
      this._iv = null;
      this._firstReadDone = false;
      if (this._socket === socket) this._socket = null;
      this._closedError = err || new Error('Connection closed');
      // Wake all frame waiters so pending operations fail fast.
      while (this._frameWaiters.length > 0) {
        const w = this._frameWaiters.shift();
        clearTimeout(w.timer);
        w.reject(this._closedError);
      }
    };
    socket.on('close', () => onGone(new Error('Connection closed by device')));
    socket.on('error', (err) => onGone(err));
  }

  _closeSocket() {
    const s = this._socket;
    this._socket = null;
    this._connected = false;
    this._encrypted = false;
    this._iv = null;
    if (s) {
      s.removeAllListeners('data');
      try { s.destroy(); } catch (_) { /* ignore */ }
    }
  }

  close() {
    this._closeSocket();
  }

  // ------------------------------------------------------------------
  // Framing
  // ------------------------------------------------------------------

  _onData(chunk) {
    this._rx = Buffer.concat([this._rx, chunk]);
    this._extractFrames();
  }

  /** Extract complete stuffed frames from the receive buffer. */
  _extractFrames() {
    for (;;) {
      // Sync to 0xAA 0xAA.
      let start = -1;
      for (let i = 0; i + 1 < this._rx.length; i++) {
        if (this._rx[i] === 0xaa && this._rx[i + 1] === 0xaa) { start = i; break; }
      }
      if (start < 0) {
        // Keep at most one trailing 0xAA byte pending.
        if (this._rx.length > 1) this._rx = this._rx.slice(this._rx.length - 1);
        return;
      }
      if (start > 0) this._rx = this._rx.slice(start);

      const end = this._stuffedFrameEnd(this._rx, 0);
      if (end < 0) return; // incomplete frame; wait for more data
      const frame = this._rx.slice(0, end);
      this._rx = this._rx.slice(end);
      this._deliverFrame(frame);
    }
  }

  /**
   * Return the total length (from `start`, inclusive of sync) of the next
   * stuffed frame, or -1 if the buffer does not yet hold a complete frame.
   * The length field counts UNSTUFFED bytes, so stuffing bytes are skipped
   * while counting (mirrors _ttlv_stuffed_frame_end).
   */
  _stuffedFrameEnd(raw, start) {
    let needed = 2;
    let i = start + 2;
    let prev = -1;
    let unstuffedCount = 0;
    let lengthField = 0;
    while (unstuffedCount < needed) {
      if (i >= raw.length) return -1;
      const byte = raw[i];
      i += 1;
      if (prev === 0xaa && byte === 0x55) {
        prev = -1; // stuffing byte consumed
        continue;
      }
      unstuffedCount += 1;
      if (unstuffedCount === 1) lengthField = byte << 8;
      else if (unstuffedCount === 2) lengthField |= byte;
      prev = byte;
      if (needed === 2 && unstuffedCount === 2) needed = 2 + lengthField;
    }
    return i - start;
  }

  _deliverFrame(frame) {
    const waiter = this._frameWaiters.shift();
    if (waiter) {
      clearTimeout(waiter.timer);
      waiter.resolve(frame);
    } else {
      this._frames.push(frame);
    }
  }

  _sendFrame(frame) {
    if (!this._socket) throw new Error(this._closedError || 'Not connected');
    this._socket.write(frame);
  }

  /** Resolve with the next received frame, or reject on timeout/close. */
  _waitForFrame(timeoutMs) {
    if (this._frames.length > 0) return Promise.resolve(this._frames.shift());
    if (!this._socket) return Promise.reject(this._closedError || new Error('Not connected'));
    return new Promise((resolve, reject) => {
      const waiter = { resolve, reject, timer: null };
      waiter.timer = setTimeout(() => {
        const idx = this._frameWaiters.indexOf(waiter);
        if (idx >= 0) this._frameWaiters.splice(idx, 1);
        reject(new Error('Timeout waiting for device response'));
      }, timeoutMs);
      this._frameWaiters.push(waiter);
    });
  }

  // ------------------------------------------------------------------
  // Encryption (AES-256-CBC, PKCS#7 padding - Node default)
  // ------------------------------------------------------------------

  _encrypt(plain) {
    const c = crypto.createCipheriv(this._cipherName, this.authKey, this._iv);
    return Buffer.concat([c.update(plain), c.final()]);
  }

  _decrypt(data) {
    const d = crypto.createDecipheriv(this._cipherName, this.authKey, this._iv);
    d.setAutoPadding(true);
    return Buffer.concat([d.update(data), d.final()]);
  }

  // ------------------------------------------------------------------
  // Operations
  // ------------------------------------------------------------------

  _withLock(fn) {
    const result = this._lockChain.then(fn, fn);
    // Keep the chain alive regardless of outcome.
    this._lockChain = result.then(() => {}, () => {});
    return result;
  }

  /**
   * Read device status. Returns a Map of TTLV field id -> value, merging all
   * data packets the device sends (some models split telemetry across frames).
   */
  readStatus() {
    return this._withLock(async () => {
      if (!this.connected) throw new Error(this._closedError || 'Not connected');

      // Some firmwares drop reads that arrive immediately after handshake.
      if (!this._firstReadDone) {
        await sleep(500);
        this._firstReadDone = true;
      }

      let fields = await this._collectReadResponse();
      if (fields.size === 0) {
        // One retry with a longer pause (firmware quirk seen on some models).
        await sleep(1000);
        fields = await this._collectReadResponse();
      }
      return fields;
    });
  }

  async _collectReadResponse() {
    const fields = new Map();
    let packets = 0;
    const maxPackets = 10;

    this._sendFrame(ttlv.buildPacket(CMD_READ, Buffer.alloc(0), this._nextPacketId()));

    while (packets < maxPackets) {
      let frame;
      try {
        frame = await this._waitForFrame(this.readGapMs);
      } catch (_err) {
        break; // gap timeout: no more packets coming
      }
      const parsed = ttlv.parsePacket(frame);
      if (parsed.cmd === CMD_READ_ACK) {
        packets += 1;
        continue;
      }
      if (parsed.cmd === CMD_READ_DATA) {
        try {
          const decrypted = this._decrypt(parsed.payload);
          for (const f of ttlv.parseFields(decrypted)) fields.set(f.id, f.value);
        } catch (err) {
          throw new Error(`Failed to decrypt status payload: ${err.message}`);
        }
        packets += 1;
      } else {
        break; // unknown command while collecting - stop (mirrors reference)
      }
    }
    return fields;
  }

  /**
   * Write a boolean data point (e.g. AC switch, id 40) and confirm the device
   * accepted it (cmd 0x7036 write result with field id=1 NUM value=0).
   */
  async setBool(dataPointId, value) {
    return this._withLock(async () => {
      if (!this.connected) throw new Error(this._closedError || 'Not connected');
      const tag = (dataPointId << 3) | (value ? 1 : 0);
      const raw = Buffer.alloc(2);
      raw.writeUInt16BE(tag & 0xffff, 0);
      const enc = this._encrypt(raw);
      this._sendFrame(ttlv.buildPacket(CMD_WRITE, enc, this._nextPacketId()));

      const deadline = Date.now() + this.writeResultTimeoutMs;
      for (;;) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) throw new Error('Write result not confirmed (no 0x7036 within timeout)');
        let frame;
        try {
          frame = await this._waitForFrame(remaining);
        } catch (_err) {
          throw new Error('Write result not confirmed (timeout)');
        }
        const parsed = ttlv.parsePacket(frame);
        if (parsed.cmd === CMD_WRITE_RESULT) {
          if (!ttlv.writeResultOk(parsed.payload)) {
            throw new Error(`Device rejected write (0x7036 fields=${JSON.stringify(ttlv.parseFields(parsed.payload).map((f) => [f.id, f.type, f.value]))})`);
          }
          return true;
        }
        // Ignore other frames while waiting for the write result.
      }
    });
  }

  /** Convenience: read current state as { batteryPercent, acOn }. */
  async readAcState() {
    const fields = await this.readStatus();
    const state = {};
    const battery = fields.get(DATA_POINTS.BATTERY_PERCENTAGE);
    if (typeof battery === 'number' && Number.isFinite(battery)) state.batteryPercent = battery;
    const ac = fields.get(DATA_POINTS.AC_SWITCH);
    if (typeof ac === 'boolean') state.acOn = ac;
    else if (typeof ac === 'number') state.acOn = ac !== 0;
    state._fields = fields;
    return state;
  }
}

module.exports = { PecronLocalClient, DATA_POINTS };