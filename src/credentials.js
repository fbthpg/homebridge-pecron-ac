'use strict';

/**
 * Encrypted credential store.
 *
 * The Pecron account password (and the one-time-fetched device auth key) are
 * stored in a single file encrypted with AES-256-GCM. The encryption key is
 * derived with scrypt from a machine-bound secret:
 *   - Linux/Raspberry Pi: /etc/machine-id (stable per installation)
 *   - fallback: hostname + username + platform info
 * A random per-file salt is stored alongside the ciphertext.
 *
 * Note on "quantum-ready": for data at rest, symmetric AES-256-GCM is
 * considered quantum-resistant in practice - Grover's algorithm gives only a
 * quadratic speedup against key search, leaving ~128 bits of effective
 * security, and there is no known quantum attack on the GCM construction
 * itself. NIST's post-quantum standards (ML-KEM/Kyber, SLH-DSA) target
 * asymmetric cryptography / key exchange, which is not what a password file
 * at rest needs. This store therefore uses strongest-practice symmetric
 * crypto rather than adding experimental PQC algorithms that Node's OpenSSL
 * build may not even provide.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const SCRYPT_N = 1 << 15; // 32768
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEYLEN = 32;

function machineSecret() {
  const parts = [];
  try {
    if (process.platform === 'linux') {
      const id = fs.readFileSync('/etc/machine-id', 'utf8').trim();
      if (id) parts.push(`machine-id:${id}`);
    }
  } catch (_) { /* fall through to weaker identifiers */ }
  try {
    parts.push(`host:${os.hostname()}`);
  } catch (_) { /* ignore */ }
  try {
    parts.push(`user:${os.userInfo().username || ''}`);
  } catch (_) { /* ignore */ }
  parts.push(`plat:${process.platform}-${os.arch()}`);
  if (parts.length < 3) {
    // Extremely defensive fallback - still better than a hardcoded key.
    parts.push(`rnd:${crypto.randomBytes(16).toString('hex')}`);
  }
  return parts.join('|');
}

function deriveKey(passphrase, salt) {
  return crypto.scryptSync(Buffer.from(passphrase, 'utf8'), salt, KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: 96 * 1024 * 1024,
  });
}

function encryptObject(plainObj) {
  const salt = crypto.randomBytes(16);
  const key = deriveKey(machineSecret(), salt);
  const iv = crypto.randomBytes(12); // GCM standard IV length
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(plainObj), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    v: 1,
    kdf: { name: 'scrypt', N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P },
    cipher: 'aes-256-gcm',
    salt: salt.toString('hex'),
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
    data: data.toString('hex'),
  };
}

function decryptObject(envelope) {
  const salt = Buffer.from(envelope.salt, 'hex');
  const key = deriveKey(machineSecret(), salt);
  const iv = Buffer.from(envelope.iv, 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(Buffer.from(envelope.tag, 'hex'));
  const plain = Buffer.concat([decipher.update(Buffer.from(envelope.data, 'hex')), decipher.final()]);
  return JSON.parse(plain.toString('utf8'));
}

/**
 * Load the credential store. Returns { entries: [...] } where each entry is
 * { email, password?, region, productKey, deviceKey, deviceName?, model?,
 *   authKey, lanIp?, updatedAt }.
 */
function loadStore(filePath) {
  let raw;
  try {
    raw = fs.readFileSync(filePath);
  } catch (err) {
    if (err.code === 'ENOENT') return { entries: [] };
    throw err;
  }
  let envelope;
  try {
    envelope = JSON.parse(raw.toString('utf8'));
  } catch (_) {
    throw new Error(`Credential file ${filePath} is not valid JSON`);
  }
  if (!envelope || envelope.v !== 1 || !envelope.data) {
    throw new Error(`Credential file ${filePath} has unexpected format`);
  }
  try {
    const obj = decryptObject(envelope);
    return { entries: Array.isArray(obj.entries) ? obj.entries : [] };
  } catch (err) {
    throw new Error(
      `Could not decrypt credential file ${filePath} (${err.message}). ` +
      'It is bound to this machine; if you moved it from another host, delete it and re-run first-time setup.'
    );
  }
}

function saveStore(filePath, store) {
  const envelope = encryptObject(store);
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${filePath}.tmp.${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(envelope), { mode: 0o600 });
  try { fs.chmodSync(tmp, 0o600); } catch (_) { /* Windows: mode not supported */ }
  fs.renameSync(tmp, filePath);
  try { fs.chmodSync(filePath, 0o600); } catch (_) { /* ignore */ }
}

module.exports = { loadStore, saveStore, machineSecret };