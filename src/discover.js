'use strict';

/**
 * LAN discovery for Pecron devices.
 *
 * Mirrors the approach in attractify-logan/pecron-monitor lan_scan.py:
 * determine the local /24 subnet, TCP-probe every host on port 6607, then
 * identify confirmed Pecron units by performing the pre-auth handshake probe
 * (cmd 0x7032 -> expect cmd 0x7033). The probe requires no credentials.
 */

const dgram = require('dgram');
const net = require('net');
const ttlv = require('./ttlv');

const CMD_GET_RANDOM = 0x7032;
const CMD_RANDOM_RESPONSE = 0x7033;

/** Determine the outbound local IPv4 address (does not send a packet). */
function getLocalIpv4(timeoutMs = 2000) {
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket('udp4');
    const timer = setTimeout(() => {
      try { sock.close(); } catch (_) { /* ignore */ }
      reject(new Error('Could not determine local IP'));
    }, timeoutMs);
    sock.once('error', (err) => {
      clearTimeout(timer);
      try { sock.close(); } catch (_) { /* ignore */ }
      reject(err);
    });
    sock.connect(80, '8.8.8.8', () => {
      clearTimeout(timer);
      const addr = sock.address().address;
      try { sock.close(); } catch (_) { /* ignore */ }
      resolve(addr);
    });
  });
}

function subnetHosts(localIp) {
  const m = String(localIp).match(/^(\d+)\.(\d+)\.(\d+)\./);
  if (!m) return [];
  const hosts = [];
  for (let i = 1; i <= 254; i++) hosts.push(`${m[1]}.${m[2]}.${m[3]}.${i}`);
  return hosts;
}

function checkPort(ip, port, timeoutMs) {
  return new Promise((resolve) => {
    const sock = net.createConnection({ host: ip, port });
    let done = false;
    const finish = (open) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      sock.destroy();
      resolve(open ? ip : null);
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    sock.once('connect', () => finish(true));
    sock.once('error', () => finish(false));
  });
}

/** Scan a list of IPs for an open TCP port with bounded concurrency. */
async function scanPort(ips, port, { concurrency = 30, timeoutMs = 1000 } = {}) {
  const found = [];
  let index = 0;
  async function worker() {
    for (;;) {
      const i = index++;
      if (i >= ips.length) return;
      const ip = await checkPort(ips[i], port, timeoutMs);
      if (ip) found.push(ip);
    }
  }
  const workers = [];
  for (let w = 0; w < Math.min(concurrency, ips.length); w++) workers.push(worker());
  await Promise.all(workers);
  return found;
}

/**
 * Confirm a host is a Pecron device: it must answer the pre-auth random
 * request (0x7032) with a 0x7033 frame. No login is performed.
 */
function probePecron(ip, port = 6607, timeoutMs = 2500) {
  return new Promise((resolve) => {
    const sock = net.createConnection({ host: ip, port });
    let done = false;
    let buf = Buffer.alloc(0);
    const finish = (ok) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      sock.destroy();
      resolve(ok);
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    sock.once('error', () => finish(false));
    sock.once('close', () => finish(false));
    sock.once('connect', () => {
      sock.write(ttlv.buildPacket(CMD_GET_RANDOM, Buffer.alloc(0), 1));
    });
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      // Look for a frame whose parsed cmd is 0x7033.
      for (let i = 0; i + 1 < buf.length; i++) {
        if (buf[i] === 0xaa && buf[i + 1] === 0xaa) {
          const end = frameEnd(buf, i);
          if (end < 0) return; // incomplete
          const parsed = ttlv.parsePacket(buf.slice(i, end));
          if (parsed.cmd === CMD_RANDOM_RESPONSE) {
            finish(true);
            return;
          }
          i = end - 1; // skip this frame and keep scanning
        }
      }
    });
  });
}

/** Length of the stuffed frame starting at `start`, or -1 if incomplete. */
function frameEnd(raw, start) {
  let needed = 2;
  let i = start + 2;
  let prev = -1;
  let count = 0;
  let lengthField = 0;
  while (count < needed) {
    if (i >= raw.length) return -1;
    const byte = raw[i];
    i += 1;
    if (prev === 0xaa && byte === 0x55) { prev = -1; continue; }
    count += 1;
    if (count === 1) lengthField = byte << 8;
    else if (count === 2) lengthField |= byte;
    prev = byte;
    if (needed === 2 && count === 2) needed = 2 + lengthField;
  }
  return i - start;
}

/**
 * Find Pecron devices on the local /24. Returns array of IPs confirmed to
 * speak the Pecron TTLV protocol on port 6607.
 */
async function discoverPecronDevices({ port = 6607, timeoutMs = 1000 } = {}) {
  const localIp = await getLocalIpv4();
  const hosts = subnetHosts(localIp);
  const open = await scanPort(hosts, port, { timeoutMs });
  const confirmed = [];
  for (const ip of open) {
    // Small pause between probes to avoid overwhelming the devices.
    await new Promise((r) => setTimeout(r, 100));
    if (await probePecron(ip, port)) confirmed.push(ip);
  }
  return { localIp, candidates: open, confirmed };
}

module.exports = { getLocalIpv4, subnetHosts, scanPort, probePecron, discoverPecronDevices };