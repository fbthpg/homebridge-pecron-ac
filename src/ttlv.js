'use strict';

/**
 * TTLV (Tag-Type-Length-Value) codec for the Pecron local TCP protocol.
 *
 * Faithful JavaScript port of the Python reference implementation in
 * attractify-logan/pecron-monitor (protocol.py, MIT), verified against real
 * Pecron hardware. Wire format, byte stuffing and CRC behaviour are mirrored
 * byte-for-byte on purpose - do not "improve" them without hardware to test.
 */

const crypto = require('crypto');

function u16be(value) {
  const b = Buffer.allocUnsafe(2);
  b.writeUInt16BE(value & 0xffff, 0);
  return b;
}

/** CRC used by the protocol: simple byte sum mod 256. */
function crc8(data) {
  let sum = 0;
  for (let i = 0; i < data.length; i++) sum = (sum + data[i]) & 0xff;
  return sum;
}

/**
 * Byte stuffing (mirrors _ttlv_byte_stuff): after the 0xAA 0xAA sync word,
 * a 0x55 is inserted following any 0xAA whose next byte is 0x55 or 0xAA.
 */
function byteStuff(raw) {
  const out = Buffer.allocUnsafe(raw.length * 2 + 2);
  let o = 0;
  raw.copy(out, o, 0, Math.min(2, raw.length));
  o += Math.min(2, raw.length);
  for (let i = 2; i < raw.length; i++) {
    out[o++] = raw[i];
    if (i < raw.length - 1 && raw[i] === 0xaa && (raw[i + 1] === 0x55 || raw[i + 1] === 0xaa)) {
      out[o++] = 0x55;
    }
  }
  return out.slice(0, o);
}

/** Byte unstuffing (mirrors _ttlv_byte_unstuff). */
function byteUnstuff(raw) {
  const out = [];
  for (let i = 0; i < Math.min(2, raw.length); i++) out.push(raw[i]);
  let i = 2;
  while (i < raw.length) {
    if (i < raw.length - 1 && raw[i] === 0xaa && raw[i + 1] === 0x55) {
      out.push(0xaa);
      i += 2;
    } else {
      out.push(raw[i]);
      i += 1;
    }
  }
  return Buffer.from(out);
}

/**
 * Build a framed packet: AAAA sync | u16be length (= inner.length + 1) |
 * crc8(inner) | inner(packetId u16be, cmd u16be, payload). The whole frame
 * after the sync word is byte-stuffed.
 */
function buildPacket(cmd, payload = Buffer.alloc(0), packetId = 1) {
  const inner = Buffer.concat([u16be(packetId), u16be(cmd), payload]);
  const crc = crc8(inner);
  const length = inner.length + 1;
  return byteStuff(Buffer.concat([Buffer.from([0xaa, 0xaa]), u16be(length), Buffer.from([crc]), inner]));
}

/** TTLV "bytes" field: tag word (type 3) | u16be length | data. */
function buildBytesField(tagId, data) {
  const tagWord = ((tagId << 3) & 0xfff8) | 3;
  return Buffer.concat([u16be(tagWord), u16be(data.length), data]);
}

/**
 * Parse one stuffed frame into { cmd, packetId, payload }. The payload is the
 * raw (still possibly AES-encrypted by the caller's perspective) field buffer.
 */
function parsePacket(stuffedFrame) {
  const data = byteUnstuff(stuffedFrame);
  if (data.length < 9 || data[0] !== 0xaa || data[1] !== 0xaa) {
    return { error: 'bad packet' };
  }
  const pktLen = data.readUInt16BE(2);
  const packetId = data.readUInt16BE(5);
  const cmd = data.readUInt16BE(7);
  const payload = data.length >= 4 + pktLen ? data.slice(9, 4 + pktLen) : data.slice(9);
  return { cmd, packetId, payload };
}

/**
 * Parse TTLV fields from a (decrypted) payload.
 * Returns an array of { id, type, value } where type is one of
 * 'BOOL' | 'NUM' | 'BYTES' | 'STRUCT'. Mirrors _ttlv_parse_fields.
 */
function parseFields(payload) {
  const fields = [];
  let i = 0;
  while (i < payload.length - 1) {
    const tagWord = payload.readUInt16BE(i);
    const id = (tagWord >> 3) & 0x1fff;
    const type = tagWord & 0x07;
    i += 2;

    if (type === 0 || type === 1) {
      // Boolean is encoded entirely in the low bits of the tag word.
      fields.push({ id, type: 'BOOL', value: type === 1 });
    } else if (type === 2) {
      // Number: meta byte (sign | decimals<<3 | byteCount-1) + big-endian magnitude.
      if (i >= payload.length) break;
      const meta = payload[i];
      i += 1;
      const sign = (meta >> 7) & 1;
      const decimals = (meta >> 3) & 0x0f;
      const byteCount = (meta & 0x07) + 1;
      if (i + byteCount > payload.length) break;
      let val = 0;
      for (let b = 0; b < byteCount; b++) val = val * 256 + payload[i + b];
      i += byteCount;
      if (sign) val = -val;
      if (decimals > 0) val = val / Math.pow(10, decimals);
      fields.push({ id, type: 'NUM', value: val });
    } else if (type === 3 || type === 5) {
      // Bytes: u16be length + data.
      if (i + 2 > payload.length) break;
      const dlen = payload.readUInt16BE(i);
      i += 2;
      fields.push({ id, type: 'BYTES', value: payload.slice(i, i + dlen) });
      i += dlen;
    } else if (type === 4) {
      // Struct/array header: u16be count.
      if (i + 2 > payload.length) break;
      const count = payload.readUInt16BE(i);
      i += 2;
      fields.push({ id, type: 'STRUCT', value: count });
    } else {
      break;
    }
  }
  return fields;
}

/**
 * Write-result check (mirrors _ttlv_write_result_ok): a 0x7036 payload is OK
 * only when it carries exactly the single field id=1 NUM value=0.
 */
function writeResultOk(payload) {
  if (payload.length < 4) return false;
  const expectedLen = 3 + (payload[2] & 0x07) + 1;
  if (payload.length !== expectedLen) return false;
  const fields = parseFields(payload);
  return fields.length === 1 && fields[0].id === 1 && fields[0].type === 'NUM' && fields[0].value === 0;
}

/** Encode a TTLV type-2 number value (meta byte + big-endian magnitude). */
function encodeNumber(value, decimals = 0) {
  if (!Number.isInteger(value)) throw new Error('encodeNumber expects an integer');
  if (decimals < 0 || decimals > 15) throw new Error('decimals out of range');
  const neg = value < 0 ? 1 : 0;
  let mag = Math.abs(value);
  let length = 1;
  for (let m = mag >> 8; m > 0; m >>= 8) length++;
  if (length > 8) throw new Error('number magnitude too large');
  const meta = (neg << 7) | (decimals << 3) | (length - 1);
  const out = Buffer.allocUnsafe(1 + length);
  out[0] = meta;
  for (let b = length - 1, offset = 1; b >= 0; b--, offset++) {
    out[offset] = mag & 0xff;
    mag = Math.floor(mag / 256);
  }
  return out;
}

module.exports = {
  byteStuff,
  byteUnstuff,
  buildPacket,
  buildBytesField,
  parsePacket,
  parseFields,
  writeResultOk,
  encodeNumber,
  crc8,
};