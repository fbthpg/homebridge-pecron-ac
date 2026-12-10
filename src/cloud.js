'use strict';

/**
 * Pecron / Quectel cloud API client (same backend as the official app).
 * Mirrors attractify-logan/pecron-monitor cloud_api.py.
 *
 * Used for:
 *   - one-time login to fetch the device list and the local auth key
 *   - optional fallback control/read if the LAN path is unavailable
 */

const crypto = require('crypto');
const { REGIONS, normalizeRegion } = require('./regions');

const DOMAIN_RETRY_CODES = new Set([5015, 5031, 5420]);

async function httpJson(url, options = {}, timeoutMs = 15000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...options, signal: controller.signal });
    const text = await res.text();
    let body;
    try {
      body = JSON.parse(text);
    } catch (_) {
      throw new Error(`Non-JSON response from ${url}: ${text.slice(0, 200)}`);
    }
    return body;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Build login form parameters. Mirrors _make_auth_params:
 * password is AES-128-CBC encrypted with a key derived from md5(random),
 * and the request is signed with sha256(email + encPwd + random + secret).
 * Exported for cross-validation testing against the Python reference.
 */
function makeAuthParams(email, password, regionKey, rand, secretOverride) {
  const region = REGIONS[normalizeRegion(regionKey)];
  const secret = secretOverride || region.user_domain_secret;
  if (!rand) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    rand = '';
    for (let i = 0; i < 16; i++) rand += alphabet[crypto.randomInt(alphabet.length)];
  }
  const md5 = crypto.createHash('md5').update(rand, 'utf8').digest('hex').toUpperCase();
  const aesKey = md5.slice(8, 24); // 16 ASCII chars -> AES-128 key
  const ivStr = aesKey.slice(8, 16) + aesKey.slice(0, 8);
  const cipher = crypto.createCipheriv('aes-128-cbc', Buffer.from(aesKey, 'utf8'), Buffer.from(ivStr, 'utf8'));
  const encPwd = Buffer.concat([cipher.update(Buffer.from(password, 'utf8')), cipher.final()]).toString('base64');
  const signature = crypto
    .createHash('sha256')
    .update(email + encPwd + rand + secret, 'utf8')
    .digest('hex');
  return {
    email,
    pwd: encPwd,
    random: rand,
    userDomain: region.user_domain,
    signature,
  };
}

function encodeForm(params) {
  return new URLSearchParams(params).toString();
}

async function doLogin(email, password, regionKey, domainOverride, secretOverride) {
  const region = REGIONS[normalizeRegion(regionKey)];
  const params = makeAuthParams(email, password, regionKey, undefined, secretOverride);
  if (domainOverride) params.userDomain = domainOverride;
  const url = `${region.base_url}/v2/enduser/enduserapi/emailPwdLogin`;
  const body = await httpJson(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: encodeForm(params),
  });
  if (body.code !== 200) {
    const err = new Error(`Login failed (code ${body.code}): ${body.msg || JSON.stringify(body)}`);
    err.pecronCode = body.code;
    throw err;
  }
  const token = body.data && body.data.accessToken && body.data.accessToken.token;
  if (!token) throw new Error('Login response did not include an access token');
  return { token, region: normalizeRegion(regionKey) };
}

/** Login with primary domain, retrying once on the fallback domain for NA accounts. */
async function login(email, password, regionKey) {
  try {
    return await doLogin(email, password, regionKey);
  } catch (err) {
    const region = REGIONS[normalizeRegion(regionKey)];
    if (!region.user_domain_fallback || !region.user_domain_secret_fallback) throw err;
    if (!DOMAIN_RETRY_CODES.has(err.pecronCode)) throw err;
    // Mirror the reference client: retry with the fallback domain AND re-sign
    // the request with the fallback domain's secret.
    return doLogin(email, password, regionKey, region.user_domain_fallback, region.user_domain_secret_fallback);
  }
}

/** List devices bound to the account: [{ productKey, deviceKey, name }]. */
async function getUserDevices(token, regionKey) {
  const region = REGIONS[normalizeRegion(regionKey)];
  const devices = [];
  for (let page = 1; page <= 20; page++) {
    const url = `${region.base_url}/v2/binding/enduserapi/userDeviceList?pageNum=${page}&pageSize=100`;
    let body;
    try {
      body = await httpJson(url, { headers: { Authorization: token } });
    } catch (_) {
      break;
    }
    if (body.code !== 200) break;
    const data = body.data || {};
    const list = Array.isArray(data) ? data : data.list;
    if (!Array.isArray(list) || list.length === 0) break;
    for (const d of list) {
      if (d && d.productKey && d.deviceKey) {
        devices.push({ productKey: d.productKey, deviceKey: d.deviceKey, name: d.productName || d.deviceName || 'Unknown' });
      }
    }
    if (!(data && data.hasNextPage)) break;
  }
  return devices;
}

/**
 * Fetch the device auth key used for local LAN control (one-time; cache it).
 * Tries getAuthKey then regenerateAuthKey, mirroring the reference client.
 */
async function getAuthKey(token, regionKey, productKey, deviceKey) {
  const region = REGIONS[normalizeRegion(regionKey)];
  let lastError;
  for (const endpoint of ['getAuthKey', 'regenerateAuthKey']) {
    const url = `${region.base_url}/v2/binding/enduserapi/${endpoint}`;
    try {
      const body = await httpJson(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: token,
        },
        body: encodeForm({ pk: productKey, dk: deviceKey }),
      });
      if (body.code === 200 && body.data && body.data.authKey) {
        return body.data.authKey;
      }
      lastError = new Error(`${endpoint} returned code ${body.code}: ${body.msg || ''}`);
    } catch (err) {
      lastError = err;
    }
  }
  throw new Error(`Could not fetch device auth key: ${lastError ? lastError.message : 'unknown error'}`);
}

/** Read device properties via cloud REST (fallback mode). */
async function getDeviceProperties(token, regionKey, productKey, deviceKey) {
  const region = REGIONS[normalizeRegion(regionKey)];
  const url = `${region.base_url}/v2/binding/enduserapi/getDeviceBusinessAttributes?pk=${encodeURIComponent(productKey)}&dk=${encodeURIComponent(deviceKey)}`;
  const body = await httpJson(url, { headers: { Authorization: token } });
  if (body.code !== 200) throw new Error(`getDeviceBusinessAttributes code ${body.code}: ${body.msg || ''}`);
  const info = (body.data && body.data.customizeTslInfo) || [];
  const kv = {};
  for (const item of info) {
    // NOTE: 'resourceValce' is the actual (misspelled) field name in Pecron's API.
    const code = item.resourceCode;
    const value = item.resourceValce !== undefined ? item.resourceValce : item.resourceValue;
    if (code === undefined || value === '' || value === undefined) continue;
    kv[code] = value;
  }
  return kv;
}

/** Set device properties via cloud REST (fallback mode). e.g. { ac_switch_hm: true } */
async function setDeviceProperty(token, regionKey, productKey, deviceKey, properties) {
  const region = REGIONS[normalizeRegion(regionKey)];
  const url = `${region.base_url}/v2/binding/enduserapi/batchControlDevice`;
  const dataList = [properties];
  const bodyObj = {
    data: JSON.stringify(dataList),
    deviceList: [{ productKey, deviceKey }],
    type: 2,
  };
  const body = await httpJson(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: token },
    body: JSON.stringify(bodyObj),
  });
  if (body.code !== 200) throw new Error(`batchControlDevice code ${body.code}: ${body.msg || ''}`);
  return true;
}

module.exports = { makeAuthParams, login, getUserDevices, getAuthKey, getDeviceProperties, setDeviceProperty };