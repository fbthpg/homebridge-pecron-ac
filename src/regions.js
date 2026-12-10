'use strict';

/**
 * Region endpoints and product-key table for Pecron / Quectel cloud API.
 * Mirrors attractify-logan/pecron-monitor constants.py (reverse-engineered
 * from the official Pecron app; used with permission under MIT).
 */

const REGIONS = {
  US: {
    name: 'North America',
    base_url: 'https://iot-api.landecia.com',
    user_domain: 'C.DM.10351.1',
    user_domain_secret: 'FA5ZHXSka8y9GHvU91Hz1vWvaDSHE2mGW5B7bpn3fXTW',
    // Fallback for NA accounts that remain on the older Pecron domain.
    user_domain_fallback: 'U.DM.10351.1',
    user_domain_secret_fallback: 'HARsQXfeex8vxyaPRAM8fyjqqVuH2uxAGQ3inJ8XxTiB',
  },
  EU: {
    name: 'Europe',
    base_url: 'https://iot-api.acceleronix.io',
    user_domain: 'C.DM.10351.1',
    user_domain_secret: 'FA5ZHXSka8y9GHvU91Hz1vWvaDSHE2mGW5B7bpn3fXTW',
  },
  CN: {
    name: 'China',
    base_url: 'https://iot-api.quectelcn.com',
    user_domain: 'C.DM.5903.1',
    user_domain_secret: 'EufftRJSuWuVY7c6txzGifV9bJcfXHAFa7hXY5doXSn7',
  },
};

/** Known model -> product key mapping (from the Pecron cloud catalog). */
const PRODUCT_KEYS = {
  'E300LFP': 'p11u2Q',
  'C300MINI': 'p11uXh',
  'E500LFP': 'p11uFC',
  'E600LFP': 'p11umP',
  'E800LFP': 'p11uXR',
  'E1000LFP': 'p11vxg',
  'E1500LFP': 'p11u2b',
  'E2000LFP': 'p11usc',
  'E2200LFP': 'p11t8R',
  'E2400LFP': 'p11tf9',
  'E2400LFPADJ': 'p11vB4',
  'E3600': 'p11tUC',
  'E3600LFP': 'p11wV4',
  'E3800LFP': 'p11uJn',
  'F1000LFP': 'p11vWw',
  'F3000LFP': 'p11uAG',
  'F5000LFP': 'p11vwW',
  'WB12200': 'p11vGo',
};

/** TTLV data-point IDs used over the local TCP protocol. */
const DATA_POINTS = {
  BATTERY_PERCENTAGE: 1,
  AC_SWITCH: 40, // TSL code: ac_switch_hm
  DC_SWITCH: 38, // TSL code: dc_switch_hm
};

function normalizeRegion(region) {
  const key = String(region || 'US').trim().toUpperCase();
  if (key === 'NA' || key === 'NORTH AMERICA') return 'US';
  if (!REGIONS[key]) {
    throw new Error(`Unknown region "${region}". Use US, EU or CN.`);
  }
  return key;
}

function resolveProductKey(model) {
  if (!model) return undefined;
  const key = PRODUCT_KEYS[String(model).trim().toUpperCase()];
  return key;
}

module.exports = { REGIONS, PRODUCT_KEYS, DATA_POINTS, normalizeRegion, resolveProductKey };