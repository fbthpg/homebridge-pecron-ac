'use strict';

const { PecronACPlatform, PLUGIN_NAME, PLATFORM_NAME } = require('./platform');

module.exports = (api) => {
  api.registerPlatform(PLUGIN_NAME, PLATFORM_NAME, PecronACPlatform);
};