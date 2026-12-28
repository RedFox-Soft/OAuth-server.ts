import getConfig from '../default.config.js';

const config = getConfig();

/*
 * Do not override FoxTrust flags here so defaults.spec.ts observes real fresh defaults.
 */
export const ApplicationConfig = {
	'rateLimit.enabled': false,
	'clientAddress.source': 'automatic',
	'mcp.enabled': true
};

export default {
	config
};
