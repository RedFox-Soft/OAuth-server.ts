import getConfig from '../default.config.js';

const config = getConfig();

export const ApplicationConfig = {
	'rateLimit.enabled': false,
	'clientAddress.source': 'automatic',
	'mcp.enabled': true,
	'personActivity.enabled': true,
	'attackReports.enabled': true,
	'attackerList.enabled': true,
	'networkFacts.enabled': true
};

export default {
	config
};
