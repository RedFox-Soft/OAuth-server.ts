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

export const clients = [
	{
		clientId: 'adaptive-app',
		token_endpoint_auth_method: 'none',
		grantTypes: ['authorization_code'],
		responseTypes: ['code'],
		redirectUris: ['http://e.ly/adaptive/callback']
	}
];

export default {
	config
};
