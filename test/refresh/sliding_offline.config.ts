import getConfig from '../default.config.js';

const config = getConfig();

export const ApplicationConfig = {
	'dpop.enabled': true,
	'dpop.nonceSecret': Buffer.alloc(32, 0)
};

export const clients = [
	{
		clientId: 'native',
		applicationType: 'native',
		token_endpoint_auth_method: 'none',
		grantTypes: ['authorization_code', 'refresh_token'],
		responseTypes: ['code'],
		redirectUris: ['http://127.0.0.1:43210/cb']
	},
	{
		clientId: 'confidential',
		clientSecret: 'secret',
		grantTypes: ['authorization_code', 'refresh_token'],
		responseTypes: ['code'],
		redirectUris: ['https://confidential.example.com/cb']
	}
];

export default { config };
