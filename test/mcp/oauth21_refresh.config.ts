import getConfig from '../default.config.js';
import { ADMIN_MCP_CLIENT_ID } from 'lib/mcp/consts.ts';
import { ADMIN_BUCKET_ID, DEFAULT_BUCKET_ID } from 'lib/admin/consts.ts';

export const ApplicationConfig = {
	...getConfig(),
	'mcp.enabled': true
};

export const clients = [
	{
		clientId: ADMIN_MCP_CLIENT_ID,
		bucketId: ADMIN_BUCKET_ID,
		token_endpoint_auth_method: 'none',
		grantTypes: ['authorization_code', 'refresh_token'],
		responseTypes: ['code'],
		redirectUris: ['http://127.0.0.1:33418/callback']
	},
	{
		clientId: 'mcp-third-party-client',
		bucketId: DEFAULT_BUCKET_ID,
		applicationType: 'web',
		token_endpoint_auth_method: 'none',
		grantTypes: ['authorization_code', 'refresh_token'],
		responseTypes: ['code'],
		redirectUris: ['https://agent.example.com/callback'],
		'consent.require': true
	},
	{
		clientId: 'first-party-no-consent',
		bucketId: DEFAULT_BUCKET_ID,
		applicationType: 'web',
		token_endpoint_auth_method: 'none',
		grantTypes: ['authorization_code', 'refresh_token'],
		responseTypes: ['code'],
		redirectUris: ['https://app.example.com/callback'],
		'consent.require': false
	}
];

export default { config: getConfig() };
