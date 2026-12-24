export const ApplicationConfig = {
	'rateLimit.enabled': false,
	'emailVerification.required': false
};

export const clients = [
	{
		clientId: 'pw-migration-client',
		token_endpoint_auth_method: 'none',
		grantTypes: ['authorization_code'],
		responseTypes: ['code'],
		redirectUris: ['https://app.example.com/callback'],
		'consent.require': false
	}
];
