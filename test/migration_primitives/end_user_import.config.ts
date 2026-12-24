export const ApplicationConfig = {
	'rateLimit.enabled': false,
	'emailVerification.required': false,
	'totp.enabled': true
};

export const clients = [
	{
		client_id: 'import-user-client',
		token_endpoint_auth_method: 'none',
		grant_types: ['authorization_code'],
		response_types: ['code'],
		redirect_uris: ['https://app.example.com/callback']
	}
];
