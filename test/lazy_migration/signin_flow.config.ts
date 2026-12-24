export const ApplicationConfig = {
	'rateLimit.enabled': false,
	'emailVerification.required': false,
	'totp.enabled': true,
	'loginThrottle.failureCap': 3,
	'loginThrottle.windowSeconds': 600,
	'loginThrottle.windowCeilingSeconds': 3600
};

export const clients = [
	{
		clientId: 'client-lazy-signin',
		clientSecret: 'client-lazy-signin-secret',
		grantTypes: ['authorization_code'],
		responseTypes: ['code'],
		redirectUris: ['https://rp.example.com/cb']
	}
];
