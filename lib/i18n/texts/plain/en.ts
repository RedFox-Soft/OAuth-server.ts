export const en = {
	verify: {
		confirm: {
			title: 'Confirm your email',
			heading: 'Confirm your email address',
			body: 'Select the button below to confirm your email address.',
			submit: 'Confirm email'
		},
		success: {
			title: 'Email verified',
			heading: 'Email verified',
			body: 'Your email address has been confirmed. Go back to the sign-in page and sign in.',
			console: 'Continue to the console'
		},
		failure: {
			title: 'Verification failed',
			heading: 'Verification failed',
			hint: 'Please return to the application and sign in again to receive a new verification message.'
		},
		code: {
			title: 'Enter verification code',
			heading: 'Enter your code',
			lead: 'We emailed you a 6-digit verification code.',
			submit: 'Verify',
			resend: 'Send a new code'
		},
		resendAccepted: {
			title: 'Verification email sent',
			heading: 'Check your email',
			body: 'If your account still needs verification, a new verification email has been sent.'
		},
		rateLimited: {
			title: 'Please wait',
			heading: 'Too many requests'
		},
		/* What the verification routes put on these pages. */
		messages: {
			invalidLink:
				'This verification link is invalid or has expired. Request a new verification email below.',
			invalidRequest:
				'This verification request is invalid or has expired. Request a new code below.',
			tooManyAttempts: 'Too many incorrect attempts. Request a new code below.',
			incorrectCode: 'Incorrect code. Please try again.',
			cooldown:
				'Please wait a moment before requesting another verification email.',
			dailyCap:
				'You have requested too many verification emails today. Please try again later.',
			callerLimit:
				'Too many emails were requested from your network in the last hour. Please try again later.'
		}
	},
	reset: {
		request: {
			title: 'Reset your password',
			heading: 'Reset your password',
			lead: 'Enter the email address for your account and we will send you a link to choose a new password.',
			emailPlaceholder: 'you@example.com',
			submit: 'Send reset link',
			back: 'Back to sign in'
		},
		accepted: {
			title: 'Check your email',
			heading: 'Check your email',
			body: 'If that address has an account, a password reset link is on its way. The link expires in one hour.',
			hint: 'Not seeing it? Check your spam folder first. A new link is sent at most once a minute and a few times a day, so a request made sooner than that sends nothing.'
		},
		form: {
			title: 'Choose a new password',
			password: 'New password',
			confirm: 'Repeat new password',
			submit: 'Set new password',
			/* What the reset route puts on the form when the two fields differ. */
			mismatch: 'Those passwords do not match.'
		},
		inviteForm: {
			title: 'Set your password for {bucket}',
			lead: 'Choose the password you will sign in with. Setting it also confirms your email address.',
			password: 'Password',
			confirm: 'Repeat password',
			submit: 'Set password'
		},
		success: {
			title: 'Password updated',
			heading: 'Password updated',
			body: 'Your password has been changed and you have been signed out everywhere. Return to the application to sign in.'
		},
		/* After a reset that removed passkeys made after the old password alone (specs/141). */
		conditionalRemoved:
			'Passkeys you had not confirmed were removed. You can add a new one on your account page.',
		inviteSuccess: {
			title: 'Password set',
			heading: 'Your password is set',
			body: 'You can sign in now. Return to the application and sign in with your email address and the password you just chose.'
		},
		failure: {
			title: 'Link invalid',
			heading: 'This link is no longer valid',
			body: 'Reset links expire after an hour and invitation links after 7 days; a newer one replaces an older one, and each works once.',
			hint: "Request a new reset link from the application's sign-in page, or ask whoever invited you to send another invitation."
		}
	},
	registration: {
		closed: {
			title: 'Registration closed',
			heading: 'Not accepting new accounts',
			body: 'This application is not accepting new accounts at the moment.',
			hint: 'If you already have an account, return to the application and sign in.'
		},
		sendFailed: {
			title: 'Verification email not sent',
			heading: 'We could not send your verification email',
			body: 'Your account was created, but the verification message could not be sent. Return to the application and sign in to have another one sent.'
		}
	},
	untrustedRedirect: {
		declined: 'You declined the request',
		failed: 'The request could not be completed',
		returnTo: 'Return to {host}',
		waiting:
			'The application at {host} is waiting for this answer. Continue only if you trust that site.',
		error: 'Error: {error}'
	},
	signInExpired: {
		title: 'This sign-in has expired',
		body: 'Go back to the app and sign in again.'
	},
	federation: {
		backToSignIn: 'Back to sign in',
		rejected: {
			title: 'Sign-in could not be completed',
			body: 'We could not verify the response from your identity provider. Please start again.'
		},
		expired: {
			title: 'This sign-in is no longer valid',
			body: 'The sign-in took too long, or this link has already been used. Please start again from the application.'
		},
		upstream: {
			title: 'Your identity provider could not be reached',
			body: 'We could not complete the exchange with your identity provider. This is usually temporary — please try again shortly.'
		},
		noEmail: {
			title: 'Your identity provider sent no email address',
			body: 'We need an email address to sign you in, and your identity provider did not supply one. Ask your administrator to release your address to this application.'
		},
		domainRefused: {
			title: 'This account cannot use this application',
			body: 'Your email address is not in a domain this application accepts.'
		},
		linkRefused: {
			title: 'An account already exists for this address',
			body: 'An account with this email address already exists here. Sign in with your password instead.',
			link: 'Sign in with your password'
		},
		provisioningClosed: {
			title: 'No account here yet',
			body: 'This application does not create accounts automatically. Ask your administrator to create one for you first.'
		},
		inactive: {
			title: 'This account is not active',
			body: 'Your account has been deactivated. Please contact your administrator.'
		},
		passwordLoginClosed: {
			title: 'Password sign-in is not available',
			body: 'This application signs you in through your identity provider. There is no password to enter, reset, or register here.'
		}
	},
	/* An app behind the operator's proxy (specs/122): the pages the proxy shows in the app's place. */
	behindProxy: {
		denied: {
			title: "You can't open {host}",
			signedInAs: 'Signed in as {email}',
			otherAccount: 'Use another account',
			reason: 'Reason: {reason}, at {time}'
		},
		signInFailed: {
			title: 'Sign-in to {host} did not finish',
			body: 'Open the app again to start over.',
			tryAgain: 'Sign in again',
			reason: 'Reason: {reason}, at {time}'
		},
		/* Conditions at the proxy (specs/124): refused by network or time, before any sign-in. */
		network: {
			title: "You can't open {host} from this network",
			body: 'If your team uses a VPN, connect to it and reload this page.',
			reason: 'Reason: {reason}, at {time}'
		},
		/* Network facts at the proxy (specs/129): never names the source, the category or the country. */
		networkFacts: {
			title: "You can't open {host} from where you are",
			body: "This page isn't available from your network or your country. If you think this is wrong, contact the people who run {host}.",
			reason: 'Reason: {reason}, at {time}'
		},
		networkFactsUnknown: {
			title: "{host} can't be opened right now",
			body: 'Try again later. If this goes on, contact the people who run {host}.',
			reason: 'Reason: {reason}, at {time}'
		},
		closed: {
			title: '{host} is closed now',
			opens: 'It opens again on {when} ({zone}), {inTime}.',
			never: 'It has no opening hours at the moment.',
			reason: 'Reason: {reason}, at {time}'
		},
		notConfirmed: {
			title: "We couldn't confirm your sign-in to {host}",
			body: 'This page asks for a recent sign-in, and the one that came back was older.',
			tryAgain: 'Sign in again',
			reason: 'Reason: {reason}, at {time}'
		},
		/* A page that asks for a sign-in with a code from an authenticator app, reached without one (specs/128). */
		codeNeeded: {
			title: 'This page of {host} needs two-step sign-in',
			body: 'You went back without finishing two-step sign-in. Other pages of {host} may still open.',
			open: 'Open {host}',
			reason: 'Reason: {reason}, at {time}'
		},
		/* A page that asks for a sign-in with a passkey, reached without one (specs/143). */
		passkeyNeeded: {
			title: 'This page of {host} needs a passkey sign-in',
			body: 'You went back without signing in with a passkey. Other pages of {host} may still open.',
			open: 'Open {host}',
			reason: 'Reason: {reason}, at {time}'
		},
		address: {
			title: 'Your address, as {host} sees it',
			seen: 'The check sees your address as {address}.',
			unknown: 'The check does not know your address: {cause}.',
			causeNoKey: 'the proxy did not show its proxy key',
			causeWrongKey: 'the proxy showed a key this project does not have',
			causeSeveral: 'the proxy sent no single address it wrote itself',
			causeNotPublic:
				'the proxy reported {address}, an address of a private network, so it probably sits behind a load balancer'
		}
	}
} as const;
