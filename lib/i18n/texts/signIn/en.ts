/*
 * The sign-in pages: password sign-in, registration, two-step verification, and the messages the server puts
 * on them. A message is chosen by the server and rendered in the interaction's language; nothing a request
 * carries becomes text here (see lib/interactions/notices.ts).
 */

export const en = {
	titles: {
		login: 'Sign in',
		registration: 'Create account',
		totpEnroll: 'Set Up Authenticator',
		totpVerify: 'Two-Step Verification',
		codeRequired: 'Two-Step Sign-In Needed',
		passkeyOffer: 'Sign in faster next time',
		passkeyRequired: 'Passkey Sign-In Needed'
	},

	/*
	 * The heading under the project's name (signInMasthead.tsx). The application is named only when its project
	 * stands behind it; otherwise the page names the account the person is signing in to.
	 */
	headings: {
		login: 'Sign in to your {service} account',
		loginToApp: 'Sign in to {app}',
		registration: 'Create your {service} account',
		registrationForApp: 'Create an account for {app}'
	},

	login: {
		emailRequired: 'Please input your Email!',
		emailPlaceholder: 'Email',
		passwordRequired: 'Please input your Password!',
		passwordPlaceholder: 'Password',
		remember: 'Remember me',
		forgotPassword: 'Forgot password',
		submit: 'Log in',
		registerPrompt: 'or {link}',
		register: 'Register now!',
		resendLink: 'Send the link again',
		/* The line between the password form and the provider buttons. */
		providersDivider: 'or',
		/* Opens the providers folded away on a page with many of them (specs/105). */
		moreProviders: 'More sign-in options',
		// The provider's own name from the built-in catalogue, never the name an administrator gave it.
		signInWith: 'Sign in with {provider}',
		/*
		 * Signing in with a passkey (specs/139): the button, in every form of the page; the line shown when scripts are
		 * off; the line after the person closed the browser's prompt without choosing one.
		 */
		passkey: 'Sign in with a passkey',
		forgotPasskey: 'Forgot your passkey?',
		passkeyNoScript: 'Signing in with a passkey needs JavaScript.',
		passkeyCancelled: 'No passkey on this device? Sign in another way below.',
		/*
		 * In place of the password form when this network's address is on FoxTrust's list and has just failed
		 * passwords here (specs/125). Says what to do now; the support line and the dispute link follow as their
		 * own elements, never as values inside these sentences.
		 */
		listRefusal: {
			title: 'Password sign-in is not available from this network',
			happened:
				"This network's address was recently used to guess passwords, so this service is not accepting passwords from it right now.",
			whatNow:
				'You can try again from another network, for example mobile data instead of Wi-Fi, or use one of the other ways to sign in on this page.',
			support:
				'If this keeps happening, send this line to the people who run this service:',
			dispute: 'Ask FoxTrust to review this address'
		}
	},

	registration: {
		emailRequired: 'Please input your Email!',
		emailInvalid: 'Please enter a valid Email!',
		emailPlaceholder: 'Email',
		passwordRequired: 'Please input your Password!',
		passwordPlaceholder: 'Password',
		confirmRequired: 'Please confirm your Password!',
		confirmMismatch: 'Passwords do not match!',
		confirmPlaceholder: 'Confirm Password',
		submit: 'Register',
		loginPrompt: 'or {link}',
		login: 'Already have an account?'
	},

	totp: {
		enrollHeading: 'Set up your authenticator',
		verifyHeading: 'Two-step verification',
		enrollHint:
			'Scan this with an authenticator app, then enter the code it shows.',
		verifyHint: 'Enter the current code from your authenticator app.',
		manualKey: 'Or enter this key manually:',
		codeRequired: 'Please enter your code!',
		confirm: 'Confirm',
		verify: 'Verify',
		/* After an administrator removed the person's authenticator (specs/126): the new one is proved by mail first. */
		mailedHeading: 'Check your email',
		mailedHint:
			'Your authenticator app was removed from your account. We sent you a link: open it in this browser within 10 minutes to set up a new one.',
		mailedResend: 'Send a new link',
		/* Setting one up from an application that requires it (specs/127), after the link in the mail. */
		linkHint:
			'We sent you a link. Open it in this browser within 10 minutes to set up an authenticator app.',
		continueApp: 'Continue to {app}',
		continueAny: 'Continue',
		everySignIn:
			'From now on, a code will be asked at every password sign-in to {service}.'
	},

	notices: {
		verify:
			'Check your inbox — we have emailed you a link to verify your address. You will be able to sign in once you have opened it.',
		federationAborted:
			'Sign-in with your identity provider was not completed. You can try again, or sign in with your password.',
		verifyResent:
			'We sent you a new verification link. Follow it, then sign in.',
		verifyRecent:
			'A verification message was sent recently. Check your inbox, or try again in a minute.',
		verifyUnsent:
			'We could not send the verification message. Try again later.',
		federationLink:
			'An account with this email address already exists here. Sign in with its password once to link it to your identity provider.',
		federationLinkPasskey:
			'An account with this email address already exists with a passkey. Sign in with your passkey to link it to your identity provider.',
		mailLimited:
			'Too many emails were requested from your network in the last hour. Please try again later.',
		/* An app behind a proxy that asks for a recent sign-in (specs/124 FR-022). */
		freshSignIn: '{host} asks you to sign in again to open this page.',
		/* The same, when the page also asks for a code from an authenticator app (specs/128). */
		freshSignInCode:
			'{host} asks you to sign in again with a code from an authenticator app to open this page.',
		/* The same, when the page asks for a passkey (specs/143). */
		freshSignInPasskey:
			'{host} asks you to sign in again with a passkey to open this page.',
		/* An application that requires a code, before this sign-in has one (specs/127). */
		codeAskedByApp: '{app} asks for a code from an authenticator app.',
		codeAsked:
			'The app you’re signing in to asks for a code from an authenticator app.',
		/* From the two-step sign-in page's "Sign in with a passkey" (specs/139). */
		passkey: 'Sign in with your passkey to continue.',
		/* The page was older than its passkey challenge, or another tab replaced it: nothing was judged. */
		passkeyRetry: 'Try again.'
	},

	/*
	 * An API the app connects to requires a sign-in with a code, or a recent one (specs/130). The API is named: the
	 * project declared it. The app never is, unless the project stands behind it.
	 */
	apiNotices: {
		passkeyAsked: '{api} asks you to sign in with a passkey to connect.',
		codeAsked: '{api} asks for a code from an authenticator app to connect.',
		everyHour: '{api} asks you to sign in again every hour to stay connected.',
		everyDay: '{api} asks you to sign in again every day to stay connected.',
		everyHours: {
			one: '{api} asks you to sign in again every {count} hour to stay connected.',
			other:
				'{api} asks you to sign in again every {count} hours to stay connected.'
		},
		everyDays: {
			one: '{api} asks you to sign in again every {count} day to stay connected.',
			other:
				'{api} asks you to sign in again every {count} days to stay connected.'
		}
	},

	/*
	 * An application that requires a code from an authenticator app, reached by a sign-in that gave none (specs/127).
	 * The app is named only where the page may name it (the masthead rule); a value is always a value.
	 */
	codeRequired: {
		headingApp: '{app} asks for two-step sign-in',
		headingAny: 'The app you’re signing in to asks for two-step sign-in',
		noFactor:
			'Your account, {email}, doesn’t have an authenticator app set up yet, so you can’t open it this way.',
		setUpHint:
			'Setting one up takes about two minutes: we email you a link, then you scan a QR code with an app on your phone, for example Google Authenticator, Microsoft Authenticator or 1Password.',
		setUp: 'Set up an authenticator app',
		askOperators:
			'{service} doesn’t let people set one up themselves. Ask the people who run {service}.',
		provider:
			'You signed in with {provider}. A code from an authenticator app can’t be used with a sign-in through {provider} here, so you can’t open it this way.',
		passwordInstead: 'Sign in with a password instead',
		providerAsk: 'Ask the people who run {service}.',
		returnApp: 'Return to {app} without signing in',
		returnAny: 'Return to the app without signing in',
		/* In a project that accepts passkeys (specs/139): a passkey sign-in meets the requirement. */
		passkey: 'Sign in with a passkey',
		passkeyHeldApp:
			'You have a passkey for {email}. Sign in with it to open {app}.',
		passkeyHeldAny:
			'You have a passkey for {email}. Sign in with it to continue.'
	},

	/*
	 * The offer of a passkey after a sign-in with a password (specs/141). What a passkey is, in one sentence, and that the
	 * password stays: the first showing is the one that decides, and people read "instead of your password" as "your
	 * password is going away".
	 */
	passkeyOffer: {
		heading: 'Sign in faster next time',
		explain:
			'Create a passkey for {email}. Next time you sign in to {service}, you use your fingerprint, face or screen lock instead of typing your password.',
		where:
			'Your passkey is saved on this device or in your password manager. Your password keeps working too.',
		create: 'Create a passkey',
		notNow: 'Not now',
		never: 'Don’t ask again',
		cancelled:
			'The passkey wasn’t created. You can try again, or choose Not now.',
		exists: 'This device already has a passkey for your account.',
		needsScript: 'Creating a passkey needs JavaScript.',
		failed:
			'We couldn’t create the passkey. You can try again, or choose Not now.',
		createdHeading: 'Passkey created',
		created:
			'Next time, choose your passkey when you sign in to {service}. We sent a confirmation to {email}.',
		createdConditional:
			'We sent an email to {email}. Open it in this browser and choose “Yes, this was me” to finish setting it up.',
		continueApp: 'Continue to {app}',
		continueAny: 'Continue',
		/* Campaign mode under `passkeyRequired` (specs/145). */
		campaignHeading: 'Create a passkey for {service}',
		campaignExplain:
			'{service} asks everyone to set up a passkey for {email}. Your password keeps working until passwords are turned off.',
		campaignSkip: 'Skip for now ({left} of {total} left)',
		campaignMandatory:
			'You have used your skips. Create a passkey now to continue.',
		campaignUnsupported:
			'This device can’t create a passkey. Next time, sign in from your phone or another device that supports passkeys.',
		campaignContinueThisTime: 'Continue this time',
		campaignUnverified:
			'Verify your email address ({email}) before creating a passkey.'
	},

	passkeyRegister: {
		title: 'Create account with a passkey',
		heading: 'Create your {service} account with a passkey',
		withPasskey: 'Create account with a passkey',
		passwordInstead: 'Set a password instead',
		emailLabel: 'Email address',
		continueButton: 'Continue with a passkey',
		sentHeading: 'Check your email',
		sentLink:
			'We sent a sign-up link to {email}. Open it in this browser within 10 minutes to create your passkey.',
		sentCode:
			'We sent a 6-digit code to {email}. Enter it below within 10 minutes to create your passkey.',
		codeLabel: '6-digit code',
		codeVerify: 'Continue',
		codeInvalid: 'That code is not valid. Check the email and try again.',
		codeTooMany: 'Too many wrong codes. Start registration again.',
		createHeading: 'Create your passkey',
		createHint:
			'Your email ({email}) is confirmed. Save a passkey on this device or in your password manager to finish creating your account.',
		createButton: 'Create passkey',
		unsupported:
			'This device can’t create a passkey. Open this page on your phone or another device that supports passkeys.',
		unavailable:
			'Passkey registration is temporarily unavailable because email delivery is not configured.',
		duplicate:
			'This email address is already registered. Return to sign-in to access your account.',
		invalidLink:
			'This sign-up link is no longer valid. Start registration again in this browser.',
		backToSignIn: 'Back to sign in'
	},

	passkeyRecovery: {
		title: 'Recover your passkey',
		heading: 'Forgot your passkey?',
		intro:
			'Enter your email address. If your account is eligible, we will send a recovery link that works in this browser for 10 minutes.',
		submit: 'Send recovery link',
		sentHeading: 'Check your email',
		sentHint:
			'If an eligible account exists for {email}, we sent a recovery link. Open it in this browser within 10 minutes.',
		invalidLink:
			'This recovery link is no longer valid. Request a new link in this browser.',
		totpHeading: 'Confirm with your authenticator app',
		totpHint:
			'Enter the 6-digit code from your authenticator app before adding a new passkey.',
		totpLost:
			'Lost both your passkey and your authenticator app? Contact an administrator for help.',
		totpButton: 'Continue',
		createHeading: 'Add a new passkey',
		createHint:
			'Create a new passkey for {email}. Your existing passkeys stay on your account.',
		createButton: 'Create new passkey',
		doneHeading: 'Your new passkey is ready',
		doneHint:
			'Your new passkey has been added. For security, sign in with your passkey to continue.',
		signInButton: 'Sign in with your passkey'
	},

	/*
	 * An application requires a passkey and this sign-in was not one (specs/142 contracts/sign-in-and-refusal.md). What
	 * a passkey is in one sentence, and the one step that gets the person in from where they stand.
	 */
	passkeyRequired: {
		headingApp: '{app} asks you to sign in with a passkey',
		headingApi: '{api} asks you to sign in with a passkey',
		headingAny:
			'The app you’re signing in to asks you to sign in with a passkey',
		explain:
			'A passkey lets you sign in with your fingerprint, face or screen lock, and a fake site can’t use it.',
		held: 'Your account, {email}, has a passkey. Sign in with it to continue.',
		notConfirmed:
			'Your passkey isn’t confirmed yet. Open the email about it in this browser and choose “Yes, this was me”, then sign in with it here.',
		none: 'Your account, {email}, doesn’t have a passkey yet.',
		ask: 'You can’t create one here. Ask the people who run {service}.',
		device:
			'This sign-in was started with a code shown on another device. A passkey sign-in has to happen in the app’s own browser, so this one can’t open it.',
		signIn: 'Sign in with your passkey',
		create: 'Create a passkey',
		cancelled: 'The passkey wasn’t created. You can try again.',
		exists: 'This device already has a passkey for your account.',
		failed: 'We couldn’t create the passkey. You can try again.',
		needsScript: 'Creating a passkey needs JavaScript.',
		createdFull: 'Passkey created. Sign in with it to continue.',
		createdConditional:
			'Passkey created. We sent an email to {email}. Open it in this browser and choose “Yes, this was me”, then sign in with your passkey here.'
	},

	errors: {
		invalidCredentials: 'Invalid username or password',
		invalidCode: 'Invalid code',
		/* A code accepted moments ago, typed again: another sign-in window used it (specs/130 research R10). */
		codeJustUsed: 'This code was just used. Wait for the next one.',
		passwordsDiffer: 'Passwords do not match',
		mailLimited:
			'Too many emails were requested from your network in the last hour. Please try again later.',
		passwordTooShort: {
			one: 'Use at least {count} character.',
			other: 'Use at least {count} characters.'
		},
		passwordTooLong: {
			one: 'Use at most {count} character.',
			other: 'Use at most {count} characters.'
		},
		verificationSent:
			'We sent a verification link to {email}. Follow it, then sign in.',
		verificationOutstanding:
			'Please verify your email before signing in. Follow the link we sent to {email}.',
		verificationRecent:
			'A verification message was sent recently. Check your inbox.',
		verificationUnsent:
			'We could not send the verification message. Try again later.',
		/*
		 * The passkey door (specs/139). One sentence for every passkey it cannot use, whoever's it is, so it says nothing
		 * about whether the passkey is known anywhere (FR-008); the account's refusal never mentions a password (FR-014).
		 */
		passkeyRefused:
			'This passkey isn’t for {service}. Choose another one, or sign in another way.',
		passkeyAccount:
			'This account can’t sign in right now. Ask the people who run {service}.',
		passkeyLimited:
			'Too many passkey attempts from your network. Try again later, or sign in another way.'
	},

	adaptive: {
		emailOtpTitle: 'Confirm your sign-in',
		emailOtpHeading: 'Extra verification needed',
		emailOtpIntro:
			'We sent a 6-digit one-time code to {email}. Enter it below to finish signing in.',
		emailOtpReasonIntro:
			'We asked for an extra check because this sign-in came from:',
		codeLabel: '6-digit code',
		verify: 'Verify',
		resend: 'Send a new code',
		resendCooldown: 'Send a new code in {seconds}s',
		resendSent: 'A new code was sent to {email}.',
		resendLimit:
			'You have reached the maximum number of resends for this sign-in. Start over to try again.',
		invalidCode: 'That code is invalid. {remaining} attempts remaining.',
		tooMany: 'Too many wrong codes. Start signing in again.',
		expired: 'This verification step expired. Start signing in again.',
		cancel: 'Cancel and start over',
		passkeyTitle: 'Confirm with your passkey',
		passkeyHeading: 'Confirm it’s you with a passkey',
		passkeyButton: 'Verify with passkey',
		passkeySwitchTotp: 'Use your authenticator app instead',
		signals: {
			attacker_list: 'an address flagged for suspicious password attempts',
			tor: 'a privacy network (Tor)',
			vpn: 'a commercial VPN network',
			hosting: 'a hosting or cloud network',
			country: 'an unusual country under this project’s location rules',
			new_country: 'a country you have not signed in from recently',
			new_device: 'a browser or device you have not signed in from recently'
		}
	}
} as const;
