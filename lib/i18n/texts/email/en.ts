/*
 * The end-user emails. A text part is one template per email, not a list of sentences, because its line
 * breaks are part of how it reads and a translator may need to move a sentence across them.
 */
export const en = {
	/* Under a button, before the bare URL, for a mail client that does not show buttons. */
	pasteLink: 'Or paste this link into your browser:',
	verification: {
		heading: 'Verify your email',
		intro:
			'Thanks for registering with {app}. Please confirm this email address to activate your account.',
		ignore:
			'If you did not create this account, you can safely ignore this email.',
		link: {
			subject: 'Verify your email for {app}',
			button: 'Verify email',
			text: 'Verify your email for {app}.\n\nOpen this link to confirm your address:\n{url}\n\nIf you did not create this account, you can ignore this email.'
		},
		code: {
			subject: 'Your {app} verification code',
			prompt: 'Enter this verification code to confirm your address:',
			expiry: 'This code expires shortly. Do not share it with anyone.',
			text: 'Verify your email for {app}.\n\nYour verification code is: {code}\n\nThis code expires shortly. If you did not create this account, you can ignore this email.'
		}
	},
	passwordReset: {
		subject: 'Reset your password for {app}',
		heading: 'Reset your password',
		intro:
			'We received a request to set a new password for your {app} account.',
		button: 'Choose a new password',
		expiry: 'This link expires in one hour and can be used once.',
		/* Doing nothing leaves the existing password working: the reader has nothing to do and nothing to fear. */
		ignore:
			'If you did not ask to reset your password, you can safely ignore this email — your current password still works.',
		text: 'Reset your password for {app}.\n\nOpen this link to choose a new password:\n{url}\n\nThis link expires in one hour and can be used once.\n\nIf you did not ask to reset your password, you can ignore this email — your current password still works.'
	},
	invitation: {
		subject: 'Set your password for {bucket}',
		heading: "You're invited to {bucket}",
		intro:
			'An administrator created an account for you at {bucket}. Choose a password to start signing in.',
		button: 'Set your password',
		expiry:
			'The link works for 7 days and can be used once. Setting a password also confirms this email address.',
		ignore:
			'If you were not expecting this, you can ignore this email — nothing happens until a password is chosen.',
		text: "You're invited to {bucket}.\n\nAn administrator created an account for you. Open this link to choose your password:\n{url}\n\nThe link works for 7 days and can be used once. Setting a password also confirms this email address.\n\nIf you were not expecting this, you can ignore this email — nothing happens until a password is chosen."
	},
	/*
	 * About a person's account at a connected service (specs/118 R12). Never a token, an account id or a project id:
	 * forwarded, the message says what happened and links to the page, nothing more.
	 */
	connectedAccount: {
		brokenSubject: 'Reconnect your {service} account at {bucket}',
		brokenHeading: 'Your {service} account needs reconnecting',
		brokenIntro:
			'Your {service} account {label}, connected to {bucket}, no longer works: {service} stopped accepting its access. Applications you allowed to use it cannot, until you connect it again.',
		removedSubject: 'Your {service} account was disconnected from {bucket}',
		removedHeading: 'Your {service} account was disconnected',
		removedIntro:
			'An administrator of {bucket} disconnected your {service} account {label}. Applications you allowed to use it no longer can.',
		serviceRemovedIntro:
			'{bucket} no longer offers {service}, so your {service} account {label} was disconnected. Applications you allowed to use it no longer can.',
		button: 'Open your connected accounts'
	},
	/*
	 * A person's own two-step verification (specs/126). Each message has its own subject, because a link mail and the
	 * confirmation that follows it can arrive a minute apart. Never a code, a key or another mail's link.
	 */
	twoStep: {
		linkEnrolSubject: 'Set up two-step verification for {service}',
		linkReplaceSubject:
			'Move two-step verification for {service} to a different phone',
		linkReenrolSubject: 'Set up a new authenticator app for {service}',
		linkHeading: 'Confirm it is you',
		linkEnrolIntro:
			'Someone, hopefully you, started setting up two-step verification for your {service} account, {email}. Open this link in the same browser within 10 minutes to continue.',
		linkReplaceIntro:
			'Someone, hopefully you, started moving two-step verification for your {service} account, {email}, to a different phone. Open this link in the same browser within 10 minutes to continue.',
		linkReenrolIntro:
			'To finish signing in to {service} as {email}, set up a new authenticator app. Open this link in the same browser within 10 minutes to continue.',
		linkWarning:
			'If this was not you, change your password. Never forward this link.',
		linkButton: 'Continue',
		onSubject: 'Two-step verification was turned on for your {service} account',
		onIntro:
			'Two-step verification was turned on for your {service} account, {email}, on {date}. From now on, every time you sign in to {service} with your password, you also type a code from your authenticator app.',
		changedSubject: 'Two-step verification was moved to a different phone',
		changedIntro:
			'Two-step verification for your {service} account, {email}, was moved to a different authenticator app on {date}. Codes from the old one no longer work.',
		disownLine:
			'If this was not you, remove it with this link within 72 hours, then change your password:',
		disownButton: 'This was not me',
		offSubject:
			'Two-step verification was turned off for your {service} account',
		offIntro:
			'Two-step verification was turned off for your {service} account, {email}, on {date}. Signing in now needs only your password.',
		offWarning:
			'If this was not you, change your password and tell the people who run {service}.',
		removedSubject:
			'Two-step verification was removed from your {service} account',
		removedIntro:
			'The people who run {service} removed the authenticator app from your account, {email}, on {date}. Signing in now needs only your password.',
		removedAgainSelf:
			'To turn two-step verification on again, open your account page:',
		removedAgainRequired:
			'{service} asks everyone for a code, so you will set up a new authenticator app at your next sign-in, after a link we email you.',
		removedWarning: 'If you did not ask for this, tell them.',
		guessSubject: 'Someone signed in with your {service} password',
		guessIntro:
			'Someone signed in to {service} with your password, {email}, and then could not give the code from your authenticator app. Your account is safe for now, but your password is not secret any more.',
		guessAdvice:
			'Change your password: on the {service} sign-in page, choose "{forgot}".',
		pageButton: 'Open two-step verification'
	},
	/* A sign-in from a new network or browser (specs/138). One fact a line; a link never inside a sentence. */
	newSignIn: {
		subject: 'New sign-in to {service}',
		heading: 'A new sign-in to your account',
		intro: 'Someone signed in to {service} as {email}.',
		when: 'When: {when} (UTC)',
		app: 'Signed in to: {app}',
		method: 'How: {method}',
		browser: 'Browser: {browser}',
		place: 'Place: {place}',
		network: 'Network: {network}',
		whyNetwork:
			'Nobody signed in to this account from this network in the last 90 days.',
		whyBrowser:
			'Nobody signed in to this account from this browser in the last 90 days.',
		whyBoth:
			'Nobody signed in to this account from this network or this browser in the last 90 days.',
		ifYou: 'If this was you, you can ignore this email.',
		ifNot:
			'If it was not you, sign out everywhere now. The link works once, within 72 hours:',
		button: 'This wasn’t me',
		console: 'the FoxAuth console'
	},
	/*
	 * A person's own passkeys (specs/139): the link that proves the mailbox before an add or a removal, and the notices
	 * about both. Never the name the person gave a passkey: whoever added it chose that name.
	 */
	passkeys: {
		linkAddSubject: 'Confirm it’s you to add a passkey',
		linkRemoveSubject: 'Confirm it’s you to remove a passkey',
		linkHeading: 'Confirm it is you',
		linkAddIntro:
			'Open this link in the browser where you asked, within 10 minutes, to add a passkey on your {service} account.',
		linkRemoveIntro:
			'Open this link in the browser where you asked, within 10 minutes, to remove a passkey from your {service} account.',
		linkIgnore: 'If you didn’t ask, ignore this email.',
		linkButton: 'Continue',
		addedSubject: 'A passkey was added to your {service} account',
		addedIntro:
			'A passkey was added to your {service} account, {email}, on {date} UTC, on {device}.',
		addedIntroNoDevice:
			'A passkey was added to your {service} account, {email}, on {date} UTC.',
		addedUse:
			'You can now sign in to {service} with it instead of your password.',
		disownLine:
			'If this was not you, remove it with this link within 72 hours, then change your password:',
		disownButton: 'This wasn’t me',
		/*
		 * A conditional passkey (specs/141): made after a password alone, it works as the password does until the person
		 * confirms it here, in the browser that made it.
		 */
		conditionalUse:
			'This passkey works like your password until you confirm it. If you created it, open this link in the browser where you created it:',
		confirmButton: 'Yes, this was me',
		conditionalDisownLine:
			'If this was not you, remove it with this link, then change your password:',
		linksLast: 'Both links work for 72 hours.',
		removedSubject: 'A passkey was removed from your {service} account',
		removedIntro:
			'A passkey created on {date} on {device} no longer signs you in to {service}.',
		removedIntroNoDevice:
			'A passkey created on {date} no longer signs you in to {service}.',
		/*
		 * An administrator's revocation (specs/140): who did it, as the two-step removal says it, and what it did. No link:
		 * the person answers the people who run the project, not a page.
		 */
		revokedIntro:
			'The people who run {service} removed a passkey from your account, {email}. It was created on {date} on {device}.',
		revokedIntroNoDevice:
			'The people who run {service} removed a passkey from your account, {email}. It was created on {date}.',
		revokedAllSubject: 'Your passkeys were removed from your {service} account',
		revokedAllIntro:
			'The people who run {service} removed every passkey from your account, {email} ({count} in all).',
		signedOutEverywhere: 'You were signed out everywhere.',
		revokedTell: 'If you did not ask for this, tell them.',
		registerLinkSubject: 'Confirm your email to create your {service} passkey',
		registerLinkHeading: 'Finish creating your account',
		registerLinkIntro:
			'Open this link in the browser where you started, within 10 minutes, to create a passkey for your {service} account ({email}).',
		registerLinkButton: 'Continue with a passkey',
		registerCodeSubject: 'Your {service} sign-up code',
		registerCodeHeading: 'Confirm your email address',
		registerCodeIntro:
			'Enter this 6-digit code in the browser where you started, within 10 minutes, to create a passkey for {service}:',
		registerExistsSubject: 'You already have a {service} account',
		registerExistsHeading: 'Account already exists',
		registerExistsIntro:
			'Someone tried to create a new {service} account with {email}, which is already registered. Nothing was changed. Sign in with your existing method or recover your account if needed.',
		recoverySubject: 'Recover your {service} passkey',
		recoveryHeading: 'Add a new passkey',
		recoveryIntro:
			'Open this link in the browser where you requested it, within 10 minutes, to add a new passkey to your {service} account ({email}).',
		recoveryButton: 'Add a new passkey',
		adminLinkSubject: 'Set up a passkey for your {service} account',
		adminLinkHeading: 'Set up your passkey',
		adminLinkIntro:
			'An administrator sent you a one-time link to add a passkey to your {service} account ({email}). Open it on the device where you want to save your passkey within 24 hours.',
		adminLinkButton: 'Set up passkey',
		adminLinkNote:
			'If you have an authenticator app on your account, you will also need a code from it. If you did not expect this link, ignore this email.'
	},
	adaptiveEmailOtp: {
		subject: 'Your {app} sign-in confirmation code',
		heading: 'Confirm this sign-in',
		intro:
			'We noticed something unusual about a sign-in attempt to your {app} account. Enter this one-time code in the same browser to continue:',
		expiry:
			'This code expires in 10 minutes and can be used once. Do not share it with anyone.',
		ignore: 'If you did not try to sign in, change your password right away.',
		text: 'Confirm your sign-in to {app}.\n\nYour one-time code is: {code}\n\nThis code expires in 10 minutes and can be used once. Do not share it with anyone. If you did not try to sign in, change your password right away.'
	}
} as const;
