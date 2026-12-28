import type { VerificationMethod } from '../adapters/types.js';
import type { Language } from '../i18n/languages.js';
import { deliver } from './mailer.js';
import { adaptiveEmailOtpEmail } from './templates/email_otp.js';
import { deprovisioningHeldEmail } from './templates/deprovisioning_held.js';
import { groupInvitationEmail } from './templates/group_invitation.js';
import { passwordResetEmail } from './templates/password_reset.js';
import { smtpTestEmail } from './templates/smtp_test.js';
import { userInvitationEmail } from './templates/user_invitation.js';
import {
	verificationLinkEmail,
	verificationCodeEmail
} from './templates/verification.js';

interface SendParams {
	email: string;
	appName: string;
	method: VerificationMethod;
	// Present for the link method: the fully-qualified https verification URL.
	verifyUrl?: string;
	// Present for the code method: the plaintext 6-digit code (never persisted).
	code?: string;
	language?: Language;
}

// Renders and delivers the standard verification email for the bucket's method. Throws
// on delivery failure so the caller can leave the account unverified and offer a retry
// (FR-013).
export async function sendVerificationEmail(params: SendParams): Promise<void> {
	const { email, appName, method, verifyUrl, code, language = 'en' } = params;
	const message =
		method === 'code'
			? verificationCodeEmail({ appName, code: code ?? '' }, language)
			: verificationLinkEmail(
					{ appName, verifyUrl: verifyUrl ?? '' },
					language
				);
	await deliver({ to: email, ...message });
}

interface ResetSendParams {
	email: string;
	appName: string;
	// Fully-qualified https URL carrying the single-use reset token.
	resetUrl: string;
	language?: Language;
}

/*
 * Renders and delivers the password-reset email. Throws on delivery failure like its verification
 * counterpart — but the reset caller deliberately swallows that throw, because a visible send failure
 * would only ever be visible for an address that *does* have an account (FR-006).
 */
export async function sendPasswordResetEmail(
	params: ResetSendParams
): Promise<void> {
	const { email, appName, resetUrl, language = 'en' } = params;
	await deliver({
		to: email,
		...passwordResetEmail({ appName, resetUrl }, language)
	});
}

/*
 * Delivers an administrator's invitation for a person to set their own password (specs/089). Throws on
 * delivery failure and, unlike the reset beside it, the caller does not swallow it: an administrator chose the
 * address and needs to know the message did not go, and there is nothing to enumerate.
 */
export async function sendUserInvitationEmail(
	to: string,
	params: { bucketName: string; url: string; language?: Language }
): Promise<void> {
	const { language = 'en', ...rest } = params;
	await deliver({ to, ...userInvitationEmail(rest, language) });
}

/*
 * Delivers an invitation into an administrative group.
 *
 * Throws on delivery failure, and the caller does NOT swallow it — the opposite of the password-reset
 * caller above. There the throw is hidden because a visible failure would only ever be visible for an
 * address that has an account, which is an enumeration oracle. Here the sender is an authenticated
 * owner inviting somebody deliberately: they need to know the mail did not go, and there is nothing
 * to leak, because they already chose the address.
 */
/*
 * Tells one administrator that a provisioning connection's mass-deprovisioning guard has held it. Throws on
 * delivery failure like the others; the guard catches it, because a hold must never depend on mail going.
 */
export async function sendDeprovisioningHeldEmail(params: {
	email: string;
	connectionName: string;
	bucketName: string;
	since: Date;
	count: number;
	consoleUrl: string;
}): Promise<void> {
	const { email, ...rest } = params;
	await deliver({ to: email, ...deprovisioningHeldEmail(rest) });
}

export async function sendGroupInvitationEmail(params: {
	email: string;
	appName: string;
	groupName: string;
	invitedByEmail: string;
	acceptUrl: string;
	createsAccount: boolean;
}): Promise<void> {
	const { email, ...rest } = params;
	await deliver({ to: email, ...groupInvitationEmail(rest) });
}

/*
 * Delivers the mail settings' test message to the super administrator who asked for it. Throws on delivery
 * failure, and the route turns the server's reply into its answer: finding out why mail does not go is the
 * whole point of sending it.
 */
export async function sendAdaptiveEmailOtpEmail(params: {
	email: string;
	appName: string;
	code: string;
	language?: Language;
}): Promise<void> {
	const { email, appName, code, language = 'en' } = params;
	await deliver({
		to: email,
		...adaptiveEmailOtpEmail({ appName, code }, language)
	});
}

export async function sendSmtpTestEmail(params: {
	email: string;
	issuer: string;
}): Promise<void> {
	await deliver({
		to: params.email,
		...smtpTestEmail({ issuer: params.issuer })
	});
}
