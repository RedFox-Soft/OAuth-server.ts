import type { Language } from '../../i18n/languages.js';
import { html, text } from '../../i18n/message.js';
import { EMAIL_TEXTS } from '../../i18n/texts/email/index.js';
import type { RenderedEmail } from '../mailer.js';

/*
 * Single-use 6-digit Email OTP step-up message (specs/155).
 * Never includes raw IP addresses, geolocation details, or internal threat-feed names.
 */
export function adaptiveEmailOtpEmail(
	params: { appName: string; code: string },
	language: Language = 'en'
): RenderedEmail {
	const { appName, code } = params;
	const t = EMAIL_TEXTS[language].adaptiveEmailOtp;
	const body = [
		`<div lang="${language}" style="font-family: Arial, Helvetica, sans-serif; max-width: 480px; margin: 0 auto; color: #1f1f1f;">`,
		`<h2 style="font-size: 20px;">${html(t.heading)}</h2>`,
		`<p>${html(t.intro, { app: appName })}</p>`,
		`<p style="text-align: center; margin: 24px 0;">`,
		`<span style="font-size: 32px; letter-spacing: 8px; font-weight: bold;">${html('{code}', { code })}</span>`,
		`</p>`,
		`<p style="font-size: 12px; color: #8c8c8c;">${html(t.expiry)}</p>`,
		`<p style="font-size: 12px; color: #8c8c8c; margin-top: 24px;">${html(t.ignore)}</p>`,
		`</div>`
	].join('');
	return {
		subject: text(t.subject, { app: appName }),
		html: body,
		text: text(t.text, { app: appName, code }),
		language
	};
}
