import { StrictMode, type ReactElement } from 'react';
import { LoginPage } from './loginPage.tsx';
import { ConsentPage } from './consentPage.tsx';
import { emptyConsentView } from './consentView.ts';
import { RegistrationPage } from './registration.tsx';
import { TotpPage } from './totpPage.tsx';
import { CodeRequiredPage } from './codeRequiredPage.tsx';
import { PasskeyOfferPage } from './passkeyOfferPage.tsx';
import { PasskeyRequiredPage } from './passkeyRequiredPage.tsx';
import { EmailOtpPage } from './emailOtpPage.tsx';
import { StepUpPasskeyPage } from './stepUpPasskeyPage.tsx';
import type { SignInFace } from './signInMasthead.tsx';
import { EndUserTheme } from '../html/theme/provider.tsx';
import type { PaintedAccent } from '../html/theme/accent.ts';
import { isLanguage } from '../i18n/languages.ts';

/*
 * The tree the browser hydrates, apart from the browser: the bundle (loginClient.tsx) reads the page name and
 * uid off the URL and hands them here, and test/dark_theme/hydration.spec.ts renders this same tree against
 * the server's markup. Whatever the server wraps a page in, this must wrap it in too — the theme above all,
 * whose key and tokens decide every class and custom property on the page.
 */
export function clientRoot(
	page: string | undefined,
	uid: string,
	props: object
): ReactElement {
	/*
	 * The server put the page's language and, for an application's own sign-in, its colour in the props
	 * (serverRender.tsx); the colour is the server's decision, handed over already painted (specs/106).
	 */
	const { language, accent } = props as {
		language?: unknown;
		accent?: PaintedAccent;
	};
	return (
		<StrictMode>
			<EndUserTheme
				zeroRuntime
				language={isLanguage(language) ? language : 'en'}
				accent={accent}
			>
				{pageElement(page, uid, props)}
			</EndUserTheme>
		</StrictMode>
	);
}

/*
 * Only for the type: the server puts the page's face in the props of every sign-in page, and the spread that
 * follows it wins. A page hydrated without one would lose its heading in the browser, which the hydration
 * tests would see.
 */
const UNNAMED: SignInFace = { service: '' };

function pageElement(
	page: string | undefined,
	uid: string,
	props: object
): ReactElement | null {
	switch (page) {
		/*
		 * The passkey door (`POST ui/:uid/passkey`, specs/139) answers a refusal with the sign-in page itself, as the
		 * password door does at its own path, so the page hydrates under that path's name too.
		 */
		case 'login':
		case 'passkey':
			return (
				<LoginPage
					uid={uid}
					face={UNNAMED}
					{...props}
				/>
			);
		case 'consent':
			return (
				<ConsentPage
					{...emptyConsentView(uid)}
					{...props}
				/>
			);
		case 'registration':
			// Spreading props is not parity for its own sake: a message the server rendered into
			// this page is erased the moment React hydrates from props that never carried it, in
			// the browser only and with nothing logged anywhere.
			return (
				<RegistrationPage
					uid={uid}
					face={UNNAMED}
					{...props}
				/>
			);
		case 'totp':
			/*
			 * Both `ui/:uid/totp` and `ui/:uid/totp/enroll` land here — the page name is the
			 * fourth path segment, which is `totp` for both — so which of the two this is comes
			 * from the props, never from the URL.
			 *
			 * `mode` is defaulted to the code page and the spread comes last, so the server's
			 * value wins. Drop the spread and the enrolment page hydrates into the code page:
			 * the QR and the secret disappear the instant React takes over, leaving a form that
			 * asks for a code from an authenticator the person was never able to set up.
			 */
			return (
				<TotpPage
					uid={uid}
					face={UNNAMED}
					mode="verify"
					{...props}
				/>
			);
		case 'code-required':
			/* An application's requirement of a passkey (specs/142) is served at the same address, told apart by its props. */
			if ((props as { requirement?: unknown }).requirement === 'passkey') {
				return (
					<PasskeyRequiredPage
						uid={uid}
						face={UNNAMED}
						requirement="passkey"
						variant="passkeyAsk"
						{...props}
					/>
				);
			}
			// The variant is the server's; the spread comes last so the server's value wins on hydration.
			return (
				<CodeRequiredPage
					uid={uid}
					face={UNNAMED}
					variant="askOperators"
					{...props}
				/>
			);
		case 'passkey-offer':
			// Which state the offer is in is the server's; the spread comes last so its values win on hydration.
			return (
				<PasskeyOfferPage
					uid={uid}
					face={UNNAMED}
					state="offer"
					email=""
					{...props}
				/>
			);
		case 'email-otp':
			return (
				<EmailOtpPage
					uid={uid}
					face={UNNAMED}
					maskedEmail=""
					signals={[]}
					{...props}
				/>
			);
		case 'step-up-passkey':
			return (
				<StepUpPasskeyPage
					uid={uid}
					face={UNNAMED}
					signals={[]}
					ceremonyId=""
					optionsJson="{}"
					{...props}
				/>
			);
		default:
			return null;
	}
}
