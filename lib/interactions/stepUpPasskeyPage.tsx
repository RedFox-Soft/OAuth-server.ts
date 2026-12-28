import { startAuthentication } from '@simplewebauthn/browser';
import { Alert, Button, Space, Typography } from 'antd';
import { useState } from 'react';
import type { AdaptiveSignal } from '../adaptive_mfa/types.js';
import { useLanguage } from '../i18n/context.js';
import { SIGN_IN_TEXTS } from '../i18n/texts/signIn/index.js';
import { LanguageSwitch, type SwitcherProps } from './languageSwitch.js';
import { SignInMasthead, type SignInFace } from './signInMasthead.js';

export interface StepUpPasskeyPageProps {
	uid: string;
	face: SignInFace;
	signals: AdaptiveSignal[];
	ceremonyId: string;
	optionsJson: string;
	hasTotp?: boolean;
	errorMessage?: string;
	logoSrc?: string;
	switcher?: SwitcherProps;
}

export function StepUpPasskeyPage({
	uid,
	face,
	signals,
	ceremonyId,
	optionsJson,
	hasTotp = false,
	errorMessage,
	logoSrc = '/public/logo.svg',
	switcher
}: StepUpPasskeyPageProps) {
	const language = useLanguage();
	const T = SIGN_IN_TEXTS[language].adaptive;
	const [busy, setBusy] = useState(false);
	const [clientError, setClientError] = useState<string | null>(null);
	const action = `/ui/${uid}/step-up-passkey`;

	async function verify() {
		setBusy(true);
		setClientError(null);
		try {
			const parsed = JSON.parse(optionsJson) as Parameters<
				typeof startAuthentication
			>[0]['optionsJSON'];
			const response = await startAuthentication({ optionsJSON: parsed });
			const form = document.getElementById(
				'step-up-passkey-form'
			) as HTMLFormElement | null;
			const input = document.getElementById(
				'step-up-passkey-credential'
			) as HTMLInputElement | null;
			if (form && input) {
				input.value = JSON.stringify(response);
				form.submit();
			}
		} catch {
			setClientError(SIGN_IN_TEXTS[language].login.passkeyCancelled);
			setBusy(false);
		}
	}

	const shownError = errorMessage ?? clientError;

	return (
		<div className="login-page">
			<div className="login-card">
				{switcher && <LanguageSwitch {...switcher} />}
				<SignInMasthead
					face={face}
					logoSrc={logoSrc}
					heading={T.passkeyHeading}
				/>
				{signals.length > 0 && (
					<div style={{ marginBottom: 16 }}>
						<Typography.Text type="secondary">
							{T.emailOtpReasonIntro}
						</Typography.Text>
						<ul style={{ margin: '8px 0 0 18px', padding: 0 }}>
							{signals.map((signal) => (
								<li key={signal}>
									<Typography.Text>{T.signals[signal]}</Typography.Text>
								</li>
							))}
						</ul>
					</div>
				)}
				{shownError && (
					<Alert
						type="error"
						showIcon
						title={shownError}
						style={{ marginBottom: 16 }}
					/>
				)}
				<form
					id="step-up-passkey-form"
					method="post"
					action={action}
				>
					<input
						type="hidden"
						name="ceremonyId"
						value={ceremonyId}
					/>
					<input
						id="step-up-passkey-credential"
						type="hidden"
						name="credential"
						value=""
					/>
					<Button
						type="primary"
						block
						loading={busy}
						onClick={() => void verify()}
					>
						{T.passkeyButton}
					</Button>
				</form>
				<Space
					orientation="vertical"
					style={{ width: '100%', marginTop: 12 }}
					align="center"
				>
					{hasTotp && <a href={`/ui/${uid}/totp`}>{T.passkeySwitchTotp}</a>}
					<a href={`/ui/${uid}`}>{T.cancel}</a>
				</Space>
			</div>
		</div>
	);
}
