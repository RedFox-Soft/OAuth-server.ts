import { Alert, Button, Form, Input, Space, Typography } from 'antd';
import type { AdaptiveSignal } from '../adaptive_mfa/types.js';
import { useLanguage } from '../i18n/context.js';
import { text } from '../i18n/message.js';
import { SIGN_IN_TEXTS } from '../i18n/texts/signIn/index.js';
import { LanguageSwitch, type SwitcherProps } from './languageSwitch.js';
import { SignInMasthead, type SignInFace } from './signInMasthead.js';

export interface EmailOtpPageProps {
	uid: string;
	face: SignInFace;
	maskedEmail: string;
	signals: AdaptiveSignal[];
	resendCooldownSeconds?: number;
	canResend?: boolean;
	errorMessage?: string;
	notice?: string;
	logoSrc?: string;
	switcher?: SwitcherProps;
}

export function EmailOtpPage({
	uid,
	face,
	maskedEmail,
	signals,
	resendCooldownSeconds = 0,
	canResend = true,
	errorMessage,
	notice,
	logoSrc = '/public/logo.svg',
	switcher
}: EmailOtpPageProps) {
	const language = useLanguage();
	const T = SIGN_IN_TEXTS[language].adaptive;
	const action = `/ui/${uid}/email-otp`;
	const resendAction = `/ui/${uid}/email-otp/resend`;

	return (
		<div className="login-page">
			<div className="login-card">
				{switcher && <LanguageSwitch {...switcher} />}
				<SignInMasthead
					face={face}
					logoSrc={logoSrc}
					heading={T.emailOtpHeading}
				/>
				<Typography.Paragraph>
					{text(T.emailOtpIntro, { email: maskedEmail })}
				</Typography.Paragraph>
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
				{errorMessage && (
					<Alert
						type="error"
						showIcon
						title={errorMessage}
						style={{ marginBottom: 16 }}
					/>
				)}
				{notice && !errorMessage && (
					<Alert
						type="info"
						showIcon
						title={notice}
						style={{ marginBottom: 16 }}
					/>
				)}
				<form
					method="post"
					action={action}
				>
					<Form.Item label={T.codeLabel}>
						<Input
							name="code"
							inputMode="numeric"
							autoComplete="one-time-code"
							maxLength={6}
							pattern="[0-9]{6}"
							required
							autoFocus
						/>
					</Form.Item>
					<Button
						type="primary"
						htmlType="submit"
						block
					>
						{T.verify}
					</Button>
				</form>
				<Space
					orientation="vertical"
					style={{ width: '100%', marginTop: 12 }}
					align="center"
				>
					{canResend && (
						<form
							method="post"
							action={resendAction}
						>
							<Button
								type="link"
								htmlType="submit"
								disabled={resendCooldownSeconds > 0}
							>
								{resendCooldownSeconds > 0
									? text(T.resendCooldown, {
											seconds: String(resendCooldownSeconds)
										})
									: T.resend}
							</Button>
						</form>
					)}
					<a href={`/ui/${uid}`}>{T.cancel}</a>
				</Space>
			</div>
		</div>
	);
}
