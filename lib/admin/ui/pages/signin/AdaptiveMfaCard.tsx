import { useState } from 'react';
import {
	Alert,
	Button,
	Card,
	Checkbox,
	Flex,
	Radio,
	Select,
	Space,
	Typography
} from 'antd';
import type {
	AdaptiveMfaFallback,
	AdaptiveMfaMode,
	AdaptiveMfaPolicy
} from '../../../../adapters/types.js';
import { useSignInSave } from './useSignInSave.js';

const DEFAULT_POLICY: AdaptiveMfaPolicy = {
	mode: 'off',
	fallback: 'email_otp',
	signals: {}
};

const MODES: { value: AdaptiveMfaMode; label: string; effect: string }[] = [
	{
		value: 'off',
		label: 'Off (default)',
		effect: 'No adaptive risk checks run for this project.'
	},
	{
		value: 'count',
		label: 'Count only',
		effect:
			'Observation mode: records how many sign-ins would be challenged without prompting anyone.'
	},
	{
		value: 'step_up',
		label: 'Step up',
		effect:
			'Asks for extra verification (passkey, authenticator app, or fallback below) when any selected signal matches. Federated sign-ins and full passkeys are never challenged.'
	}
];

function samePolicy(a: AdaptiveMfaPolicy, b: AdaptiveMfaPolicy): boolean {
	return JSON.stringify(a) === JSON.stringify(b);
}

export function AdaptiveMfaCard({
	bucketId,
	bucketName,
	initial,
	editable
}: {
	bucketId: string;
	bucketName: string;
	initial?: AdaptiveMfaPolicy;
	editable: boolean;
}) {
	const send = useSignInSave(bucketId, bucketName);
	const saved = initial ?? DEFAULT_POLICY;
	const [draft, setDraft] = useState<AdaptiveMfaPolicy>(saved);
	const [countryRule, setCountryRule] = useState<'none' | 'only' | 'not'>(
		saved.signals.countries?.rule ?? 'none'
	);
	const [countryCodes, setCountryCodes] = useState<string[]>(
		saved.signals.countries?.codes ?? []
	);
	const [saving, setSaving] = useState(false);
	const [refusal, setRefusal] = useState<string | null>(null);

	const effective: AdaptiveMfaPolicy = {
		mode: draft.mode,
		fallback: draft.fallback,
		signals: {
			...(draft.signals.tor ? { tor: true } : {}),
			...(draft.signals.vpn ? { vpn: true } : {}),
			...(draft.signals.hosting ? { hosting: true } : {}),
			...(draft.signals.newCountry ? { newCountry: true } : {}),
			...(draft.signals.newDevice ? { newDevice: true } : {}),
			...(countryRule !== 'none' && countryCodes.length > 0
				? {
						countries: {
							rule: countryRule,
							codes: countryCodes.map((c) => c.trim().toUpperCase())
						}
					}
				: {})
		}
	};

	const changed = !samePolicy(effective, saved);

	function toggleSignal(
		key: 'tor' | 'vpn' | 'hosting' | 'newCountry' | 'newDevice',
		checked: boolean
	) {
		setDraft({
			...draft,
			signals: {
				...draft.signals,
				[key]: checked
			}
		});
	}

	async function save() {
		setSaving(true);
		setRefusal(null);
		try {
			const outcome = await send({ adaptiveMfa: effective });
			if (outcome.kind === 'refused') setRefusal(outcome.message);
		} finally {
			setSaving(false);
		}
	}

	return (
		<Card title="Adaptive MFA (risk-based step-up)">
			<Flex
				vertical
				gap={16}
			>
				<Typography.Text type="secondary">
					Challenges password sign-ins and weak existing SSO sessions using
					explicit, factual signals — never an opaque risk score. Reuses the
					exempt networks configured above. Fails open if FoxTrust feeds are
					unavailable or stale.
				</Typography.Text>

				<Radio.Group
					value={draft.mode}
					disabled={!editable}
					onChange={(e) =>
						setDraft({ ...draft, mode: e.target.value as AdaptiveMfaMode })
					}
				>
					<Space orientation="vertical">
						{MODES.map((m) => (
							<Radio
								key={m.value}
								value={m.value}
							>
								<Typography.Text strong>{m.label}</Typography.Text>
								<br />
								<Typography.Text type="secondary">{m.effect}</Typography.Text>
							</Radio>
						))}
					</Space>
				</Radio.Group>

				<Flex
					vertical
					gap={8}
				>
					<Typography.Text strong>Signals</Typography.Text>
					<Checkbox
						checked={draft.signals.tor === true}
						disabled={!editable}
						onChange={(e) => toggleSignal('tor', e.target.checked)}
					>
						Tor network
					</Checkbox>
					<Checkbox
						checked={draft.signals.vpn === true}
						disabled={!editable}
						onChange={(e) => toggleSignal('vpn', e.target.checked)}
					>
						Commercial VPN
					</Checkbox>
					<Checkbox
						checked={draft.signals.hosting === true}
						disabled={!editable}
						onChange={(e) => toggleSignal('hosting', e.target.checked)}
					>
						Hosting or cloud networks
					</Checkbox>
					<Checkbox
						checked={draft.signals.newCountry === true}
						disabled={!editable}
						onChange={(e) => toggleSignal('newCountry', e.target.checked)}
					>
						New country (compared against last 90 days)
					</Checkbox>
					<Checkbox
						checked={draft.signals.newDevice === true}
						disabled={!editable}
						onChange={(e) => toggleSignal('newDevice', e.target.checked)}
					>
						New browser or device (compared against last 90 days)
					</Checkbox>
					<Flex
						gap={8}
						wrap
						align="center"
						style={{ marginTop: 4 }}
					>
						<Typography.Text>Country rule:</Typography.Text>
						<Select<'none' | 'only' | 'not'>
							disabled={!editable}
							style={{ width: 160 }}
							value={countryRule}
							options={[
								{ value: 'none', label: 'Off' },
								{ value: 'only', label: 'Step up outside' },
								{ value: 'not', label: 'Step up inside' }
							]}
							onChange={(value) => setCountryRule(value)}
						/>
						{countryRule !== 'none' && (
							<Select
								mode="tags"
								disabled={!editable}
								style={{ minWidth: 220 }}
								placeholder="ISO-2 codes, e.g. US, DE"
								value={countryCodes}
								onChange={(vals) =>
									setCountryCodes(vals.map((v) => v.toUpperCase()))
								}
							/>
						)}
					</Flex>
				</Flex>

				<Flex
					vertical
					gap={8}
				>
					<Typography.Text strong>
						Fallback for password-only users
					</Typography.Text>
					<Radio.Group
						value={draft.fallback}
						disabled={!editable}
						onChange={(e) =>
							setDraft({
								...draft,
								fallback: e.target.value as AdaptiveMfaFallback
							})
						}
					>
						<Space orientation="vertical">
							<Radio value="email_otp">
								Email OTP (single-use 6-digit code; requires mail delivery and
								verified email)
							</Radio>
							<Radio value="totp_enroll">Require authenticator app setup</Radio>
						</Space>
					</Radio.Group>
				</Flex>

				{refusal && (
					<Alert
						type="error"
						showIcon
						title={refusal}
					/>
				)}
				{editable && (
					<Flex
						gap={8}
						justify="flex-end"
					>
						<Button
							disabled={!changed || saving}
							onClick={() => {
								setDraft(saved);
								setCountryRule(saved.signals.countries?.rule ?? 'none');
								setCountryCodes(saved.signals.countries?.codes ?? []);
								setRefusal(null);
							}}
						>
							Discard
						</Button>
						<Button
							type="primary"
							disabled={!changed}
							loading={saving}
							onClick={() => void save()}
						>
							Save
						</Button>
					</Flex>
				)}
			</Flex>
		</Card>
	);
}
