import { useCallback, useEffect, useState } from 'react';
import {
	Alert,
	Button,
	Card,
	Checkbox,
	Descriptions,
	Flex,
	Input,
	InputNumber,
	Popconfirm,
	Progress,
	Select,
	Space,
	Tag,
	Typography
} from 'antd';
import {
	DeleteOutlined,
	PauseCircleOutlined,
	PlayCircleOutlined,
	ReloadOutlined,
	SaveOutlined
} from '@ant-design/icons';

import { useFeedback } from '../../frame/feedback.js';
import { request } from '../../frame/request.js';

type ConnectorType = 'cognito' | 'oidc_password' | 'webhook';

interface LazyProfileView {
	type: ConnectorType;
	enabled: boolean;
	timeoutMs: number;
	hasSecret: boolean;
	targetCutoverAt?: string;
	cognito?: {
		region: string;
		userPoolId: string;
		clientId: string;
	};
	oidcPassword?: {
		tokenEndpoint: string;
		clientId: string;
		grantType: 'password' | 'http://auth0.com/oauth/grant-type/password-realm';
		realm?: string;
		audience?: string;
		scope?: string;
	};
	webhook?: {
		url: string;
	};
	lastHealth?: {
		category: string;
		at: string;
	};
	createdAt: string;
	updatedAt: string;
}

interface LazyStatusView {
	profile: LazyProfileView | null;
	progress: {
		pending: number;
		migrated: number;
	};
	mailConfigured: boolean;
	passwordLogin: boolean;
}

interface FinalizeReportView {
	cleared: number;
	outreach: {
		requested: boolean;
		sent: number;
		skipped: number;
		failed: number;
		capped: boolean;
	};
}

export function LazyPasswordPanel({ bucketId }: { bucketId: string }) {
	const feedback = useFeedback();
	const [status, setStatus] = useState<LazyStatusView | null>(null);
	const [loading, setLoading] = useState(false);
	const [saving, setSaving] = useState(false);
	const [toggling, setToggling] = useState(false);
	const [finalizing, setFinalizing] = useState(false);
	const [lastReport, setLastReport] = useState<FinalizeReportView | null>(null);

	// Connector form state
	const [type, setType] = useState<ConnectorType>('webhook');
	const [enabled, setEnabled] = useState(true);
	const [timeoutMs, setTimeoutMs] = useState(5000);
	const [connectorSecret, setConnectorSecret] = useState('');
	const [cognitoRegion, setCognitoRegion] = useState('');
	const [cognitoUserPoolId, setCognitoUserPoolId] = useState('');
	const [cognitoClientId, setCognitoClientId] = useState('');
	const [oidcTokenEndpoint, setOidcTokenEndpoint] = useState('');
	const [oidcClientId, setOidcClientId] = useState('');
	const [oidcRealm, setOidcRealm] = useState('');
	const [oidcAudience, setOidcAudience] = useState('');
	const [oidcScope, setOidcScope] = useState('openid');
	const [webhookUrl, setWebhookUrl] = useState('');

	// Finalize form state
	const [sendResetEmails, setSendResetEmails] = useState(false);
	const [maxEmails, setMaxEmails] = useState(200);

	const hydrate = useCallback((next: LazyStatusView) => {
		setStatus(next);
		if (!next.profile) return;
		const p = next.profile;
		setType(p.type);
		setEnabled(p.enabled);
		setTimeoutMs(p.timeoutMs);
		setConnectorSecret('');
		if (p.cognito) {
			setCognitoRegion(p.cognito.region);
			setCognitoUserPoolId(p.cognito.userPoolId);
			setCognitoClientId(p.cognito.clientId);
		}
		if (p.oidcPassword) {
			setOidcTokenEndpoint(p.oidcPassword.tokenEndpoint);
			setOidcClientId(p.oidcPassword.clientId);
			setOidcRealm(p.oidcPassword.realm ?? '');
			setOidcAudience(p.oidcPassword.audience ?? '');
			setOidcScope(p.oidcPassword.scope ?? 'openid');
		}
		if (p.webhook) {
			setWebhookUrl(p.webhook.url);
		}
	}, []);

	const loadStatus = useCallback(async () => {
		setLoading(true);
		const res = await request<LazyStatusView>(
			'GET',
			`/admin/api/projects/${encodeURIComponent(bucketId)}/migrations/lazy-password`
		);
		setLoading(false);
		if (!res.ok) {
			feedback.failed(res);
			return;
		}
		hydrate(res.data);
	}, [bucketId, feedback, hydrate]);

	useEffect(() => {
		let live = true;
		void request<LazyStatusView>(
			'GET',
			`/admin/api/projects/${encodeURIComponent(bucketId)}/migrations/lazy-password`
		).then((res) => {
			if (!live) return;
			if (res.ok) hydrate(res.data);
		});
		return () => {
			live = false;
		};
	}, [bucketId, hydrate]);

	const handleSave = async () => {
		const payload: Record<string, unknown> = {
			type,
			enabled,
			timeoutMs
		};
		if (connectorSecret.trim() !== '') {
			payload.connectorSecret = connectorSecret.trim();
		}
		if (type === 'cognito') {
			payload.cognito = {
				region: cognitoRegion.trim(),
				userPoolId: cognitoUserPoolId.trim(),
				clientId: cognitoClientId.trim()
			};
		} else if (type === 'oidc_password') {
			payload.oidcPassword = {
				tokenEndpoint: oidcTokenEndpoint.trim(),
				clientId: oidcClientId.trim(),
				...(oidcRealm.trim() !== '' ? { realm: oidcRealm.trim() } : {}),
				...(oidcAudience.trim() !== ''
					? { audience: oidcAudience.trim() }
					: {}),
				...(oidcScope.trim() !== '' ? { scope: oidcScope.trim() } : {})
			};
		} else {
			payload.webhook = { url: webhookUrl.trim() };
		}

		setSaving(true);
		const res = await request<LazyStatusView>(
			'PUT',
			`/admin/api/projects/${encodeURIComponent(bucketId)}/migrations/lazy-password`,
			payload
		);
		setSaving(false);
		if (!res.ok) {
			feedback.failed(res);
			return;
		}
		hydrate(res.data);
		feedback.done('Lazy password connector saved.');
	};

	const handleToggle = async (nextEnabled: boolean) => {
		setToggling(true);
		const res = await request<LazyStatusView>(
			'PATCH',
			`/admin/api/projects/${encodeURIComponent(bucketId)}/migrations/lazy-password/state`,
			{ enabled: nextEnabled }
		);
		setToggling(false);
		if (!res.ok) {
			feedback.failed(res);
			return;
		}
		hydrate(res.data);
		feedback.done(nextEnabled ? 'Connector resumed.' : 'Connector paused.');
	};

	const handleDelete = async () => {
		const res = await request<null>(
			'DELETE',
			`/admin/api/projects/${encodeURIComponent(bucketId)}/migrations/lazy-password`
		);
		if (!res.ok) {
			feedback.failed(res);
			return;
		}
		setConnectorSecret('');
		feedback.done('Connector removed. Pending user markers were kept.');
		void loadStatus();
	};

	const handleFinalize = async () => {
		setFinalizing(true);
		const res = await request<{ report: FinalizeReportView }>(
			'POST',
			`/admin/api/projects/${encodeURIComponent(bucketId)}/migrations/lazy-password/finalize`,
			{
				sendResetEmails,
				...(sendResetEmails ? { maxEmails } : {})
			}
		);
		setFinalizing(false);
		if (!res.ok) {
			feedback.failed(res);
			return;
		}
		setLastReport(res.data.report);
		setSendResetEmails(false);
		feedback.done('Lazy password migration finalized.');
		void loadStatus();
	};

	const pending = status?.progress.pending ?? 0;
	const migrated = status?.progress.migrated ?? 0;
	const total = pending + migrated;
	const percent = total > 0 ? Math.round((migrated / total) * 100) : 0;
	const canOutreach =
		Boolean(status?.mailConfigured) && Boolean(status?.passwordLogin);
	const profile = status?.profile ?? null;

	return (
		<Card
			title="Lazy password migration (pre-seeded)"
			extra={
				<Button
					size="small"
					icon={<ReloadOutlined />}
					loading={loading}
					onClick={() => void loadStatus()}
				>
					Refresh
				</Button>
			}
		>
			<Flex
				vertical
				gap={16}
			>
				<Descriptions
					bordered
					size="small"
					column={3}
				>
					<Descriptions.Item label="Connector">
						{profile ? (
							<Space size={4}>
								<Tag>{profile.type}</Tag>
								<Tag color={profile.enabled ? 'green' : 'gold'}>
									{profile.enabled ? 'enabled' : 'paused'}
								</Tag>
								<Tag color={profile.hasSecret ? 'blue' : 'default'}>
									{profile.hasSecret ? 'secret saved' : 'no secret'}
								</Tag>
							</Space>
						) : (
							<Tag>not configured</Tag>
						)}
					</Descriptions.Item>
					<Descriptions.Item label="Pending">{pending}</Descriptions.Item>
					<Descriptions.Item label="Migrated">{migrated}</Descriptions.Item>
				</Descriptions>

				{total > 0 && (
					<Progress
						percent={percent}
						status={pending === 0 ? 'success' : 'active'}
					/>
				)}

				{profile?.lastHealth && profile.lastHealth.category !== 'ok' && (
					<Alert
						type="warning"
						showIcon
						title={`Recent connector issue: ${profile.lastHealth.category}`}
						description={`Last observed at ${profile.lastHealth.at}`}
					/>
				)}

				{lastReport && (
					<Alert
						type="success"
						showIcon
						title={`Finalized: cleared ${String(lastReport.cleared)} pending marker(s)`}
						description={
							lastReport.outreach.requested
								? `Outreach: ${String(lastReport.outreach.sent)} sent, ${String(lastReport.outreach.skipped)} skipped, ${String(lastReport.outreach.failed)} failed${lastReport.outreach.capped ? ' (batch limit reached)' : ''}.`
								: 'No reset emails were requested.'
						}
					/>
				)}

				<form
					autoComplete="off"
					onSubmit={(e) => {
						e.preventDefault();
						void handleSave();
					}}
				>
					<Flex
						vertical
						gap={16}
					>
						<Flex
							wrap="wrap"
							gap={12}
							align="end"
						>
							<Space
								orientation="vertical"
								size={4}
							>
								<Typography.Text>Connector type</Typography.Text>
								<Select
									style={{ width: 220 }}
									value={type}
									onChange={setType}
									options={[
										{ value: 'cognito', label: 'AWS Cognito' },
										{ value: 'oidc_password', label: 'Auth0 / OIDC endpoint' },
										{ value: 'webhook', label: 'Signed HTTPS webhook' }
									]}
								/>
							</Space>
							<Space
								orientation="vertical"
								size={4}
							>
								<Typography.Text>Timeout (ms)</Typography.Text>
								<InputNumber
									min={1000}
									max={15000}
									value={timeoutMs}
									onChange={(v) => setTimeoutMs(v ?? 5000)}
								/>
							</Space>
							<Checkbox
								checked={enabled}
								onChange={(e) => setEnabled(e.target.checked)}
							>
								Enabled
							</Checkbox>
						</Flex>

						{type === 'cognito' && (
							<Flex
								wrap="wrap"
								gap={12}
							>
								<Input
									name="lazy-cognito-region"
									autoComplete="off"
									data-1p-ignore="true"
									data-bwignore="true"
									data-lpignore="true"
									style={{ width: 180 }}
									placeholder="Region (eu-west-1)"
									value={cognitoRegion}
									onChange={(e) => setCognitoRegion(e.target.value)}
								/>
								<Input
									name="lazy-cognito-pool-id"
									autoComplete="off"
									data-1p-ignore="true"
									data-bwignore="true"
									data-lpignore="true"
									style={{ width: 240 }}
									placeholder="User Pool ID"
									value={cognitoUserPoolId}
									onChange={(e) => setCognitoUserPoolId(e.target.value)}
								/>
								<Input
									name="lazy-cognito-client-id"
									autoComplete="off"
									data-1p-ignore="true"
									data-bwignore="true"
									data-lpignore="true"
									style={{ width: 240 }}
									placeholder="App Client ID"
									value={cognitoClientId}
									onChange={(e) => setCognitoClientId(e.target.value)}
								/>
							</Flex>
						)}

						{type === 'oidc_password' && (
							<Flex
								wrap="wrap"
								gap={12}
							>
								<Input
									type="url"
									name="lazy-oidc-token-endpoint"
									autoComplete="off"
									data-1p-ignore="true"
									data-bwignore="true"
									data-lpignore="true"
									style={{ width: 320 }}
									placeholder="https://tenant.example.com/oauth/token"
									value={oidcTokenEndpoint}
									onChange={(e) => setOidcTokenEndpoint(e.target.value)}
								/>
								<Input
									name="lazy-oidc-client-id"
									autoComplete="off"
									data-1p-ignore="true"
									data-bwignore="true"
									data-lpignore="true"
									style={{ width: 200 }}
									placeholder="Client ID"
									value={oidcClientId}
									onChange={(e) => setOidcClientId(e.target.value)}
								/>
								<Input
									name="lazy-oidc-realm"
									autoComplete="off"
									data-1p-ignore="true"
									data-bwignore="true"
									data-lpignore="true"
									style={{ width: 220 }}
									placeholder="Realm / connection (optional)"
									value={oidcRealm}
									onChange={(e) => setOidcRealm(e.target.value)}
								/>
								<Input
									name="lazy-oidc-audience"
									autoComplete="off"
									data-1p-ignore="true"
									data-bwignore="true"
									data-lpignore="true"
									style={{ width: 220 }}
									placeholder="Audience (optional)"
									value={oidcAudience}
									onChange={(e) => setOidcAudience(e.target.value)}
								/>
								<Input
									name="lazy-oidc-scope"
									autoComplete="off"
									data-1p-ignore="true"
									data-bwignore="true"
									data-lpignore="true"
									style={{ width: 180 }}
									placeholder="Scope (openid)"
									value={oidcScope}
									onChange={(e) => setOidcScope(e.target.value)}
								/>
							</Flex>
						)}

						{type === 'webhook' && (
							<Input
								type="url"
								name="lazy-webhook-url"
								autoComplete="off"
								data-1p-ignore="true"
								data-bwignore="true"
								data-lpignore="true"
								style={{ maxWidth: 480 }}
								placeholder="https://legacy.example.com/verify"
								value={webhookUrl}
								onChange={(e) => setWebhookUrl(e.target.value)}
							/>
						)}

						<Input.Password
							name="lazy-connector-secret"
							autoComplete="new-password"
							data-1p-ignore="true"
							data-bwignore="true"
							data-lpignore="true"
							style={{ maxWidth: 480 }}
							placeholder={
								profile?.hasSecret && profile.type === type
									? 'Leave blank to keep existing sealed secret'
									: 'Connector secret (sealed at rest, write-only)'
							}
							value={connectorSecret}
							onChange={(e) => setConnectorSecret(e.target.value)}
						/>

						<Space wrap>
							<Button
								type="primary"
								icon={<SaveOutlined />}
								loading={saving}
								onClick={() => void handleSave()}
							>
								Save connector
							</Button>
							{profile && (
								<Button
									icon={
										profile.enabled ? (
											<PauseCircleOutlined />
										) : (
											<PlayCircleOutlined />
										)
									}
									loading={toggling}
									onClick={() => void handleToggle(!profile.enabled)}
								>
									{profile.enabled ? 'Pause' : 'Resume'}
								</Button>
							)}
							{profile && (
								<Popconfirm
									title="Remove this connector?"
									description="Pending user markers stay intact so you can configure another connector later."
									onConfirm={() => void handleDelete()}
								>
									<Button
										danger
										icon={<DeleteOutlined />}
									>
										Remove connector
									</Button>
								</Popconfirm>
							)}
						</Space>
					</Flex>
				</form>

				{(profile || pending > 0) && (
					<Card
						size="small"
						type="inner"
						title="Finalize & decommission"
					>
						<Flex
							vertical
							gap={12}
						>
							<Space wrap>
								<Checkbox
									checked={sendResetEmails}
									disabled={!canOutreach}
									onChange={(e) => setSendResetEmails(e.target.checked)}
								>
									Send password-setup emails to remaining active pending users
								</Checkbox>
								{sendResetEmails && (
									<InputNumber
										min={1}
										max={500}
										value={maxEmails}
										onChange={(v) => setMaxEmails(v ?? 200)}
									/>
								)}
							</Space>
							{!canOutreach && (
								<Typography.Text type="secondary">
									{!status?.mailConfigured
										? 'Configure SMTP/mail delivery to enable outreach emails.'
										: 'Enable password sign-in on this project to send reset emails.'}
								</Typography.Text>
							)}
							<div>
								<Popconfirm
									title="Finalize lazy password migration?"
									description="This removes the legacy connector and its secret and clears all remaining pending markers."
									onConfirm={() => void handleFinalize()}
								>
									<Button
										danger
										type="primary"
										loading={finalizing}
									>
										Finalize & remove connector
									</Button>
								</Popconfirm>
							</div>
						</Flex>
					</Card>
				)}
			</Flex>
		</Card>
	);
}
