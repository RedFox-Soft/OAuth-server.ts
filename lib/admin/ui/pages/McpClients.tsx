import { useCallback, useEffect, useState } from 'react';
import {
	Alert,
	Button,
	Card,
	Checkbox,
	Flex,
	Form,
	Input,
	Modal,
	Select,
	Space,
	Switch,
	Table,
	Tag,
	Typography
} from 'antd';
import {
	CheckCircleOutlined,
	PlusOutlined,
	ReloadOutlined
} from '@ant-design/icons';
import { MCP_PERMIT_PRESETS } from '../../../consts/mcp_agent_presets.js';
import { PageHeader } from '../frame/PageHeader.js';
import { request } from '../frame/request.js';
import { useFeedback } from '../frame/feedback.js';
import { useConfirm } from '../frame/confirm.js';
import { RowActions } from '../frame/RowActions.js';
import { Link } from '../frame/router.js';
import { EmptyState, LoadFailed } from '../frame/states.js';
import { McpConnectCard, type McpConnectView } from './McpConnectCard.js';

/*
 * Agent access & Connect an agent (specs/039, specs/146).
 *
 * Every signed-in administrator can reach this screen to copy the canonical MCP endpoint and
 * host setup snippets (`GET /admin/api/mcp/connect`). Only super administrators see and call
 * the instance-wide readiness controls, permitted client allowlist, pre-submit inspection, and
 * recent blocked-attempt diagnostics.
 *
 * The loopback-risk acknowledgement text is never written here: it comes verbatim from the
 * server (`POST /admin/api/mcp/clients/inspect` and the `409` fallback on `POST /admin/api/mcp/clients`),
 * so what the super administrator accepts and what the route enforces are always the same string.
 */

interface PermissionView {
	_id: string;
	kind: 'identifier' | 'host';
	requireKeyProof: boolean;
	loopbackAcknowledged: boolean;
	acknowledgedBy?: string;
	createdAt: string;
}

interface InspectView {
	kind: 'identifier' | 'host';
	value: string;
	alreadyPermitted: boolean;
	loopbackOnly: boolean;
	acknowledgementText: string | null;
	clientName: string | null;
	redirectUrisCount: number | null;
}

interface BlockedAttemptView {
	id: string;
	reason: string;
	summary: string;
	remedy: string;
	clientId: string | null;
	permittable: boolean;
	alreadyPermitted: boolean;
	canPermit: boolean;
	count: number;
	firstSeenAt: string;
	lastSeenAt: string;
}

interface SettingsState {
	values: Record<string, unknown>;
	pendingRestartKeys: string[];
	notInForceKeys: string[];
}

interface FormValues {
	kind: 'identifier' | 'host';
	value: string;
	requireKeyProof: boolean;
}

type CapabilityStatus = 'on' | 'off' | 'pending_restart' | 'not_in_force';

const KIND_OPTIONS = [
	{ label: 'One client (a document URL)', value: 'identifier' },
	{ label: 'Every client a host publishes', value: 'host' }
];

const DEFAULT_VALUES: FormValues = {
	kind: 'identifier',
	value: '',
	requireKeyProof: false
};

function capabilityStatus(
	settings: SettingsState | null,
	key: string
): CapabilityStatus {
	if (!settings || settings.values[key] !== true) return 'off';
	if (settings.pendingRestartKeys.includes(key)) return 'pending_restart';
	if (settings.notInForceKeys.includes(key)) return 'not_in_force';
	return 'on';
}

function statusTag(status: CapabilityStatus) {
	switch (status) {
		case 'on':
			return <Tag color="green">On</Tag>;
		case 'off':
			return <Tag>Off</Tag>;
		case 'pending_restart':
			return <Tag color="orange">Restart needed</Tag>;
		case 'not_in_force':
			return <Tag color="orange">Not in force</Tag>;
	}
}

function formatWhen(iso: string): string {
	return new Date(iso).toLocaleString(undefined, {
		day: 'numeric',
		month: 'short',
		hour: '2-digit',
		minute: '2-digit'
	});
}

export function McpClients({ superAdmin = true }: { superAdmin?: boolean }) {
	const base = '/admin/api/mcp/clients';
	const feedback = useFeedback();
	const confirm = useConfirm();

	const [connect, setConnect] = useState<McpConnectView | null>(null);
	const [connectLoading, setConnectLoading] = useState(true);
	const [connectFailed, setConnectFailed] = useState<string | null>(null);

	const [rows, setRows] = useState<PermissionView[]>([]);
	const [loading, setLoading] = useState(superAdmin);
	const [failed, setFailed] = useState<string | null>(null);
	const [settings, setSettings] = useState<SettingsState | null>(null);
	const [enabling, setEnabling] = useState<'both' | 'mcp' | 'cimd' | null>(
		null
	);

	const [blocked, setBlocked] = useState<BlockedAttemptView[]>([]);
	const [blockedLoading, setBlockedLoading] = useState(superAdmin);
	const [blockedFailed, setBlockedFailed] = useState<string | null>(null);

	const [open, setOpen] = useState(false);
	const [saving, setSaving] = useState(false);
	const [inspecting, setInspecting] = useState(false);
	const [inspected, setInspected] = useState<InspectView | null>(null);
	const [inspectError, setInspectError] = useState<string | null>(null);
	const [ackChecked, setAckChecked] = useState(false);
	const [fallbackAck, setFallbackAck] = useState<string | null>(null);
	const [form] = Form.useForm<FormValues>();

	const fetchConnect = useCallback(async () => {
		try {
			const result = await request<McpConnectView>(
				'GET',
				'/admin/api/mcp/connect'
			);
			if (!result.ok) {
				setConnectFailed(result.error.message);
				return;
			}
			setConnectFailed(null);
			setConnect(result.data);
		} finally {
			setConnectLoading(false);
		}
	}, []);

	const fetchSettings = useCallback(async () => {
		if (!superAdmin) return;
		const result = await request<SettingsState>('GET', '/admin/api/settings');
		if (!result.ok) return;
		setSettings(result.data);
	}, [superAdmin]);

	const fetchBlocked = useCallback(async () => {
		if (!superAdmin) return;
		try {
			const result = await request<{ attempts: BlockedAttemptView[] }>(
				'GET',
				'/admin/api/mcp/blocked-attempts'
			);
			if (!result.ok) {
				setBlockedFailed(result.error.message);
				return;
			}
			setBlockedFailed(null);
			setBlocked(result.data.attempts);
		} finally {
			setBlockedLoading(false);
		}
	}, [superAdmin]);

	const fetchPermissions = useCallback(async () => {
		if (!superAdmin) return;
		try {
			const result = await request<PermissionView[]>('GET', base);
			if (!result.ok) {
				setFailed(result.error.message);
				return;
			}
			setFailed(null);
			setRows(result.data);
			await fetchSettings();
		} finally {
			setLoading(false);
		}
	}, [superAdmin, fetchSettings]);

	const reloadAll = useCallback(async () => {
		setConnectLoading(true);
		if (superAdmin) {
			setLoading(true);
			setBlockedLoading(true);
		}
		await Promise.all([fetchConnect(), fetchPermissions(), fetchBlocked()]);
	}, [superAdmin, fetchConnect, fetchPermissions, fetchBlocked]);

	useEffect(() => {
		void Promise.all([fetchConnect(), fetchPermissions(), fetchBlocked()]);
	}, [fetchConnect, fetchPermissions, fetchBlocked]);

	async function enableSettings(mode: 'both' | 'mcp' | 'cimd') {
		setEnabling(mode);
		try {
			const body: Record<string, boolean> =
				mode === 'both'
					? {
							'mcp.enabled': true,
							'clientIdMetadataDocument.enabled': true
						}
					: mode === 'mcp'
						? { 'mcp.enabled': true }
						: { 'clientIdMetadataDocument.enabled': true };
			const result = await request<SettingsState>(
				'PUT',
				'/admin/api/settings',
				body
			);
			if (!result.ok) {
				feedback.failed(result);
				return;
			}
			setSettings(result.data);
			feedback.done(
				mode === 'both'
					? 'Administrative MCP and URL client documents enabled.'
					: mode === 'mcp'
						? 'Administrative MCP enabled.'
						: 'URL client identity documents enabled.'
			);
			await Promise.all([fetchConnect(), fetchBlocked()]);
		} finally {
			setEnabling(null);
		}
	}

	const runInspect = useCallback(
		async (
			kind: 'identifier' | 'host',
			rawValue: string
		): Promise<InspectView | null> => {
			const value = rawValue.trim();
			if (!value) return null;
			setInspecting(true);
			setInspectError(null);
			setFallbackAck(null);
			try {
				const result = await request<InspectView>('POST', `${base}/inspect`, {
					kind,
					value
				});
				if (!result.ok) {
					setInspected(null);
					setInspectError(result.error.message);
					return null;
				}
				setInspected(result.data);
				setAckChecked(false);
				return result.data;
			} finally {
				setInspecting(false);
			}
		},
		[]
	);

	function resetModalState() {
		setInspected(null);
		setInspectError(null);
		setAckChecked(false);
		setFallbackAck(null);
	}

	function openModal(prefill?: { kind: 'identifier' | 'host'; value: string }) {
		resetModalState();
		form.resetFields();
		const nextValues: FormValues = prefill
			? {
					kind: prefill.kind,
					value: prefill.value,
					requireKeyProof: false
				}
			: DEFAULT_VALUES;
		form.setFieldsValue(nextValues);
		setOpen(true);
		if (prefill) {
			void runInspect(prefill.kind, prefill.value);
		}
	}

	async function submit() {
		const values = await form.validateFields().catch(() => null);
		if (!values) return;
		const trimmed = values.value.trim();

		// If the operator has not inspected this exact value yet, inspect first so loopback risk is shown cleanly.
		let currentInspect =
			inspected && inspected.kind === values.kind && inspected.value === trimmed
				? inspected
				: null;
		if (!currentInspect && !fallbackAck) {
			currentInspect = await runInspect(values.kind, trimmed);
			if (!currentInspect) return;
			if (currentInspect.alreadyPermitted || currentInspect.loopbackOnly) {
				return;
			}
		}

		if (currentInspect?.alreadyPermitted) return;
		const needsAck =
			currentInspect?.loopbackOnly === true || fallbackAck !== null;
		if (needsAck && !ackChecked) return;

		setSaving(true);
		try {
			const result = await request<PermissionView>('POST', base, {
				kind: values.kind,
				value: trimmed,
				requireKeyProof: values.requireKeyProof,
				...(needsAck ? { acknowledgeLoopbackRisk: true } : {})
			});

			if (!result.ok) {
				if (result.status === 409 && result.error.acknowledgementRequired) {
					setFallbackAck(result.error.message);
					setAckChecked(false);
					return;
				}
				feedback.failed(result, form);
				return;
			}

			feedback.done(`Agent identity ${trimmed} permitted.`);
			setOpen(false);
			await reloadAll();
		} finally {
			setSaving(false);
		}
	}

	async function setKeyProof(entry: PermissionView, requireKeyProof: boolean) {
		const yes = await confirm('agentAccess.keyProof', {
			target: entry._id,
			consequences: requireKeyProof
				? [
						'An agent using this identity must authenticate with a key published in its client document; one that cannot is refused on its next call.'
					]
				: [
						'This identity is accepted without proof of a published key, so a client that redirects to a local address can be impersonated.'
					]
		});
		if (!yes) return;
		const result = await request(
			'PATCH',
			`${base}/${encodeURIComponent(entry._id)}`,
			{ requireKeyProof }
		);
		if (!result.ok) {
			feedback.failed(result);
			return;
		}
		feedback.done(
			requireKeyProof
				? `Key proof now required for ${entry._id}.`
				: `Key proof no longer required for ${entry._id}.`
		);
		await reloadAll();
	}

	async function withdraw(entry: PermissionView) {
		const yes = await confirm('agentAccess.withdraw', {
			target: entry._id,
			consequences: [
				'Any agent using this identity is refused on its next call — it does not wait for a token to expire.'
			]
		});
		if (!yes) return;
		const result = await request(
			'DELETE',
			`${base}/${encodeURIComponent(entry._id)}`
		);
		if (!result.ok) {
			feedback.failed(result);
			return;
		}
		feedback.done(`Agent identity ${entry._id} withdrawn.`);
		await reloadAll();
	}

	const mcpStatus = capabilityStatus(settings, 'mcp.enabled');
	const cimdStatus = capabilityStatus(
		settings,
		'clientIdMetadataDocument.enabled'
	);

	const ackText =
		(inspected?.loopbackOnly ? inspected.acknowledgementText : null) ??
		fallbackAck;
	const okDisabled =
		inspecting ||
		inspected?.alreadyPermitted === true ||
		(ackText !== null && !ackChecked);

	const permitButton = superAdmin ? (
		<Button
			type="primary"
			icon={<PlusOutlined />}
			onClick={() => openModal()}
		>
			Permit an identity
		</Button>
	) : undefined;

	return (
		<>
			<PageHeader
				title="Agent access"
				actions={permitButton}
			/>

			{superAdmin ? (
				<Card
					title="Readiness"
					style={{ marginBottom: 16 }}
					extra={
						mcpStatus === 'on' && cimdStatus === 'on' ? (
							<Tag
								icon={<CheckCircleOutlined />}
								color="green"
							>
								All capabilities active
							</Tag>
						) : null
					}
				>
					<Space
						orientation="vertical"
						size={12}
						style={{ width: '100%' }}
					>
						<Flex
							wrap="wrap"
							gap={24}
							align="center"
						>
							<Space size={8}>
								<Typography.Text strong>Administrative MCP</Typography.Text>
								{statusTag(mcpStatus)}
							</Space>
							<Space size={8}>
								<Typography.Text strong>URL client documents</Typography.Text>
								{statusTag(cimdStatus)}
							</Space>
							<Space size={8}>
								<Typography.Text strong>Passkey sign-in</Typography.Text>
								{connect?.passkeyRequired ? (
									<Link href="/admin/administrators/sign-in">
										<Tag color="blue">Required for console &amp; agents</Tag>
									</Link>
								) : (
									<Tag>Optional</Tag>
								)}
							</Space>
						</Flex>

						{mcpStatus === 'pending_restart' || mcpStatus === 'not_in_force' ? (
							<Alert
								type="error"
								showIcon
								title="Administrative MCP is saved but not active yet"
								description={
									mcpStatus === 'pending_restart'
										? 'mcp.enabled is saved but cannot be applied to a running server. Restart the server.'
										: 'mcp.enabled is saved but not in force on this instance.'
								}
							/>
						) : null}

						{cimdStatus === 'pending_restart' ||
						cimdStatus === 'not_in_force' ? (
							<Alert
								type="warning"
								showIcon
								title="URL client documents are saved but not active yet"
								description={
									cimdStatus === 'pending_restart'
										? 'clientIdMetadataDocument.enabled is saved but cannot be applied to a running server. Restart the server.'
										: 'clientIdMetadataDocument.enabled is saved but not in force on this instance.'
								}
							/>
						) : null}

						{mcpStatus === 'off' && cimdStatus === 'off' ? (
							<Alert
								type="error"
								showIcon
								title="No agent can reach this instance yet"
								description={
									<Space
										orientation="vertical"
										size={8}
									>
										<span>
											Both administrative MCP and URL client identity documents
											are off. Enable both to connect modern MCP hosts (Claude
											Code, VS Code, Cursor, Claude Desktop), or enable MCP only
											for the built-in <code>admin-mcp</code> client.
										</span>
										<Space wrap>
											<Button
												type="primary"
												loading={enabling === 'both'}
												disabled={enabling !== null}
												onClick={() => void enableSettings('both')}
											>
												Enable agent access
											</Button>
											<Button
												loading={enabling === 'mcp'}
												disabled={enabling !== null}
												onClick={() => void enableSettings('mcp')}
											>
												Enable MCP only (built-in client)
											</Button>
										</Space>
									</Space>
								}
							/>
						) : null}

						{mcpStatus === 'on' && cimdStatus === 'off' ? (
							<Alert
								type="warning"
								showIcon
								title="URL-identified agent hosts cannot connect yet"
								description={
									<Space
										orientation="vertical"
										size={8}
									>
										<span>
											The built-in <code>admin-mcp</code> client works already,
											but URL-based client identity documents are off so entries
											permitted below cannot take effect yet.
										</span>
										<Button
											type="primary"
											loading={enabling === 'cimd'}
											disabled={enabling !== null}
											onClick={() => void enableSettings('cimd')}
										>
											Enable URL client documents
										</Button>
									</Space>
								}
							/>
						) : null}

						{mcpStatus === 'off' && cimdStatus === 'on' ? (
							<Alert
								type="error"
								showIcon
								title="Administrative MCP is switched off"
								description={
									<Space
										orientation="vertical"
										size={8}
									>
										<span>
											URL client documents are on, but <code>POST /mcp</code> is
											not served until administrative MCP is enabled.
										</span>
										<Button
											type="primary"
											loading={enabling === 'mcp'}
											disabled={enabling !== null}
											onClick={() => void enableSettings('mcp')}
										>
											Enable administrative MCP
										</Button>
									</Space>
								}
							/>
						) : null}
					</Space>
				</Card>
			) : null}

			{connectFailed !== null ? (
				<LoadFailed
					reason={connectFailed}
					onRetry={() => void fetchConnect()}
				/>
			) : (
				<McpConnectCard
					connect={connect}
					loading={connectLoading}
				/>
			)}

			{superAdmin ? (
				<>
					<Card
						title="Permitted client identities"
						style={{ marginBottom: 16 }}
						extra={permitButton}
					>
						<Alert
							type="info"
							showIcon
							style={{ marginBottom: 16 }}
							title="Client identities permitted to administer this instance"
							description="An agent connecting with one of these identities acts with the permissions of the administrator who signed in through it. The reserved admin-mcp client works without an entry here. A client that registered itself dynamically can never administer the instance, whatever this list says."
						/>

						{failed !== null ? (
							<LoadFailed
								reason={failed}
								onRetry={() => void reloadAll()}
							/>
						) : (
							<Table
								rowKey="_id"
								loading={loading}
								dataSource={rows}
								pagination={false}
								locale={{
									emptyText: (
										<EmptyState
											purpose="Nothing is permitted. No agent can administer this instance except through the reserved admin-mcp client."
											create={permitButton}
										/>
									)
								}}
								columns={[
									{
										title: 'Identity',
										dataIndex: '_id',
										render: (value: string, row: PermissionView) => (
											<Space
												orientation="vertical"
												size={0}
											>
												<Typography.Text code>{value}</Typography.Text>
												<Space size={4}>
													<Tag>
														{row.kind === 'host' ? 'whole host' : 'one client'}
													</Tag>
													{row.loopbackAcknowledged ? (
														<Tag color="orange">loopback risk accepted</Tag>
													) : null}
												</Space>
											</Space>
										)
									},
									{
										title: 'Key proof',
										dataIndex: 'requireKeyProof',
										render: (requireKeyProof: boolean) =>
											requireKeyProof ? (
												<Tag color="blue">Required</Tag>
											) : (
												<Tag>Not required</Tag>
											)
									},
									{
										title: '',
										key: 'actions',
										render: (_: unknown, row: PermissionView) => (
											<RowActions
												name={row._id}
												items={[
													{
														key: 'keyProof',
														label: row.requireKeyProof
															? 'Stop requiring key proof…'
															: 'Require key proof…',
														group: 'state',
														onClick: () =>
															void setKeyProof(row, !row.requireKeyProof)
													},
													{
														key: 'withdraw',
														label: 'Withdraw…',
														group: 'danger',
														onClick: () => void withdraw(row)
													}
												]}
											/>
										)
									}
								]}
							/>
						)}
					</Card>

					<Card
						title="Recent blocked attempts"
						extra={
							<Button
								size="small"
								icon={<ReloadOutlined />}
								loading={blockedLoading}
								onClick={() => {
									setBlockedLoading(true);
									void fetchBlocked();
								}}
							>
								Refresh
							</Button>
						}
					>
						{blockedFailed !== null ? (
							<LoadFailed
								reason={blockedFailed}
								onRetry={() => {
									setBlockedLoading(true);
									void fetchBlocked();
								}}
							/>
						) : (
							<Table
								rowKey="id"
								loading={blockedLoading}
								dataSource={blocked}
								pagination={false}
								locale={{
									emptyText: (
										<EmptyState purpose="No blocked agent attempts in the last 24 hours. When an unpermitted agent tries to connect to this server’s MCP endpoint, it appears here so you can inspect or permit it." />
									)
								}}
								columns={[
									{
										title: 'What happened',
										key: 'what',
										render: (_: unknown, row: BlockedAttemptView) => (
											<Space
												orientation="vertical"
												size={2}
											>
												<Typography.Text strong>{row.summary}</Typography.Text>
												<Typography.Text
													type="secondary"
													style={{ fontSize: 12.5 }}
												>
													{row.remedy}
												</Typography.Text>
											</Space>
										)
									},
									{
										title: 'Client identity',
										dataIndex: 'clientId',
										render: (value: string | null) =>
											value ? (
												<Typography.Text code>{value}</Typography.Text>
											) : (
												<Typography.Text type="secondary">—</Typography.Text>
											)
									},
									{
										title: 'Attempts',
										key: 'attempts',
										width: 150,
										render: (_: unknown, row: BlockedAttemptView) => (
											<Space
												orientation="vertical"
												size={0}
											>
												<Typography.Text>
													{row.count} {row.count === 1 ? 'attempt' : 'attempts'}
												</Typography.Text>
												<Typography.Text
													type="secondary"
													style={{ fontSize: 12 }}
												>
													{formatWhen(row.lastSeenAt)}
												</Typography.Text>
											</Space>
										)
									},
									{
										title: '',
										key: 'action',
										width: 120,
										render: (_: unknown, row: BlockedAttemptView) => {
											const candidateId = row.clientId;
											if (row.canPermit && candidateId) {
												return (
													<Button
														size="small"
														type="primary"
														onClick={() =>
															openModal({
																kind: 'identifier',
																value: candidateId
															})
														}
													>
														Permit…
													</Button>
												);
											}
											return row.alreadyPermitted ? (
												<Tag color="green">Permitted</Tag>
											) : null;
										}
									}
								]}
							/>
						)}
					</Card>

					<Modal
						open={open}
						title="Permit a client identity"
						onCancel={() => setOpen(false)}
						onOk={() => void submit()}
						confirmLoading={saving}
						okText={ackText ? 'I accept — permit it' : 'Permit'}
						okButtonProps={{
							danger: ackText !== null,
							disabled: okDisabled
						}}
						destroyOnHidden
					>
						<Space
							orientation="vertical"
							size={12}
							style={{ width: '100%', marginBottom: 12 }}
						>
							<div>
								<Typography.Text
									type="secondary"
									style={{ display: 'block', marginBottom: 6 }}
								>
									Known agent presets
								</Typography.Text>
								<Space wrap>
									{MCP_PERMIT_PRESETS.map((preset) => (
										<Button
											key={preset.id}
											size="small"
											onClick={() => {
												form.setFieldsValue({
													kind: preset.kind,
													value: preset.value
												});
												void runInspect(preset.kind, preset.value);
											}}
										>
											{preset.name}
										</Button>
									))}
									<Button
										size="small"
										type="dashed"
										onClick={() => {
											resetModalState();
											form.setFieldsValue(DEFAULT_VALUES);
										}}
									>
										Custom identity
									</Button>
								</Space>
							</div>
						</Space>

						<Form
							form={form}
							layout="vertical"
							scrollToFirstError
							initialValues={DEFAULT_VALUES}
							onValuesChange={(changed) => {
								if ('kind' in changed || 'value' in changed) {
									resetModalState();
								}
							}}
						>
							<Form.Item
								name="kind"
								label="Scope of the permission"
							>
								<Select options={KIND_OPTIONS} />
							</Form.Item>
							<Form.Item
								name="value"
								label="Identity"
								extra="For one client, the HTTPS URL of its client metadata document. For a whole host, the bare hostname."
								rules={[{ required: true, message: 'an identity is required' }]}
							>
								<Input placeholder="https://app.example.com/oauth/client-metadata.json" />
							</Form.Item>
							<Form.Item>
								<Button
									size="small"
									loading={inspecting}
									onClick={() => {
										const kind = form.getFieldValue('kind') as
											'identifier' | 'host';
										const value = String(form.getFieldValue('value') ?? '');
										void runInspect(kind, value);
									}}
								>
									Check identity
								</Button>
							</Form.Item>
							<Form.Item
								name="requireKeyProof"
								label="Require proof of a published key"
								valuePropName="checked"
								extra="The client must authenticate with a key it published in its own document. This defeats impersonation of a client that redirects to a local address — but few clients can do it."
							>
								<Switch />
							</Form.Item>

							{inspectError ? (
								<Alert
									type="error"
									showIcon
									style={{ marginBottom: 12 }}
									title="Could not verify this identity"
									description={inspectError}
								/>
							) : null}

							{inspected?.alreadyPermitted ? (
								<Alert
									type="info"
									showIcon
									style={{ marginBottom: 12 }}
									title="Already permitted"
									description="This client identity is already in the permitted list."
								/>
							) : null}

							{inspected &&
							!inspected.alreadyPermitted &&
							inspected.clientName ? (
								<Alert
									type="success"
									showIcon
									style={{ marginBottom: 12 }}
									title={`Client document verified: ${inspected.clientName}`}
									description={
										inspected.redirectUrisCount !== null
											? `Publishes ${inspected.redirectUrisCount} redirect URI${inspected.redirectUrisCount === 1 ? '' : 's'}.`
											: undefined
									}
								/>
							) : null}

							{ackText && !inspected?.alreadyPermitted ? (
								<Alert
									type="warning"
									showIcon
									title="This needs your acknowledgement"
									description={
										<Space
											orientation="vertical"
											size={8}
										>
											<span>{ackText}</span>
											<Checkbox
												checked={ackChecked}
												onChange={(e) => setAckChecked(e.target.checked)}
											>
												I understand and accept this loopback redirect risk
											</Checkbox>
										</Space>
									}
								/>
							) : null}
						</Form>
					</Modal>
				</>
			) : null}
		</>
	);
}
