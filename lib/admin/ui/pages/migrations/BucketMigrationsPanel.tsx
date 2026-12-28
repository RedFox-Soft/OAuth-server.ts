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
	Select,
	Space,
	Steps,
	Table,
	Tag,
	Typography
} from 'antd';
import {
	CheckCircleOutlined,
	CopyOutlined,
	DeleteOutlined,
	DownloadOutlined,
	PlayCircleOutlined,
	ReloadOutlined,
	SafetyCertificateOutlined
} from '@ant-design/icons';

import { useFeedback } from '../../frame/feedback.js';
import { request } from '../../frame/request.js';
import { LazyPasswordPanel } from './LazyPasswordPanel.js';

interface CapabilityEntryView {
	status: 'complete' | 'partial' | 'unavailable' | 'unsupported';
	reason?: string;
}

interface DeveloperStepView {
	id: string;
	phase: 'before_apply' | 'before_cutover' | 'after_cutover';
	severity: 'blocking' | 'advisory';
	title: string;
	description: string;
	reason: string;
	relatedIds?: string[];
	acknowledged: boolean;
}

interface CategorySummaryView {
	total: number;
	toImport: number;
	toSkip: number;
	conflicts: number;
	warnings: number;
	secretsUnavailable: number;
	secretsToRotate: number;
}

interface StageCountersView {
	created: number;
	skipped: number;
	conflicted: number;
	failed: number;
}

interface VerifyCheckView {
	id: string;
	label: string;
	status: 'pass' | 'fail' | 'warn';
	detail: string;
	remediation?: string;
}

interface VerifyReportView {
	verdict: 'GO' | 'NO-GO';
	planHash: string;
	targetBucketId: string;
	targetIssuer: string;
	checkedAt: string;
	checks: VerifyCheckView[];
	unacknowledgedBlockers: DeveloperStepView[];
}

interface JobSummary {
	id: string;
	projectId: string;
	source: string;
	sourceIssuer: string;
	status:
		'planned' | 'running' | 'completed' | 'completed_with_errors' | 'failed';
	planHash: string;
	hasStagedPackage: boolean;
	userCount: number;
	issuerCutoverMode: 'same-issuer' | 'new-issuer';
	canApply: boolean;
	latestVerdict?: 'GO' | 'NO-GO';
	createdAt: string;
	updatedAt: string;
}

interface JobDetail extends JobSummary {
	decisions: {
		includeCategories: Record<string, boolean>;
		missingClientSecretPolicy: 'rotate' | 'skip';
		invalidUserPolicy: 'fail' | 'skip';
		unsupportedPasswordPolicy: 'fail' | 'import-without-password';
		passkeyMismatchPolicy: 'block' | 'skip-mismatched';
		verificationKeyRetentionHours: number;
		acknowledgedSteps: string[];
	};
	plan: {
		planHash: string;
		issuerCutoverMode: 'same-issuer' | 'new-issuer';
		targetIssuer: string;
		capabilities: Record<string, CapabilityEntryView | undefined>;
		summary: Record<string, CategorySummaryView | undefined>;
		blockers: Array<{ code: string; category: string; message: string }>;
		warnings: Array<{ code: string; category: string; message: string }>;
		steps: DeveloperStepView[];
		canApply: boolean;
	};
	lastApplyReport?: {
		status: string;
		counters: Record<string, StageCountersView>;
		rotatedSecretsCount: number;
		failures: Array<{ stage: string; id: string; reason: string }>;
	};
	lastVerifyReport?: VerifyReportView;
	cutoverPrompt: string;
}

const CAPABILITY_LABELS = [
	'verificationKeys',
	'passwordHashes',
	'clientSecrets',
	'federationProviders',
	'federatedLinks',
	'totpSecrets',
	'passkeys',
	'groups',
	'resources',
	'clients',
	'users'
] as const;

function statusColor(status: string): string {
	switch (status) {
		case 'complete':
		case 'completed':
		case 'GO':
		case 'pass':
			return 'green';
		case 'partial':
		case 'completed_with_errors':
		case 'warn':
		case 'planned':
			return 'gold';
		case 'running':
			return 'blue';
		default:
			return 'red';
	}
}

/*
 * Guided 4-step migration wizard and Cutover & Verification console screen (specs/152).
 * Newly rotated client secrets are held exclusively in ephemeral React state and cleared when
 * dismissed, never persisted in browser storage or re-fetched from the server.
 */
export function BucketMigrationsPanel({
	bucketId,
	canEdit
}: {
	bucketId: string;
	canEdit: boolean;
}) {
	const feedback = useFeedback();
	const [jobs, setJobs] = useState<JobSummary[]>([]);
	const [loadingList, setLoadingList] = useState(false);
	const [activeJob, setActiveJob] = useState<JobDetail | null>(null);
	const [wizardStep, setWizardStep] = useState<number>(0);

	// Step 1 upload & decision state
	const [bundleText, setBundleText] = useState('');
	const [usersNdjson, setUsersNdjson] = useState('');
	const [missingClientSecretPolicy, setMissingClientSecretPolicy] = useState<
		'rotate' | 'skip'
	>('rotate');
	const [invalidUserPolicy, setInvalidUserPolicy] = useState<'fail' | 'skip'>(
		'fail'
	);
	const [unsupportedPasswordPolicy, setUnsupportedPasswordPolicy] = useState<
		'fail' | 'import-without-password'
	>('fail');
	const [passkeyMismatchPolicy, setPasskeyMismatchPolicy] = useState<
		'block' | 'skip-mismatched'
	>('block');
	const [retentionHours, setRetentionHours] = useState<number>(24);
	const [
		markPasswordlessForLazyMigration,
		setMarkPasswordlessForLazyMigration
	] = useState(false);
	const [creating, setCreating] = useState(false);

	// Step 3 apply & one-time rotated secrets state
	const [confirmHash, setConfirmHash] = useState('');
	const [applying, setApplying] = useState(false);
	const [oneTimeSecrets, setOneTimeSecrets] = useState<Record<
		string,
		string
	> | null>(null);

	// Step 4 cutover & verification state
	const [pendingAcks, setPendingAcks] = useState<string[]>([]);
	const [verifying, setVerifying] = useState(false);

	const loadJobs = useCallback(async () => {
		setLoadingList(true);
		const res = await request<{ jobs: JobSummary[] }>(
			'GET',
			`/admin/api/projects/${encodeURIComponent(bucketId)}/migrations`
		);
		setLoadingList(false);
		if (res.ok) setJobs(res.data.jobs);
		else feedback.failed(res);
	}, [bucketId, feedback]);

	useEffect(() => {
		let live = true;
		void request<{ jobs: JobSummary[] }>(
			'GET',
			`/admin/api/projects/${encodeURIComponent(bucketId)}/migrations`
		).then((res) => {
			if (!live) return;
			if (res.ok) setJobs(res.data.jobs);
			else feedback.failed(res);
		});
		return () => {
			live = false;
		};
	}, [bucketId, feedback]);

	const openJob = useCallback(
		async (jobId: string, preferredStep?: number) => {
			const res = await request<{ job: JobDetail }>(
				'GET',
				`/admin/api/projects/${encodeURIComponent(bucketId)}/migrations/${encodeURIComponent(jobId)}`
			);
			if (!res.ok) {
				feedback.failed(res);
				return;
			}
			const detail = res.data.job;
			setActiveJob(detail);
			setOneTimeSecrets(null);
			setConfirmHash('');
			setPendingAcks(detail.decisions.acknowledgedSteps);
			if (preferredStep !== undefined) {
				setWizardStep(preferredStep);
			} else if (detail.status === 'completed') {
				setWizardStep(3);
			} else if (
				detail.status === 'failed' ||
				detail.status === 'completed_with_errors'
			) {
				setWizardStep(2);
			} else {
				setWizardStep(1);
			}
		},
		[bucketId, feedback]
	);

	const readFileTo = async (
		file: File | undefined,
		setter: (text: string) => void
	) => {
		if (!file) return;
		setter(await file.text());
	};

	const handleCreatePlan = async () => {
		let parsedBundle: Record<string, unknown>;
		try {
			parsedBundle = JSON.parse(bundleText) as Record<string, unknown>;
		} catch {
			feedback.refused({
				error: 'invalid_request',
				message: 'bundle.json must be valid JSON.'
			});
			return;
		}
		setCreating(true);
		const res = await request<{ job: JobDetail }>(
			'POST',
			`/admin/api/projects/${encodeURIComponent(bucketId)}/migrations`,
			{
				bundle: parsedBundle,
				usersNdjson,
				decisions: {
					missingClientSecretPolicy,
					invalidUserPolicy,
					unsupportedPasswordPolicy,
					passkeyMismatchPolicy,
					verificationKeyRetentionHours: retentionHours,
					markPasswordlessForLazyMigration
				}
			}
		);
		setCreating(false);
		if (!res.ok) {
			feedback.failed(res);
			return;
		}
		setActiveJob(res.data.job);
		setPendingAcks(res.data.job.decisions.acknowledgedSteps);
		setConfirmHash('');
		setOneTimeSecrets(null);
		setWizardStep(1);
		feedback.done('Dry-run migration plan created.');
		void loadJobs();
	};

	const handleApply = async (resume: boolean) => {
		if (!activeJob) return;
		setApplying(true);
		const res = await request<{
			job: JobDetail;
			rotatedSecrets?: Record<string, string>;
		}>(
			'POST',
			`/admin/api/projects/${encodeURIComponent(bucketId)}/migrations/${encodeURIComponent(activeJob.id)}/apply`,
			{ confirmPlanHash: confirmHash.trim(), resume }
		);
		setApplying(false);
		if (!res.ok) {
			feedback.failed(res);
			return;
		}
		setActiveJob(res.data.job);
		setPendingAcks(res.data.job.decisions.acknowledgedSteps);
		if (res.data.rotatedSecrets) {
			setOneTimeSecrets(res.data.rotatedSecrets);
		}
		feedback.done(
			res.data.job.status === 'completed'
				? 'Migration completed.'
				: 'Migration finished with issues.'
		);
		void loadJobs();
	};

	const handleAcknowledge = async () => {
		if (!activeJob) return;
		const res = await request<{ job: JobDetail }>(
			'PATCH',
			`/admin/api/projects/${encodeURIComponent(bucketId)}/migrations/${encodeURIComponent(activeJob.id)}/acknowledgements`,
			{ acknowledgedSteps: pendingAcks }
		);
		if (!res.ok) {
			feedback.failed(res);
			return;
		}
		setActiveJob(res.data.job);
		feedback.done('Pre-cutover acknowledgements saved.');
	};

	const handleVerify = async () => {
		if (!activeJob) return;
		setVerifying(true);
		const res = await request<{ report: VerifyReportView }>(
			'GET',
			`/admin/api/projects/${encodeURIComponent(bucketId)}/migrations/${encodeURIComponent(activeJob.id)}/verify`
		);
		setVerifying(false);
		if (!res.ok) {
			feedback.failed(res);
			return;
		}
		setActiveJob({
			...activeJob,
			lastVerifyReport: res.data.report,
			latestVerdict: res.data.report.verdict
		});
		void loadJobs();
	};

	const handleDelete = async (jobId: string) => {
		const res = await request<null>(
			'DELETE',
			`/admin/api/projects/${encodeURIComponent(bucketId)}/migrations/${encodeURIComponent(jobId)}`
		);
		if (!res.ok) {
			feedback.failed(res);
			return;
		}
		if (activeJob?.id === jobId) {
			setActiveJob(null);
			setOneTimeSecrets(null);
			setWizardStep(0);
		}
		feedback.done('Migration job deleted.');
		void loadJobs();
	};

	const copyText = async (value: string, label: string) => {
		await navigator.clipboard.writeText(value);
		feedback.done(`${label} copied.`);
	};

	const downloadSecrets = () => {
		if (!oneTimeSecrets || !activeJob) return;
		const blob = new Blob(
			[
				JSON.stringify(
					{
						jobId: activeJob.id,
						planHash: activeJob.planHash,
						clientSecrets: oneTimeSecrets
					},
					null,
					2
				)
			],
			{ type: 'application/json' }
		);
		const url = URL.createObjectURL(blob);
		const link = document.createElement('a');
		link.href = url;
		link.download = `rotated-secrets-${activeJob.id}.json`;
		link.click();
		URL.revokeObjectURL(url);
	};

	if (!canEdit) {
		return (
			<Alert
				type="info"
				showIcon
				title="Only members of the team that owns this project can run migrations."
			/>
		);
	}

	const beforeCutoverSteps = (activeJob?.plan.steps ?? []).filter(
		(s) => s.phase === 'before_cutover'
	);

	return (
		<Flex
			vertical
			gap={20}
		>
			<Card
				title="Migration wizard"
				extra={
					<Button
						size="small"
						icon={<ReloadOutlined />}
						onClick={() => void loadJobs()}
					>
						Refresh jobs
					</Button>
				}
			>
				<Steps
					current={wizardStep}
					style={{ marginBottom: 24 }}
					onChange={(next) => {
						if (next === 0 || activeJob) setWizardStep(next);
					}}
					items={[
						{ title: 'Upload & decisions' },
						{ title: 'Plan review' },
						{ title: 'Apply / resume' },
						{ title: 'Cutover & verify' }
					]}
				/>

				{wizardStep === 0 && (
					<Flex
						vertical
						gap={16}
					>
						<Alert
							type="info"
							showIcon
							title="Upload a canonical version 1 bundle.json and users.ndjson produced by an extractor. Temporary uploads are sealed at rest and purged automatically when migration completes."
						/>
						<Flex
							gap={16}
							wrap="wrap"
						>
							<label>
								<Typography.Text strong>bundle.json</Typography.Text>
								<input
									type="file"
									accept=".json,application/json"
									style={{ display: 'block', marginTop: 4 }}
									onChange={(e) =>
										void readFileTo(e.target.files?.[0], setBundleText)
									}
								/>
							</label>
							<label>
								<Typography.Text strong>users.ndjson</Typography.Text>
								<input
									type="file"
									accept=".ndjson,.jsonl,.txt"
									style={{ display: 'block', marginTop: 4 }}
									onChange={(e) =>
										void readFileTo(e.target.files?.[0], setUsersNdjson)
									}
								/>
							</label>
						</Flex>
						<Flex
							gap={16}
							wrap="wrap"
						>
							<Space
								orientation="vertical"
								size={4}
							>
								<Typography.Text>Missing client secret</Typography.Text>
								<Select
									style={{ width: 200 }}
									value={missingClientSecretPolicy}
									onChange={setMissingClientSecretPolicy}
									options={[
										{ value: 'rotate', label: 'Rotate new secret' },
										{ value: 'skip', label: 'Skip application' }
									]}
								/>
							</Space>
							<Space
								orientation="vertical"
								size={4}
							>
								<Typography.Text>Invalid user rows</Typography.Text>
								<Select
									style={{ width: 180 }}
									value={invalidUserPolicy}
									onChange={setInvalidUserPolicy}
									options={[
										{ value: 'fail', label: 'Fail plan' },
										{ value: 'skip', label: 'Skip invalid' }
									]}
								/>
							</Space>
							<Space
								orientation="vertical"
								size={4}
							>
								<Typography.Text>Unsupported password hash</Typography.Text>
								<Select
									style={{ width: 220 }}
									value={unsupportedPasswordPolicy}
									onChange={setUnsupportedPasswordPolicy}
									options={[
										{ value: 'fail', label: 'Fail plan' },
										{
											value: 'import-without-password',
											label: 'Import without password'
										}
									]}
								/>
							</Space>
							<Space
								orientation="vertical"
								size={4}
							>
								<Typography.Text>Passkey RP ID mismatch</Typography.Text>
								<Select
									style={{ width: 200 }}
									value={passkeyMismatchPolicy}
									onChange={setPasskeyMismatchPolicy}
									options={[
										{ value: 'block', label: 'Block apply' },
										{ value: 'skip-mismatched', label: 'Skip mismatched' }
									]}
								/>
							</Space>
							<Space
								orientation="vertical"
								size={4}
							>
								<Typography.Text>Verification key hours</Typography.Text>
								<InputNumber
									min={1}
									max={168}
									value={retentionHours}
									onChange={(v) => setRetentionHours(v ?? 24)}
								/>
							</Space>
						</Flex>
						<Checkbox
							checked={markPasswordlessForLazyMigration}
							onChange={(e) =>
								setMarkPasswordlessForLazyMigration(e.target.checked)
							}
						>
							Mark imported password-less users for lazy password migration
						</Checkbox>
						<div>
							<Button
								type="primary"
								loading={creating}
								disabled={bundleText.trim() === '' || usersNdjson === ''}
								onClick={() => void handleCreatePlan()}
							>
								Validate & create dry-run plan
							</Button>
						</div>
					</Flex>
				)}

				{wizardStep === 1 && activeJob && (
					<Flex
						vertical
						gap={16}
					>
						<Descriptions
							bordered
							size="small"
							column={2}
						>
							<Descriptions.Item label="Job ID">
								{activeJob.id}
							</Descriptions.Item>
							<Descriptions.Item label="Status">
								<Tag color={statusColor(activeJob.status)}>
									{activeJob.status}
								</Tag>
							</Descriptions.Item>
							<Descriptions.Item label="Source">
								{activeJob.source}
							</Descriptions.Item>
							<Descriptions.Item label="Issuer cutover mode">
								<Tag
									color={
										activeJob.plan.issuerCutoverMode === 'same-issuer'
											? 'green'
											: 'orange'
									}
								>
									{activeJob.plan.issuerCutoverMode}
								</Tag>
							</Descriptions.Item>
							<Descriptions.Item
								label="Plan hash"
								span={2}
							>
								<Typography.Text
									copyable
									code
								>
									{activeJob.planHash}
								</Typography.Text>
							</Descriptions.Item>
						</Descriptions>

						{activeJob.plan.blockers.length > 0 && (
							<Alert
								type="error"
								showIcon
								title={`${String(activeJob.plan.blockers.length)} blocker(s) must be resolved before applying`}
								description={activeJob.plan.blockers
									.map((b) => `${b.category}: ${b.message}`)
									.join(' | ')}
							/>
						)}

						<Table
							size="small"
							pagination={false}
							rowKey="category"
							dataSource={CAPABILITY_LABELS.map((category) => ({
								category,
								cap: activeJob.plan.capabilities[category],
								sum: activeJob.plan.summary[category]
							}))}
							columns={[
								{ title: 'Category', dataIndex: 'category' },
								{
									title: 'Source capability',
									render: (_, row) => (
										<Tag color={statusColor(row.cap?.status ?? 'unavailable')}>
											{row.cap?.status ?? 'unavailable'}
										</Tag>
									)
								},
								{
									title: 'To import',
									render: (_, row) => row.sum?.toImport ?? 0
								},
								{
									title: 'Skipped',
									render: (_, row) => row.sum?.toSkip ?? 0
								},
								{
									title: 'Notes',
									render: (_, row) => row.cap?.reason ?? '—'
								}
							]}
						/>

						<div>
							<Button
								type="primary"
								disabled={!activeJob.plan.canApply}
								onClick={() => setWizardStep(2)}
							>
								Continue to apply confirmation
							</Button>
						</div>
					</Flex>
				)}

				{wizardStep === 2 && activeJob && (
					<Flex
						vertical
						gap={16}
					>
						{oneTimeSecrets && (
							<Alert
								type="warning"
								showIcon
								title="Save these newly rotated client secrets now — they are shown strictly once"
								description={
									<Flex
										vertical
										gap={8}
										style={{ marginTop: 8 }}
									>
										<pre style={{ margin: 0, overflowX: 'auto' }}>
											{JSON.stringify(oneTimeSecrets, null, 2)}
										</pre>
										<Space>
											<Button
												icon={<CopyOutlined />}
												onClick={() =>
													void copyText(
														JSON.stringify(oneTimeSecrets, null, 2),
														'Rotated secrets'
													)
												}
											>
												Copy JSON
											</Button>
											<Button
												icon={<DownloadOutlined />}
												onClick={downloadSecrets}
											>
												Download JSON
											</Button>
											<Button onClick={() => setOneTimeSecrets(null)}>
												I saved them — clear
											</Button>
										</Space>
									</Flex>
								}
							/>
						)}

						<Typography.Text>
							Type or paste the approved plan hash to authorize applying this
							migration:
						</Typography.Text>
						<Typography.Text
							copyable
							code
						>
							{activeJob.planHash}
						</Typography.Text>
						<Input
							name="migration-confirm-plan-hash"
							autoComplete="off"
							placeholder="Confirm planHash (64 hex chars)"
							value={confirmHash}
							onChange={(e) => setConfirmHash(e.target.value)}
						/>
						<Space>
							<Button
								type="primary"
								icon={<PlayCircleOutlined />}
								loading={applying}
								disabled={
									!activeJob.hasStagedPackage ||
									activeJob.status === 'completed' ||
									confirmHash.trim() !== activeJob.planHash
								}
								onClick={() =>
									void handleApply(
										activeJob.status === 'failed' ||
											activeJob.status === 'completed_with_errors'
									)
								}
							>
								{activeJob.status === 'failed' ||
								activeJob.status === 'completed_with_errors'
									? 'Resume migration'
									: 'Apply migration'}
							</Button>
							<Button onClick={() => setWizardStep(3)}>
								Open cutover & verify
							</Button>
						</Space>

						{activeJob.lastApplyReport && (
							<Table
								size="small"
								pagination={false}
								rowKey="stage"
								dataSource={Object.entries(
									activeJob.lastApplyReport.counters
								).map(([stage, c]) => ({ stage, ...c }))}
								columns={[
									{ title: 'Stage', dataIndex: 'stage' },
									{ title: 'Created', dataIndex: 'created' },
									{ title: 'Skipped', dataIndex: 'skipped' },
									{ title: 'Conflicted', dataIndex: 'conflicted' },
									{ title: 'Failed', dataIndex: 'failed' }
								]}
							/>
						)}
					</Flex>
				)}

				{wizardStep === 3 && activeJob && (
					<Flex
						vertical
						gap={16}
					>
						<Flex
							align="center"
							gap={12}
						>
							<Typography.Title
								level={5}
								style={{ margin: 0 }}
							>
								Cutover readiness
							</Typography.Title>
							{activeJob.lastVerifyReport && (
								<Tag color={statusColor(activeJob.lastVerifyReport.verdict)}>
									{activeJob.lastVerifyReport.verdict}
								</Tag>
							)}
						</Flex>

						{beforeCutoverSteps.length > 0 && (
							<Card
								size="small"
								title="Pre-cutover developer steps"
							>
								<Checkbox.Group
									value={pendingAcks}
									onChange={(vals) => setPendingAcks(vals.map(String))}
									style={{ display: 'flex', flexDirection: 'column', gap: 8 }}
								>
									{beforeCutoverSteps.map((step) => (
										<Checkbox
											key={step.id}
											value={step.id}
										>
											<Typography.Text strong>{step.title}</Typography.Text>{' '}
											<Tag
												color={step.severity === 'blocking' ? 'red' : 'default'}
											>
												{step.severity}
											</Tag>
											<div>
												<Typography.Text type="secondary">
													{step.description}
												</Typography.Text>
											</div>
										</Checkbox>
									))}
								</Checkbox.Group>
								<Button
									style={{ marginTop: 12 }}
									icon={<CheckCircleOutlined />}
									onClick={() => void handleAcknowledge()}
								>
									Save acknowledgements
								</Button>
							</Card>
						)}

						<Space>
							<Button
								type="primary"
								icon={<SafetyCertificateOutlined />}
								loading={verifying}
								onClick={() => void handleVerify()}
							>
								Run readiness check
							</Button>
							<Button
								icon={<CopyOutlined />}
								onClick={() =>
									void copyText(activeJob.cutoverPrompt, 'AI-agent prompt')
								}
							>
								Copy AI-agent cutover prompt
							</Button>
						</Space>

						{activeJob.lastVerifyReport && (
							<Table
								size="small"
								pagination={false}
								rowKey="id"
								dataSource={activeJob.lastVerifyReport.checks}
								columns={[
									{ title: 'Check', dataIndex: 'label' },
									{
										title: 'Status',
										render: (_, row) => (
											<Tag color={statusColor(row.status)}>
												{row.status.toUpperCase()}
											</Tag>
										)
									},
									{ title: 'Detail', dataIndex: 'detail' }
								]}
							/>
						)}

						<Card
							size="small"
							title="AI-agent cutover prompt (secret-free)"
						>
							<pre style={{ margin: 0, whiteSpace: 'pre-wrap' }}>
								{activeJob.cutoverPrompt}
							</pre>
						</Card>
					</Flex>
				)}
			</Card>

			<Card title="Migration jobs">
				<Table
					size="small"
					loading={loadingList}
					rowKey="id"
					dataSource={jobs}
					pagination={false}
					columns={[
						{ title: 'Job ID', dataIndex: 'id' },
						{ title: 'Source', dataIndex: 'source' },
						{
							title: 'Status',
							render: (_, row) => (
								<Tag color={statusColor(row.status)}>{row.status}</Tag>
							)
						},
						{
							title: 'Verdict',
							render: (_, row) =>
								row.latestVerdict ? (
									<Tag color={statusColor(row.latestVerdict)}>
										{row.latestVerdict}
									</Tag>
								) : (
									'—'
								)
						},
						{ title: 'Users', dataIndex: 'userCount' },
						{
							title: 'Actions',
							render: (_, row) => (
								<Space>
									<Button
										size="small"
										onClick={() => void openJob(row.id)}
									>
										Open
									</Button>
									<Popconfirm
										title="Delete this migration job?"
										description="Imported project records and audit entries are kept."
										onConfirm={() => void handleDelete(row.id)}
									>
										<Button
											size="small"
											danger
											disabled={row.status === 'running'}
											icon={<DeleteOutlined />}
										/>
									</Popconfirm>
								</Space>
							)
						}
					]}
				/>
			</Card>
			<LazyPasswordPanel bucketId={bucketId} />
		</Flex>
	);
}
