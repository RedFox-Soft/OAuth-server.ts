import { useCallback, useEffect, useState } from 'react';
import {
	Alert,
	Button,
	Card,
	Col,
	Flex,
	Row,
	Segmented,
	Select,
	Space,
	Statistic,
	Table,
	Tag,
	Typography
} from 'antd';
import { SafetyOutlined } from '@ant-design/icons';
import { PageHeader } from '../frame/PageHeader.js';
import { request } from '../frame/request.js';
import { Link, useNavigate, useRoute } from '../frame/router.js';
import { bucketHref, securityHref } from '../frame/routes.js';
import { LoadFailed } from '../frame/states.js';
import type {
	FoxTrustLayerStatus,
	ProjectSecurityRow,
	SecurityNudge,
	SecurityOverviewResponse
} from '../../../security_tally/read.js';
import type { SecurityCounters } from '../../../security_tally/types.js';
import { SecurityTrendChart } from './security/SecurityTrendChart.js';

function localAttacksTotal(totals: SecurityCounters): number {
	return (
		totals.signinFailures +
		totals.clientAuthFailures +
		totals.adminCredentialFailures +
		totals.mailRequests +
		totals.flood +
		totals.probe
	);
}

function networkObservationsTotal(totals: SecurityCounters): number {
	return totals.networkTor + totals.networkVpn + totals.networkHosting;
}

function proxyFactsActionsTotal(totals: SecurityCounters): number {
	return totals.proxyFactsRefused + totals.proxyFactsReauth;
}

function nudgeHref(nudge: SecurityNudge): string {
	switch (nudge.target) {
		case 'project_sign_in':
			return nudge.projectId
				? bucketHref(nudge.projectId, 'signIn')
				: '/admin/projects';
		case 'settings_signin_abuse':
			return '/admin/settings?pane=signin-abuse';
		case 'settings_integrations':
			return '/admin/settings?pane=integrations';
	}
}

function nudgeActionLabel(nudge: SecurityNudge): string {
	switch (nudge.target) {
		case 'project_sign_in':
			return 'Open Sign-in settings';
		case 'settings_signin_abuse':
			return 'Configure Caller address';
		case 'settings_integrations':
			return 'Open Integrations';
	}
}

function layerColor(state: string): string {
	if (state === 'on' || state === 'current' || state === 'reporting') {
		return 'green';
	}
	if (state === 'waiting' || state === 'not-yet') return 'blue';
	if (state === 'off') return 'default';
	return 'orange';
}

function FoxTrustStatusStrip({ status }: { status: FoxTrustLayerStatus }) {
	const reportState = status.attackReports.enabled
		? 'reporting'
		: (status.attackReports.offBecause ?? 'off');
	const items = [
		{
			key: 'attackReports',
			label: 'Attack reporting',
			tag: reportState,
			detail: status.attackReports.lastDeliveredAt
				? `Last sent ${new Date(status.attackReports.lastDeliveredAt).toLocaleString()}`
				: status.attackReports.enabled
					? 'Waiting for first report'
					: 'Disabled'
		},
		{
			key: 'attackerList',
			label: 'Attacker list',
			tag: status.attackerList.state,
			detail: `${String(status.attackerList.projectsCounting)} counting, ${String(status.attackerList.projectsSteppingUp)} step-up, ${String(status.attackerList.projectsRefusing)} refusing`
		},
		{
			key: 'networkFacts',
			label: 'Network facts',
			tag: status.networkFacts.state,
			detail:
				status.networkFacts.ranges !== null
					? `${status.networkFacts.ranges.toLocaleString()} ranges`
					: status.networkFacts.enabled
						? 'Loading snapshot'
						: 'Disabled'
		},
		{
			key: 'addressLookup',
			label: 'Address lookup',
			tag: status.addressLookup.state,
			detail:
				status.addressLookup.usedToday !== null &&
				status.addressLookup.limitToday !== null
					? `${String(status.addressLookup.usedToday)}/${String(status.addressLookup.limitToday)} today`
					: status.addressLookup.nextTryAfter
						? `Next try ${new Date(status.addressLookup.nextTryAfter).toLocaleDateString()}`
						: 'Key pending'
		}
	];
	return (
		<Card
			title="FoxTrust ecosystem status"
			size="small"
			extra={
				<Link href="/admin/settings?pane=integrations">
					Integration settings
				</Link>
			}
		>
			<Row gutter={[12, 12]}>
				{items.map((item) => (
					<Col
						key={item.key}
						xs={24}
						sm={12}
						lg={6}
					>
						<Flex
							vertical
							gap={4}
						>
							<Flex
								justify="space-between"
								align="center"
								gap={8}
							>
								<Typography.Text strong>{item.label}</Typography.Text>
								<Tag
									color={layerColor(item.tag)}
									style={{ marginInlineEnd: 0 }}
								>
									{item.tag}
								</Tag>
							</Flex>
							<Typography.Text
								type="secondary"
								style={{ fontSize: 12 }}
							>
								{item.detail}
							</Typography.Text>
						</Flex>
					</Col>
				))}
			</Row>
		</Card>
	);
}

/*
 * Top-level Security & Threat Dashboard (specs/154): shows non-PII daily aggregated counts over 7 or 30 UTC days,
 * scoped strictly to the caller's teams (or the entire instance for super administrators).
 */
export function Security({ superAdmin }: { superAdmin: boolean }) {
	const { location } = useRoute();
	const navigate = useNavigate();
	const params = new URLSearchParams(location.search);
	const days: 7 | 30 = params.get('days') === '30' ? 30 : 7;
	const projectFilter = params.get('project') || null;

	const [data, setData] = useState<SecurityOverviewResponse | null>(null);
	const [loading, setLoading] = useState(true);
	const [failed, setFailed] = useState<string | null>(null);

	const load = useCallback(async () => {
		try {
			const res = await request<SecurityOverviewResponse>(
				'GET',
				`/admin/api/security/overview?days=${String(days)}`
			);
			if (!res.ok) {
				setFailed(res.error.message);
				return;
			}
			setFailed(null);
			setData(res.data);
		} finally {
			setLoading(false);
		}
	}, [days]);

	function reload() {
		setLoading(true);
		void load();
	}

	useEffect(() => {
		void load();
	}, [load]);

	const selectedProject =
		projectFilter && data
			? (data.projects.find((p) => p.projectId === projectFilter) ?? null)
			: null;
	const visibleTotals = selectedProject
		? selectedProject.totals
		: (data?.totals ?? null);
	const visibleNudges = data
		? projectFilter
			? data.nudges.filter((n) => n.projectId === projectFilter)
			: data.nudges
		: [];
	const totalLocal = visibleTotals ? localAttacksTotal(visibleTotals) : 0;
	const totalListed = visibleTotals?.listedAttempts ?? 0;
	const totalRefused = visibleTotals?.listedRefused ?? 0;
	const totalNet = visibleTotals ? networkObservationsTotal(visibleTotals) : 0;
	const totalProxy = visibleTotals ? proxyFactsActionsTotal(visibleTotals) : 0;
	const totalIncidents =
		(visibleTotals?.newSignInAlerts ?? 0) + (visibleTotals?.notMeClicks ?? 0);
	const totalAdaptiveChallenged = visibleTotals?.adaptiveChallenged ?? 0;
	const totalAdaptivePassed = visibleTotals?.adaptivePassed ?? 0;
	const totalAdaptiveFailed = visibleTotals?.adaptiveFailed ?? 0;
	const totalAdaptiveCounted = visibleTotals?.adaptiveCounted ?? 0;
	const allZero =
		totalLocal === 0 &&
		totalListed === 0 &&
		totalNet === 0 &&
		totalProxy === 0 &&
		totalIncidents === 0 &&
		totalAdaptiveChallenged === 0 &&
		totalAdaptiveCounted === 0;

	return (
		<Flex
			vertical
			gap={16}
		>
			<PageHeader
				title="Security"
				description={
					superAdmin
						? 'FoxTrust ecosystem status and non-personal threat totals across this instance (last 30 UTC days kept).'
						: 'Non-personal threat and FoxTrust protection totals across projects your teams own.'
				}
				actions={
					<Space wrap>
						{data && data.projects.length > 0 && (
							<Select
								allowClear
								placeholder="All projects"
								style={{ minWidth: 200 }}
								value={projectFilter ?? undefined}
								options={data.projects.map((p) => ({
									value: p.projectId,
									label: p.name
								}))}
								onChange={(value) =>
									void navigate(securityHref(value || undefined, days))
								}
							/>
						)}
						<Segmented<7 | 30>
							value={days}
							options={[
								{ label: 'Last 7 days', value: 7 },
								{ label: 'Last 30 days', value: 30 }
							]}
							onChange={(next) =>
								void navigate(securityHref(projectFilter ?? undefined, next))
							}
						/>
					</Space>
				}
			/>

			{failed !== null ? (
				<LoadFailed
					reason={failed}
					onRetry={reload}
				/>
			) : null}

			{data?.foxtrust && !projectFilter ? (
				<FoxTrustStatusStrip status={data.foxtrust} />
			) : null}

			{visibleNudges.map((nudge) => (
				<Alert
					key={nudge.id}
					type={nudge.severity === 'warning' ? 'warning' : 'info'}
					showIcon
					title={nudge.message}
					action={
						<Button
							size="small"
							onClick={() => void navigate(nudgeHref(nudge))}
						>
							{nudgeActionLabel(nudge)}
						</Button>
					}
				/>
			))}

			<Row gutter={[16, 16]}>
				<Col
					xs={12}
					lg={6}
				>
					<Card
						loading={loading}
						style={{ height: '100%' }}
					>
						<Statistic
							title="Local attacks detected"
							value={totalLocal}
						/>
					</Card>
				</Col>
				<Col
					xs={12}
					lg={6}
				>
					<Card
						loading={loading}
						style={{ height: '100%' }}
					>
						<Statistic
							title="Attacker-list sign-ins"
							value={totalListed}
						/>
						{totalRefused > 0 ? (
							<Typography.Text
								type="secondary"
								style={{ fontSize: 12, display: 'block', marginTop: 4 }}
							>
								{`${String(totalRefused)} refused`}
							</Typography.Text>
						) : null}
					</Card>
				</Col>
				<Col
					xs={12}
					lg={6}
				>
					<Card
						loading={loading}
						style={{ height: '100%' }}
					>
						<Statistic
							title="Tor / VPN / hosting"
							value={totalNet}
						/>
						{totalProxy > 0 ? (
							<Typography.Text
								type="secondary"
								style={{ fontSize: 12, display: 'block', marginTop: 4 }}
							>
								{`${String(totalProxy)} proxy actions`}
							</Typography.Text>
						) : null}
					</Card>
				</Col>
				<Col
					xs={12}
					lg={6}
				>
					<Card
						loading={loading}
						style={{ height: '100%' }}
					>
						<Statistic
							title="New sign-in alerts"
							value={visibleTotals?.newSignInAlerts ?? 0}
						/>
						{(visibleTotals?.notMeClicks ?? 0) > 0 ? (
							<Typography.Text
								type="secondary"
								style={{ fontSize: 12, display: 'block', marginTop: 4 }}
							>
								{`${String(visibleTotals?.notMeClicks ?? 0)} not me`}
							</Typography.Text>
						) : null}
					</Card>
				</Col>
			</Row>

			<Row gutter={[16, 16]}>
				<Col
					xs={12}
					lg={6}
				>
					<Card
						loading={loading}
						style={{ height: '100%' }}
					>
						<Statistic
							title="Adaptive step-ups"
							value={totalAdaptiveChallenged}
						/>
						{totalAdaptiveCounted > 0 ? (
							<Typography.Text
								type="secondary"
								style={{ fontSize: 12, display: 'block', marginTop: 4 }}
							>
								{`${String(totalAdaptiveCounted)} observed`}
							</Typography.Text>
						) : null}
					</Card>
				</Col>
				<Col
					xs={12}
					lg={6}
				>
					<Card
						loading={loading}
						style={{ height: '100%' }}
					>
						<Statistic
							title="Step-ups passed"
							value={totalAdaptivePassed}
						/>
					</Card>
				</Col>
				<Col
					xs={12}
					lg={6}
				>
					<Card
						loading={loading}
						style={{ height: '100%' }}
					>
						<Statistic
							title="Step-ups failed"
							value={totalAdaptiveFailed}
						/>
					</Card>
				</Col>
				<Col
					xs={12}
					lg={6}
				>
					<Card
						loading={loading}
						style={{ height: '100%' }}
					>
						<Statistic
							title="Email OTP sent"
							value={visibleTotals?.adaptiveEmailOtpSent ?? 0}
						/>
					</Card>
				</Col>
			</Row>

			{!loading && data && allZero ? (
				<Alert
					type="success"
					showIcon
					icon={<SafetyOutlined />}
					title="Monitoring is active — no threat events recorded in this window."
					description="Counters store aggregate numbers only: never IP addresses, emails, accounts, or caller text."
				/>
			) : null}

			{data && !projectFilter ? (
				<Card
					title={`Daily trend (${data.from} — ${data.to})`}
					loading={loading}
				>
					<SecurityTrendChart points={data.daily} />
				</Card>
			) : null}

			{data && data.projects.length > 0 ? (
				<Card
					title="By project"
					loading={loading}
				>
					<Table<ProjectSecurityRow>
						rowKey="projectId"
						size="small"
						pagination={false}
						dataSource={selectedProject ? [selectedProject] : data.projects}
						columns={[
							{
								title: 'Project',
								dataIndex: 'name',
								render: (name: string, row: ProjectSecurityRow) => (
									<Link href={bucketHref(row.projectId)}>{name}</Link>
								)
							},
							{
								title: 'Attacker-list mode',
								dataIndex: 'passwordGuessingMode',
								render: (mode: ProjectSecurityRow['passwordGuessingMode']) => (
									<Tag
										color={
											mode === 'refuse'
												? 'green'
												: mode === 'step_up'
													? 'purple'
													: mode === 'count'
														? 'blue'
														: 'default'
										}
									>
										{mode}
									</Tag>
								)
							},
							{
								title: 'Adaptive MFA',
								dataIndex: 'adaptiveMfaMode',
								render: (mode: ProjectSecurityRow['adaptiveMfaMode']) => (
									<Tag
										color={
											mode === 'step_up'
												? 'purple'
												: mode === 'count'
													? 'blue'
													: 'default'
										}
									>
										{mode}
									</Tag>
								)
							},
							{
								title: 'Step-ups',
								key: 'stepups',
								align: 'right',
								render: (_, row) => (
									<span style={{ whiteSpace: 'nowrap' }}>
										{row.totals.adaptiveChallenged > 0
											? `${String(row.totals.adaptiveChallenged)} (${String(row.totals.adaptivePassed)} ok)`
											: row.totals.adaptiveCounted > 0
												? `${String(row.totals.adaptiveCounted)} obs`
												: 0}
									</span>
								)
							},
							{
								title: 'Local attacks',
								key: 'local',
								align: 'right',
								render: (_, row) => localAttacksTotal(row.totals)
							},
							{
								title: 'Listed attempts',
								key: 'listed',
								align: 'right',
								render: (_, row) => row.totals.listedAttempts
							},
							{
								title: 'Refused',
								key: 'refused',
								align: 'right',
								render: (_, row) => row.totals.listedRefused
							},
							{
								title: 'Tor / VPN / hosting',
								key: 'net',
								align: 'right',
								render: (_, row) => networkObservationsTotal(row.totals)
							},
							{
								title: 'Proxy facts actions',
								key: 'proxy',
								align: 'right',
								render: (_, row) => proxyFactsActionsTotal(row.totals)
							},
							{
								title: 'Alerts',
								key: 'alerts',
								align: 'right',
								render: (_, row) => row.totals.newSignInAlerts
							}
						]}
					/>
				</Card>
			) : null}
		</Flex>
	);
}
