import { useEffect, useState } from 'react';
import { Layout as AntLayout, Alert, Badge, Button, Menu } from 'antd';
import type { MenuProps } from 'antd';
import {
	DatabaseOutlined,
	TeamOutlined,
	ApartmentOutlined,
	SettingOutlined,
	KeyOutlined,
	FileSearchOutlined,
	BugOutlined,
	LineChartOutlined,
	RobotOutlined,
	SafetyOutlined,
	LogoutOutlined
} from '@ant-design/icons';
import { useNavigate, useRoute } from '../frame/router.js';
import { request } from '../frame/request.js';
import { meCan, useMe } from '../frame/me.js';
import { ProjectProvider } from '../frame/project.js';
import { projectNavKeyForRoute } from '../frame/projectNav.js';
import { sectionHref, type PageKey, type Section } from '../frame/routes.js';
import { InstanceOnly, NotFound } from '../frame/states.js';
import { BucketDetail, type BucketTab } from './BucketDetail.js';
import { ProjectSidebar } from './ProjectSidebar.js';
import { AdminGroupPage } from './groups/AdminGroupPage.js';
import { UserPage, type UserTab } from './users/UserPage.js';
import { ProviderPage } from './providers/ProviderPage.js';
import { AdminSignInsPage } from './administrators/AdminSignInsPage.js';
import { OwnAccountDrawer, type OwnAccountTab } from './OwnAccountDrawer.js';
import {
	ConnectionPage,
	type ConnectionTab
} from './provisioning/ConnectionPage.js';
import { UserGroupPage } from './groups/UserGroupPage.js';
import {
	ApplicationPage,
	type ApplicationTab
} from './applications/ApplicationPage.js';
import {
	BehindProxyPage,
	type BehindProxyTab
} from './behind-proxy/BehindProxyPage.js';
import { ApiPage, type ApiTab } from './resources/ApiPage.js';
import { Groups } from './Groups.js';
import { ScopeSwitcher } from './ScopeSwitcher.js';
import { Buckets } from './Buckets.js';
import {
	AdministratorsHome,
	type AdministratorsTab
} from './administrators/AdministratorsHome.js';
import { Settings } from './Settings.js';
import { Keys } from './Keys.js';
import { McpClients } from './McpClients.js';
import { Audit } from './Audit.js';
import { Errors } from './Errors.js';
import { StartPage } from './guide/StartPage.js';
import { Usage } from './Usage.js';
import { UsageBucketHistory } from './UsageBucketHistory.js';
import { Security } from './Security.js';
import { ADMIN_BUCKET_ID } from '../../consts.js';

const { Sider, Header, Content } = AntLayout;

const BUCKET_TABS: Partial<Record<PageKey, BucketTab>> = {
	'bucket.overview': 'overview',
	'bucket.guide': 'guide',
	'bucket.applications': 'applications',
	'bucket.apis': 'apis',
	'bucket.users': 'users',
	'bucket.userGroups': 'userGroups',
	'bucket.signIn': 'signIn',
	'bucket.providers': 'providers',
	'bucket.provisioning': 'provisioning',
	'bucket.outsideServers': 'outsideServers',
	'bucket.connectedServices': 'connectedServices',
	'bucket.keys': 'keys',
	'bucket.activity': 'activity',
	'bucket.migrations': 'migrations',
	'bucket.settings': 'settings'
};

/* The console's own bucket, at home with its accounts (specs/083). */
const ADMINISTRATORS_TABS: Partial<Record<PageKey, AdministratorsTab>> = {
	administrators: 'accounts',
	'administrators.signIn': 'signIn',
	'administrators.providers': 'providers',
	'administrators.applications': 'applications',
	'administrators.activity': 'activity',
	'administrators.settings': 'settings'
};

/* One person in a bucket (specs/082): its own page, beside the bucket's areas rather than inside them. */
const USER_TABS: Partial<Record<PageKey, UserTab>> = {
	'bucket.user': 'profile',
	'bucket.user.signIn': 'signIn',
	'bucket.user.groups': 'groups',
	'bucket.user.activity': 'activity',
	'bucket.user.changes': 'changes'
};

/* One provisioning connection (specs/084); the bare address is its Overview, which the hold email links to. */
const CONNECTION_TABS: Partial<Record<PageKey, ConnectionTab>> = {
	'bucket.connection': 'overview',
	'bucket.connection.setup': 'setup',
	'bucket.connection.settings': 'settings'
};

/* One application (spec 107); the bare address is its Connect tab. */
const APPLICATION_TABS: Partial<Record<PageKey, ApplicationTab>> = {
	'bucket.application': 'connect',
	'bucket.application.settings': 'settings'
};

/* One app behind the operator's proxy (specs/122); the bare address is its Connect tab. */
const BEHIND_PROXY_TABS: Partial<Record<PageKey, BehindProxyTab>> = {
	'bucket.behindProxy': 'connect',
	'bucket.behindProxy.access': 'access',
	'bucket.behindProxy.settings': 'settings'
};

/* One API (specs/132); the bare address is its Connect tab. */
const API_TABS: Partial<Record<PageKey, ApiTab>> = {
	'bucket.api': 'connect',
	'bucket.api.access': 'access',
	'bucket.api.settings': 'settings'
};

/*
 * The console's frame: the sidebar, the header, and whichever page the address names. The page is chosen
 * by the route table (frame/routes.ts), never by state held here, so a link, a reload and the browser's
 * Back all land on the same screen.
 */
/*
 * How many provisioning connections the administrator can see are held (specs/088): a hold means removals are
 * not happening, so it is shown from every page rather than only from its project. Read again on every move
 * between pages, which is when the administrator would look at the menu anyway.
 */
function useHeldConnections(pathname: string): number {
	const [count, setCount] = useState(0);
	useEffect(() => {
		let live = true;
		void request<{ count: number }>(
			'GET',
			'/admin/api/provisioning-holds'
		).then((r) => {
			if (live && r.ok) setCount(r.data.count);
		});
		return () => {
			live = false;
		};
	}, [pathname]);
	return count;
}

/*
 * What a super administrator must not miss about encryption at rest (specs/116 FR-016): stored secrets not
 * encrypted, a keyring not yet backed up, secrets that cannot be opened. Read on every move between pages,
 * like the held connections above; nobody else is asked, since the status is instance-wide.
 */
function useKeyringAttention(
	pathname: string,
	instance: boolean
): string | null {
	const [message, setMessage] = useState<string | null>(null);
	useEffect(() => {
		if (!instance) return;
		let live = true;
		void request<{
			state: string;
			backupConfirmed: unknown;
			unreadableTotal: number;
		}>('GET', '/admin/api/keyring').then((r) => {
			if (!live || !r.ok) return;
			const status = r.data;
			setMessage(
				status.unreadableTotal > 0
					? `${status.unreadableTotal} stored secret(s) cannot be opened with the keyring in use.`
					: status.state === 'none'
						? 'Stored secrets are not encrypted: generate a keyring.'
						: status.state === 'generated-not-applied'
							? 'A keyring was generated but is not in use: supply it to the deployment and restart.'
							: !status.backupConfirmed
								? 'Confirm that the instance keyring is backed up apart from the database.'
								: null
			);
		});
		return () => {
			live = false;
		};
	}, [pathname, instance]);
	return message;
}

export function Layout() {
	const { me } = useMe();
	const can = meCan(me);
	const { resolved, location } = useRoute();
	const navigate = useNavigate();
	const held = useHeldConnections(location.pathname);
	const keyringAttention = useKeyringAttention(location.pathname, can.instance);

	/*
	 * Grouped so an operator can tell their own work from the organisation around it and from the
	 * instance itself, which only a super administrator sees. Offered ⇔ permitted: Audit and Usage are open to
	 * every administrator because each is filtered to their teams rather than refused.
	 */
	const items: MenuProps['items'] = [
		{
			type: 'group',
			label: 'Build',
			children: [
				{
					key: 'projects',
					icon: <DatabaseOutlined />,
					label:
						held > 0 ? (
							<span
								title={`${held} provisioning connection${held === 1 ? ' is' : 's are'} on hold`}
							>
								Projects{' '}
								<Badge
									count={held}
									size="small"
								/>
							</span>
						) : (
							'Projects'
						)
				}
			]
		},
		{
			type: 'group',
			label: 'Organisation',
			children: [
				{ key: 'teams', icon: <ApartmentOutlined />, label: 'Teams' },
				{ key: 'audit', icon: <FileSearchOutlined />, label: 'Audit' },
				/* Every administrator's since specs/091: over the projects their teams own. */
				{ key: 'usage', icon: <LineChartOutlined />, label: 'Usage' },
				/* Every administrator's since specs/154: non-PII counts scoped to their teams. */
				{ key: 'security', icon: <SafetyOutlined />, label: 'Security' },
				/* Every administrator connects an agent here; super-admin controls stay gated (specs/146). */
				{
					key: 'agent-access',
					icon: <RobotOutlined />,
					label: 'Agent access'
				}
			]
		},
		...(can.instance
			? [
					{
						type: 'group' as const,
						label: 'Instance',
						children: [
							{
								key: 'administrators',
								icon: <TeamOutlined />,
								label: 'Administrators'
							},
							{ key: 'settings', icon: <SettingOutlined />, label: 'Settings' },
							{ key: 'keys', icon: <KeyOutlined />, label: 'Keys' },
							{ key: 'faults', icon: <BugOutlined />, label: 'Faults' }
						]
					}
				]
			: [])
	];
	const searchParams = new URLSearchParams(location.search);
	const queryAccount = searchParams.get('account');
	const queryConfirmed = searchParams.get('confirmed');
	const queryLinkError = searchParams.get('linkError');
	const [accountDrawer, setAccountDrawer] = useState<{
		open: boolean;
		tab: OwnAccountTab;
		banner: { type: 'success' | 'warning'; text: string } | null;
	}>(() => ({
		open: queryAccount === 'passkeys',
		tab: queryAccount === 'passkeys' ? 'passkeys' : 'signIns',
		banner:
			queryConfirmed === 'add'
				? {
						type: 'success',
						text: 'Email confirmed. Click Add a passkey below to finish.'
					}
				: queryConfirmed === 'remove'
					? {
							type: 'success',
							text: 'Email confirmed. Click Remove on that passkey to finish.'
						}
					: queryLinkError
						? {
								type: 'warning',
								text: 'That confirmation link expired or was opened in a different browser. Request a new link below.'
							}
						: null
	}));

	const [dismissedQuery, setDismissedQuery] = useState<string | null>(null);
	const queryOpensPasskeys =
		queryAccount === 'passkeys' && dismissedQuery !== location.search;
	const drawerOpen = accountDrawer.open || queryOpensPasskeys;
	const drawerTab: OwnAccountTab = queryOpensPasskeys
		? 'passkeys'
		: accountDrawer.tab;

	async function logout() {
		// Navigate even if the request failed. Leaving the operator on a panel they believe they
		// have left is the worse of the two outcomes: the sign-in redirect re-checks the session
		// either way, so a failed logout surfaces as being asked to sign in again.
		try {
			await fetch('/admin/api/logout', { method: 'POST' });
		} finally {
			window.location.href = '/admin/login';
		}
	}

	function renderPage() {
		if (resolved.kind === 'redirect') return null;
		if (resolved.kind === 'none') return <NotFound />;
		const { route } = resolved;
		if (route.instance && !can.instance) return <InstanceOnly />;
		const administratorsTab = ADMINISTRATORS_TABS[route.key];
		if (administratorsTab) {
			return <AdministratorsHome tab={administratorsTab} />;
		}
		const userTab = USER_TABS[route.key];
		if (userTab) {
			return (
				<UserPage
					key={`${route.params.project ?? ''}/${route.params.user ?? ''}`}
					bucketId={route.params.project ?? ''}
					userId={route.params.user ?? ''}
					tab={userTab}
				/>
			);
		}
		const applicationTab = APPLICATION_TABS[route.key];
		if (applicationTab) {
			return (
				<ApplicationPage
					key={`${route.params.project ?? ''}/${route.params.client ?? ''}`}
					bucketId={route.params.project ?? ''}
					clientId={route.params.client ?? ''}
					tab={applicationTab}
				/>
			);
		}
		const behindProxyTab = BEHIND_PROXY_TABS[route.key];
		if (behindProxyTab) {
			return (
				<BehindProxyPage
					key={`${route.params.project ?? ''}/${route.params.app ?? ''}`}
					bucketId={route.params.project ?? ''}
					appId={route.params.app ?? ''}
					tab={behindProxyTab}
				/>
			);
		}
		const apiTab = API_TABS[route.key];
		if (apiTab) {
			return (
				<ApiPage
					key={`${route.params.project ?? ''}/${route.params.api ?? ''}`}
					bucketId={route.params.project ?? ''}
					identifier={route.params.api ?? ''}
					tab={apiTab}
				/>
			);
		}
		const connectionTab = CONNECTION_TABS[route.key];
		if (connectionTab) {
			return (
				<ConnectionPage
					key={`${route.params.project ?? ''}/${route.params.connection ?? ''}`}
					bucketId={route.params.project ?? ''}
					connectionId={route.params.connection ?? ''}
					tab={connectionTab}
				/>
			);
		}
		if (route.key === 'administrators.signIns') {
			return (
				<AdminSignInsPage
					key={route.params.admin ?? ''}
					adminId={route.params.admin ?? ''}
				/>
			);
		}
		if (
			route.key === 'bucket.provider' ||
			route.key === 'administrators.provider'
		) {
			// The console's own bucket keeps its providers under Administrators (specs/083).
			const bucketId =
				route.key === 'administrators.provider'
					? ADMIN_BUCKET_ID
					: (route.params.project ?? '');
			return (
				<ProviderPage
					key={`${bucketId}/${route.params.provider ?? ''}`}
					bucketId={bucketId}
					providerId={route.params.provider ?? ''}
				/>
			);
		}
		if (route.key === 'bucket.userGroup') {
			return (
				<UserGroupPage
					key={`${route.params.project ?? ''}/${route.params.group ?? ''}`}
					bucketId={route.params.project ?? ''}
					groupId={route.params.group ?? ''}
				/>
			);
		}
		const bucketTab = BUCKET_TABS[route.key];
		if (bucketTab) {
			return (
				<BucketDetail
					key={route.params.project}
					bucketId={route.params.project ?? ''}
					tab={bucketTab}
				/>
			);
		}
		switch (route.key) {
			case 'group':
				return (
					<AdminGroupPage
						key={route.params.team}
						groupId={route.params.team ?? ''}
					/>
				);
			case 'buckets':
				return <Buckets />;
			case 'groups':
				return <Groups currentUserId={me?.userId ?? null} />;
			case 'audit':
				return <Audit />;
			case 'start':
				return <StartPage />;
			case 'usage':
				return <Usage superAdmin={can.instance} />;
			case 'security':
				return <Security superAdmin={can.instance} />;
			case 'usage.bucket':
				return (
					<UsageBucketHistory
						key={route.params.project}
						bucketId={route.params.project ?? ''}
					/>
				);
			case 'settings':
				return <Settings />;
			case 'keys':
				return <Keys />;
			case 'agentAccess':
				return <McpClients superAdmin={can.instance} />;
			case 'faults':
				return <Errors />;
			default:
				return <Buckets />;
		}
	}

	const selected =
		resolved.kind === 'page' && resolved.route.section
			? [resolved.route.section]
			: [];

	const activeProjectId =
		resolved.kind === 'page' &&
		resolved.route.section === 'projects' &&
		typeof resolved.route.params.project === 'string'
			? resolved.route.params.project
			: null;
	const activeProjectNav =
		activeProjectId && resolved.kind === 'page'
			? projectNavKeyForRoute(resolved.route.key)
			: null;

	const frame = (
		<AntLayout style={{ minHeight: '100vh' }}>
			<Sider
				width={240}
				breakpoint="lg"
				collapsedWidth={0}
			>
				{activeProjectId && activeProjectNav && resolved.kind === 'page' ? (
					<ProjectSidebar
						projectId={activeProjectId}
						routeKey={resolved.route.key}
						selectedKey={activeProjectNav}
					/>
				) : (
					<>
						<div style={{ color: '#fff', padding: 16, fontWeight: 600 }}>
							OAuth Admin
						</div>
						{/* A fixed id: the generated one differs between the server render and the hydrate under test. */}
						<Menu
							id="console-menu"
							theme="dark"
							mode="inline"
							selectedKeys={selected}
							items={items}
							onClick={({ key }) => void navigate(sectionHref(key as Section))}
						/>
					</>
				)}
			</Sider>
			<AntLayout>
				<Header
					style={{
						background: '#fff',
						display: 'flex',
						justifyContent: 'flex-end',
						alignItems: 'center',
						gap: 12
					}}
				>
					<ScopeSwitcher />
					{me && (
						<Button
							type="link"
							title="Your account: passkeys and recent sign-ins"
							onClick={() =>
								setAccountDrawer({
									open: true,
									tab: 'passkeys',
									banner: null
								})
							}
						>
							{me.email}
						</Button>
					)}
					<OwnAccountDrawer
						open={drawerOpen}
						initialTab={drawerTab}
						banner={accountDrawer.banner}
						onClose={() => {
							if (queryAccount === 'passkeys') {
								setDismissedQuery(location.search);
							}
							setAccountDrawer((prev) => ({
								...prev,
								open: false,
								banner: null
							}));
						}}
					/>
					<Button
						type="link"
						icon={<LogoutOutlined />}
						onClick={() => void logout()}
					>
						Log out
					</Button>
				</Header>
				{/* Keyed by the active team, so switching team remounts every list rather than leaving
				    half the console on the previous one. */}
				<Content
					key={me?.activeTeamId ?? 'none'}
					style={{ margin: 24 }}
				>
					{keyringAttention && location.pathname !== '/admin/keys' && (
						<Alert
							type="warning"
							showIcon
							style={{ marginBottom: 16 }}
							title={keyringAttention}
							action={
								<Button
									size="small"
									onClick={() => void navigate('/admin/keys')}
								>
									Open Keys
								</Button>
							}
						/>
					)}
					{renderPage()}
				</Content>
			</AntLayout>
		</AntLayout>
	);

	return activeProjectId && activeProjectNav ? (
		<ProjectProvider
			key={activeProjectId}
			bucketId={activeProjectId}
			pathname={location.pathname}
		>
			{frame}
		</ProjectProvider>
	) : (
		frame
	);
}
