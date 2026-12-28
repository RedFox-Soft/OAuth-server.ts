import {
	useEffect,
	useState,
	useSyncExternalStore,
	type ReactNode
} from 'react';
import {
	Alert,
	Button,
	Card,
	Col,
	Descriptions,
	Flex,
	Row,
	Statistic,
	Typography
} from 'antd';
import { Link, useNavigate } from '../frame/router.js';
import { bucketHref, connectionHref } from '../frame/routes.js';
import { request } from '../frame/request.js';
import type { BucketCan } from '../frame/can.js';
import { UNASSIGNED_GROUP_ID, reservedOf } from '../../consts.js';
import type { BucketSummary, BucketView } from './bucketView.js';
import { RecentChanges } from '../frame/RecentChanges.js';
import { BucketPlanCard } from './BucketPlanCard.js';
import { OverviewGuide } from './guide/OverviewGuide.js';
import { ProjectSecurityCard } from './security/ProjectSecurityCard.js';
import { useMe } from '../frame/me.js';

/*
 * A bucket's landing page (specs/081): what needs attention, how to connect an application to it, how people
 * sign in, and how many there are. It reads what the bucket read and the summary already say and edits
 * nothing — every change is one click away on the tab that owns it, so there is never a second editor.
 */

const ADDRESS_FORM: Record<NonNullable<BucketView['addressForm']>, string> = {
	root: "Served at the server's root",
	path: 'A path of the server',
	subdomain: 'A subdomain of the server',
	host: 'A hostname of its own',
	unaddressed: 'No address of its own'
};

interface Attention {
	key: string;
	type: 'error' | 'warning' | 'info';
	title: string;
	action: ReactNode;
}

function subscribeToStorage(onChange: () => void): () => void {
	window.addEventListener('storage', onChange);
	return () => window.removeEventListener('storage', onChange);
}

function readDismissal(key: string): boolean {
	try {
		return window.localStorage.getItem(key) === '1';
	} catch {
		return false;
	}
}

function plural(n: number, one: string, many: string): string {
	return `${String(n)} ${n === 1 ? one : many}`;
}

export function BucketOverview({
	bucket,
	summary,
	summaryFailed,
	can,
	superAdmin,
	groupName,
	onOpenSignIn,
	onChanged
}: {
	bucket: BucketView;
	summary: BucketSummary | null;
	summaryFailed: boolean;
	can: BucketCan;
	superAdmin: boolean;
	groupName: string;
	onOpenSignIn: () => void;
	/* The project moved to another plan; the page reads it and its summary again. */
	onChanged: () => void;
}) {
	const navigate = useNavigate();
	const { me } = useMe();
	const special = reservedOf(bucket._id);
	/*
	 * The connections, for two items: the held one, so the item opens the page that can end the hold (specs/084
	 * US6), and a static token about to expire (specs/088). The list is short; a caller who may not read it gets
	 * neither item, and the summary still says a hold exists.
	 */
	const noticeKey = `foxauth.twoStepNotice.${bucket._id}`;
	// Hidden on the server and in a browser that keeps nothing, so the first paint and the hydration agree.
	const storedDismissal = useSyncExternalStore(
		subscribeToStorage,
		() => readDismissal(noticeKey),
		() => true
	);
	const [dismissedNow, setDismissedNow] = useState(false);
	const twoStepNoticeDismissed = storedDismissal || dismissedNow;
	function dismissTwoStepNotice() {
		setDismissedNow(true);
		try {
			window.localStorage.setItem(noticeKey, '1');
		} catch {
			// A browser that keeps nothing shows the notice again next time; nothing else depends on it.
		}
	}
	const [connections, setConnections] = useState<
		{
			id: string;
			displayName: string;
			hold?: unknown;
			warnings: string[];
			staticToken: { expiresAt: string } | null;
		}[]
	>([]);
	useEffect(() => {
		let live = true;
		void request<typeof connections>(
			'GET',
			`/admin/api/projects/${encodeURIComponent(bucket._id)}/provisioning-connections`
		).then((r) => {
			if (live && r.ok) setConnections(r.data);
		});
		return () => {
			live = false;
		};
	}, [bucket._id]);
	const [activeMigrations, setActiveMigrations] = useState<
		{ id: string; status: string }[]
	>([]);
	useEffect(() => {
		if (special || !can.edit || bucket.deletion) return;
		let live = true;
		void request<{ jobs: { id: string; status: string }[] }>(
			'GET',
			`/admin/api/projects/${encodeURIComponent(bucket._id)}/migrations?limit=10`
		).then((r) => {
			if (!live || !r.ok) return;
			const open = r.data.jobs.filter(
				(j) =>
					j.status === 'planned' ||
					j.status === 'running' ||
					j.status === 'completed_with_errors' ||
					j.status === 'failed'
			);
			setActiveMigrations(open);
		});
		return () => {
			live = false;
		};
	}, [bucket._id, special, can.edit, bucket.deletion]);
	const heldId = connections.find((c) => c.hold)?.id ?? null;
	const expiring = connections.filter(
		(c) =>
			c.warnings.includes('static_token_expiring') ||
			c.warnings.includes('static_token_expired')
	);
	const settingsHref = bucketHref(bucket._id, 'settings');
	const applications = bucket.applications ?? 0;
	const apis = bucket.apis ?? 0;

	/* In the order of FR-003: what stops people first, what only looks odd last. */
	const attention: Attention[] = [];
	/*
	 * Since specs/126 a person who set up an authenticator app is asked for it at every password sign-in, so people who
	 * set one up while the project required one, and are no longer asked, are asked again after the upgrade. Said once,
	 * until the viewer dismisses it; the dismissal is this browser's convenience, never the project's state.
	 */
	const enrolled =
		summary && !bucket.totpRequired && bucket.passwordLogin
			? summary.users - summary.withoutAuthenticator
			: 0;
	if (enrolled > 0 && !twoStepNoticeDismissed) {
		attention.push({
			key: 'two-step',
			type: 'info',
			title: `${plural(enrolled, 'person has', 'people have')} an authenticator app. Since this version they are asked for a code at every password sign-in, even though this project does not require one.`,
			action: (
				<Flex gap={8}>
					<Button
						size="small"
						onClick={() =>
							void navigate(
								`${bucketHref(bucket._id, 'users')}?authenticator=yes`
							)
						}
					>
						See them
					</Button>
					<Button
						size="small"
						type="text"
						onClick={dismissTwoStepNotice}
					>
						Dismiss
					</Button>
				</Flex>
			)
		});
	}
	if (summary && summary.held > 0) {
		attention.push({
			key: 'held',
			type: 'error',
			title: `${plural(summary.held, 'provisioning connection is', 'provisioning connections are')} holding a mass deprovisioning.`,
			action: (
				<Button
					size="small"
					onClick={() =>
						void navigate(
							heldId
								? connectionHref(bucket._id, heldId)
								: bucketHref(bucket._id, 'provisioning')
						)
					}
				>
					{heldId ? 'Review the hold' : 'Open Provisioning'}
				</Button>
			)
		});
	}
	for (const c of expiring) {
		const expired = c.warnings.includes('static_token_expired');
		attention.push({
			key: `token-${c.id}`,
			type: expired ? 'error' : 'warning',
			title: expired
				? `The static token of ${c.displayName} has expired: the directory's requests are refused.`
				: `The static token of ${c.displayName} expires ${c.staticToken ? new Date(c.staticToken.expiresAt).toLocaleDateString() : 'soon'}. Replace it: the current one keeps working until the directory uses the new one.`,
			action: (
				<Button
					size="small"
					onClick={() => void navigate(connectionHref(bucket._id, c.id))}
				>
					Open connection
				</Button>
			)
		});
	}
	if (bucket.address && !bucket.address.requestsArrived) {
		attention.push({
			key: 'host',
			type: 'warning',
			/*
			 * A subdomain has no record of its own to create: the instance's wildcard covers every one, so
			 * asking for a per-project record would send the operator to do something that cannot help.
			 */
			title: bucket.address.dnsRecord.shared
				? `No request has reached ${bucket.address.host} yet. It is reached through this instance's wildcard DNS record ${bucket.address.dnsRecord.name} and its certificate, which must exist for any subdomain project to answer.`
				: `No request has reached ${bucket.address.host} yet. Create the DNS record so applications can reach it.`,
			action: (
				<Button
					size="small"
					onClick={() => void navigate(settingsHref)}
				>
					See DNS record
				</Button>
			)
		});
	}
	if (
		bucket.emailVerificationRequired &&
		summary &&
		!summary.mailDeliveryConfigured
	) {
		attention.push({
			key: 'mail',
			type: 'warning',
			title: `Email verification is required, but this server cannot send email. ${summary.unverified > 0 ? `${plural(summary.unverified, 'unverified user cannot', 'unverified users cannot')} sign in.` : 'Anyone who signs up will not be able to verify their address.'}`,
			action: can.editSettings ? (
				<Button
					size="small"
					onClick={onOpenSignIn}
				>
					Change sign-in
				</Button>
			) : null
		});
	}
	if (bucket.totpRequired && !bucket.passwordLogin) {
		attention.push({
			key: 'totp',
			type: 'info',
			title:
				'An authenticator app is required, but password sign-in is off, so the requirement does nothing.',
			action: can.editSettings ? (
				<Button
					size="small"
					onClick={onOpenSignIn}
				>
					Change sign-in
				</Button>
			) : null
		});
	}
	if (superAdmin && bucket.ownerTeamId === UNASSIGNED_GROUP_ID && !special) {
		attention.push({
			key: 'system',
			type: 'info',
			title:
				'This project belongs to the System team, so no customer team manages it.',
			action: (
				<Button
					size="small"
					onClick={() => void navigate(settingsHref)}
				>
					Move to team…
				</Button>
			)
		});
	}
	if (bucket.addressForm === 'unaddressed') {
		attention.push({
			key: 'address',
			type: 'warning',
			title:
				'This project has no address of its own, so no application can sign in to it.',
			action: (
				<Button
					size="small"
					onClick={() => void navigate(settingsHref)}
				>
					Open Settings
				</Button>
			)
		});
	}
	if (!special && can.edit && !bucket.deletion && activeMigrations.length > 0) {
		const hasProblem = activeMigrations.some(
			(j) => j.status === 'failed' || j.status === 'completed_with_errors'
		);
		attention.push({
			key: 'migrations',
			type: hasProblem ? 'warning' : 'info',
			title: hasProblem
				? `${plural(activeMigrations.length, 'migration job needs', 'migration jobs need')} attention.`
				: `${plural(activeMigrations.length, 'migration is', 'migrations are')} in progress or planned.`,
			action: (
				<Button
					size="small"
					onClick={() => void navigate(bucketHref(bucket._id, 'migrations'))}
				>
					Open Migrations
				</Button>
			)
		});
	}

	const copyable = (value: string | null | undefined) =>
		value ? (
			<Typography.Text
				code
				copyable
			>
				{value}
			</Typography.Text>
		) : (
			<Typography.Text type="secondary">None</Typography.Text>
		);

	const verification = bucket.emailVerificationRequired
		? `Required · ${bucket.verificationMethod === 'code' ? 'code' : 'link'}`
		: 'Not required';

	const numbers: { title: string; value: number; href: string }[] = summary
		? [
				{
					title: 'Users',
					value: summary.users,
					href: bucketHref(bucket._id, 'users')
				},
				{
					title: 'Groups',
					value: summary.groups,
					href: bucketHref(bucket._id, 'groups')
				},
				{
					title: 'Provisioning connections',
					value: summary.connections,
					href: bucketHref(bucket._id, 'provisioning')
				},
				...(summary.activeThisMonth !== undefined && can.readActivity
					? [
							{
								title: 'Active this month',
								value: summary.activeThisMonth,
								href: bucketHref(bucket._id, 'activity')
							}
						]
					: [])
			]
		: [];

	return (
		<Flex
			vertical
			gap={16}
		>
			{attention.map((item) => (
				<Alert
					key={item.key}
					type={item.type}
					showIcon
					title={item.title}
					action={item.action}
				/>
			))}

			{!special && applications === 0 && (
				<OverviewGuide
					bucket={bucket}
					summary={summary}
					can={can}
					superAdmin={superAdmin}
					features={me?.features}
				/>
			)}

			{!special &&
				can.edit &&
				!bucket.deletion &&
				applications === 0 &&
				activeMigrations.length === 0 &&
				(summary === null || summary.users === 0) && (
					<Alert
						type="info"
						showIcon
						title="Migrating an existing project?"
						description="Import users, applications, APIs, groups, and temporary verification keys from Keycloak, Auth0, AWS Cognito, Clerk, Firebase Auth, CSV, or another FoxAuth project with dry-run review and GO/NO-GO checks."
						action={
							<Button
								size="small"
								onClick={() =>
									void navigate(bucketHref(bucket._id, 'migrations'))
								}
							>
								Open Migrations
							</Button>
						}
					/>
				)}

			<Row gutter={[16, 16]}>
				<Col
					xs={24}
					lg={14}
				>
					<Card title="Connection details">
						<Descriptions
							column={1}
							size="small"
							items={[
								{
									key: 'issuer',
									label: 'Issuer URL',
									children: copyable(bucket.issuer)
								},
								{
									key: 'discovery',
									label: 'Discovery URL',
									children: copyable(bucket.discoveryUrl)
								},
								{
									key: 'form',
									label: 'Address',
									children: bucket.addressForm
										? ADDRESS_FORM[bucket.addressForm]
										: '—'
								},
								{ key: 'team', label: 'Owning team', children: groupName },
								{
									key: 'holds',
									label: 'Holds',
									children: (
										<Flex
											wrap
											gap={8}
											align="center"
										>
											<Link href={bucketHref(bucket._id, 'applications')}>
												{plural(applications, 'application', 'applications')}
											</Link>
											<Link href={bucketHref(bucket._id, 'apis')}>
												{plural(apis, 'API', 'APIs')}
											</Link>
										</Flex>
									)
								},
								{
									key: 'created',
									label: 'Created',
									children: new Date(bucket.createdAt).toLocaleDateString()
								}
							]}
						/>
					</Card>
				</Col>
				<Col
					xs={24}
					lg={10}
				>
					<Card
						title="Sign-in at a glance"
						extra={
							can.editSettings ? (
								<Button
									type="link"
									onClick={onOpenSignIn}
								>
									Change
								</Button>
							) : null
						}
					>
						<Descriptions
							column={1}
							size="small"
							items={[
								{
									key: 'password',
									label: 'Password sign-in',
									children: bucket.passwordLogin ? 'On' : 'Off'
								},
								{
									key: 'totp',
									label: 'Second factor',
									children: bucket.totpRequired
										? 'Required for password sign-in'
										: 'Not required'
								},
								{
									key: 'signup',
									label: 'Self-service sign-up',
									children: bucket.registrationOpen ? 'Open' : 'Closed'
								},
								{
									key: 'verification',
									label: 'Email verification',
									children: verification
								},
								{
									key: 'providers',
									label: 'Identity providers',
									children: summary
										? `${String(summary.providers.enabled)} enabled, ${String(summary.providers.creating)} create accounts`
										: '—'
								}
							]}
						/>
					</Card>
				</Col>
			</Row>

			{summary?.plan && (
				<BucketPlanCard
					bucketId={bucket._id}
					bucketName={bucket.name}
					plan={summary.plan}
					canSetPlan={can.setPlan}
					onChanged={onChanged}
				/>
			)}

			{special !== 'administrators' && can.read && (
				<ProjectSecurityCard bucketId={bucket._id} />
			)}

			{summaryFailed && (
				<Alert
					type="warning"
					showIcon
					title="The project's numbers could not be read. Reload to try again."
				/>
			)}
			{numbers.length > 0 && (
				<Row gutter={[16, 16]}>
					{numbers.map((n) => (
						<Col
							key={n.title}
							xs={12}
							md={6}
						>
							<Card size="small">
								<Link href={n.href}>
									<Statistic
										title={n.title}
										value={n.value}
									/>
								</Link>
							</Card>
						</Col>
					))}
				</Row>
			)}

			{(can.edit || superAdmin) && (
				<RecentChanges
					title="Recent changes"
					params={{ project: bucket._id }}
					empty="No changes recorded for this project yet."
				/>
			)}
		</Flex>
	);
}
