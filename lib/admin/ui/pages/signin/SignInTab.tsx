import { useCallback, useEffect, useState, type ReactNode } from 'react';
import {
	Alert,
	Button,
	Card,
	Col,
	Descriptions,
	Flex,
	Row,
	Segmented,
	Switch,
	Typography
} from 'antd';
import type { FederationProvider } from '../../../../federation/types.js';
import { ADMIN_BUCKET_ID, DEFAULT_BUCKET_ID } from '../../../consts.js';
import { Link, useLeaveGuard } from '../../frame/router.js';
import {
	applicationHref,
	behindProxyHref,
	bucketHref
} from '../../frame/routes.js';
import { request } from '../../frame/request.js';
import { useFeedback } from '../../frame/feedback.js';
import { useSignInSave } from './useSignInSave.js';
import type { BucketCan } from '../../frame/can.js';
import { SaveBar } from '../../settings/SaveBar.js';
import type { Change } from '../../settings/model.js';
import type { BucketSummary, BucketView } from '../bucketView.js';
import { SignInPreview } from './SignInPreview.js';
import { PasswordGuessingCard } from './PasswordGuessingCard.js';
import { AdaptiveMfaCard } from './AdaptiveMfaCard.js';

/* The five settings that decide how people get into a bucket. */
interface Policy {
	passwordLogin: boolean;
	totpRequired: boolean;
	/* Whether people may turn on two-step verification themselves (specs/126); absent on the project means yes. */
	totpSelfService: boolean;
	/* Whether people are emailed about a sign-in from a new network or browser (specs/138); absent: on only here for administrators. */
	newSignInAlerts: boolean;
	/* Whether people may sign in with a passkey and add their own (specs/139, specs/144); absent means off. */
	passkeyLogin: boolean;
	/* Whether people are offered a passkey after a password sign-in (specs/141); absent means on. */
	passkeyOffer: boolean;
	/* Opt-in self-service passkey recovery via email link (specs/145); absent means off. */
	passkeyRecovery: boolean;
	/* Project-wide adoption campaign ("Ask everyone to create a passkey", specs/145); absent means off. */
	passkeyRequired: boolean;
	/* Opt-in passkey creation for provider-only users (specs/145); absent means off. */
	passkeyForFederated: boolean;
	/* Whether signing in to the console and MCP requires a passkey (specs/144); administrators' project only. */
	consolePasskeyRequired: boolean;
	registrationOpen: boolean;
	emailVerificationRequired: boolean;
	verificationMethod: 'link' | 'code';
}

const LABELS: Record<keyof Policy, string> = {
	passwordLogin: 'Password sign-in',
	totpRequired: 'Require an authenticator app',
	totpSelfService: 'Let people turn on two-step verification themselves',
	newSignInAlerts: 'Email about sign-ins from a new network or browser',
	passkeyLogin: 'Passkeys',
	passkeyOffer: 'Offer a passkey after a password sign-in',
	passkeyRecovery: 'Allow self-service passkey recovery',
	passkeyRequired: 'Ask everyone to create a passkey',
	passkeyForFederated: 'Allow passkeys for identity-provider users',
	consolePasskeyRequired: 'Require a passkey to sign in to the console',
	registrationOpen: 'Self-service sign-up',
	emailVerificationRequired: 'Require a verified email address',
	verificationMethod: 'Verification method'
};

export function policyOf(bucket: BucketView): Policy {
	return {
		passwordLogin: bucket.passwordLogin,
		totpRequired: bucket.totpRequired,
		totpSelfService: bucket.totpSelfService !== false,
		newSignInAlerts: bucket.newSignInAlerts ?? bucket._id === ADMIN_BUCKET_ID,
		passkeyLogin: bucket.passkeyLogin === true,
		passkeyOffer: bucket.passkeyOffer !== false,
		passkeyRecovery: bucket.passkeyRecovery === true,
		passkeyRequired: bucket.passkeyRequired === true,
		passkeyForFederated: bucket.passkeyForFederated === true,
		consolePasskeyRequired: bucket.consolePasskeyRequired === true,
		registrationOpen: bucket.registrationOpen,
		emailVerificationRequired: bucket.emailVerificationRequired,
		verificationMethod: bucket.verificationMethod
	};
}

/* A key for the tab, so a saved bucket remounts it with the stored values as the new starting point. */
export function signInKey(bucket: BucketView): string {
	return JSON.stringify(policyOf(bucket));
}

/* What turning password sign-in off or requiring passkeys for the console would do (GET /admin/api/admins/sign-in-readiness). */
interface SignInReadiness {
	mailDeliveryConfigured?: boolean;
	signedInWith: string | null;
	signedInWithPasskey?: boolean;
	callerHasPasskey?: boolean;
	callerLinkedAt: string[];
	reachableSuperAdministrators: number;
	reachablePasskeySuperAdministrators?: number;
	unlinkedAdministrators: { id: string; email: string }[];
	administratorsWithoutPasskey?: { id: string; email: string }[];
}

function plural(n: number, one: string, many: string): string {
	return `${n.toLocaleString()} ${n === 1 ? one : many}`;
}

/* One setting: its name and control on a line, what people experience under it, then anything it needs said. */
function Setting({
	title,
	control,
	effect,
	children
}: {
	title: string;
	control: ReactNode;
	effect: ReactNode;
	children?: ReactNode;
}) {
	return (
		<Flex
			vertical
			gap={6}
		>
			<Flex
				justify="space-between"
				align="center"
				gap={12}
				wrap
			>
				<Typography.Text strong>{title}</Typography.Text>
				{control}
			</Flex>
			<Typography.Text type="secondary">{effect}</Typography.Text>
			{children}
		</Flex>
	);
}

/*
 * How people get into a bucket (specs/083), on a tab of its own rather than in a dialog that answered after the
 * fact. Every switch says what the people in the bucket will experience; what the server would refuse is shown
 * unavailable, with the reason and the way out, before anyone tries; and a change that tightens who can get
 * in is sent once to learn its cost — the server answers with counts — and saved only when those counts are
 * confirmed. The same tab serves the console's own bucket, whose guards protect the only surface that could
 * undo a mistake there.
 */
export function SignInTab({
	bucket,
	summary,
	summaryFailed,
	can,
	consoleBucket = false,
	onSaved
}: {
	bucket: BucketView;
	summary: BucketSummary | null;
	summaryFailed: boolean;
	can: BucketCan;
	consoleBucket?: boolean;
	onSaved: () => void;
}) {
	const base = `/admin/api/projects/${encodeURIComponent(bucket._id)}`;
	const feedback = useFeedback();
	const baseline = policyOf(bucket);
	const [draft, setDraft] = useState<Policy>(baseline);
	const [saving, setSaving] = useState(false);
	/*
	 * Both stay on the tab until something changes: a refusal explains a rule about the whole bucket, and an
	 * advisory says what a saved setting does not yet do. A toast is gone before either has been read.
	 */
	const [refusal, setRefusal] = useState<string | null>(null);
	const [advisory, setAdvisory] = useState<string | null>(null);
	const [providers, setProviders] = useState<FederationProvider[] | null>(null);
	const [readiness, setReadiness] = useState<SignInReadiness | null>(null);
	const [selfVerified, setSelfVerified] = useState(true);
	const [sending, setSending] = useState(false);
	const [contextLoading, setContextLoading] = useState(true);

	// Every state write follows an await, so the mount effect calls this without setting `contextLoading` first.
	const fetchContext = useCallback(async () => {
		try {
			const [p, r, me] = await Promise.all([
				request<FederationProvider[]>('GET', `${base}/federation`),
				consoleBucket
					? request<SignInReadiness>(
							'GET',
							'/admin/api/admins/sign-in-readiness'
						)
					: Promise.resolve(null),
				consoleBucket
					? request<{ verified?: boolean }>('GET', '/admin/api/me')
					: Promise.resolve(null)
			]);
			if (p.ok) setProviders(p.data);
			if (r?.ok) setReadiness(r.data);
			if (me?.ok) setSelfVerified(me.data.verified === true);
		} finally {
			setContextLoading(false);
		}
	}, [base, consoleBucket]);
	useEffect(() => {
		void fetchContext();
	}, [fetchContext]);

	const keys = Object.keys(LABELS) as (keyof Policy)[];
	const dirty = keys.filter((key) => draft[key] !== baseline[key]);
	useLeaveGuard(dirty.length > 0, dirty.length);
	const changes: Change[] = dirty.map((key) => ({
		key,
		label: LABELS[key],
		group: 'sign-in',
		from: baseline[key],
		to: draft[key]
	}));

	function set<K extends keyof Policy>(key: K, value: Policy[K]) {
		setRefusal(null);
		setDraft((d) => ({ ...d, [key]: value }));
	}

	const send = useSignInSave(bucket._id, bucket.name);

	async function save(): Promise<void> {
		setSaving(true);
		try {
			setAdvisory(null);
			const outcome = await send(
				Object.fromEntries(dirty.map((key) => [key, draft[key]]))
			);
			if (outcome.kind === 'saved') {
				if (outcome.advisory) setAdvisory(outcome.advisory);
				onSaved();
			} else if (outcome.kind === 'refused') {
				setRefusal(outcome.message);
			}
		} finally {
			setSaving(false);
		}
	}

	async function onVerifySelf() {
		setSending(true);
		try {
			const result = await request<{
				alreadyVerified?: boolean;
				codeUrl?: string;
			}>('POST', '/admin/api/me/verification');
			if (!result.ok) {
				feedback.refused(result);
				return;
			}
			if (result.data.alreadyVerified) {
				setSelfVerified(true);
				return;
			}
			if (result.data.codeUrl) {
				window.open(result.data.codeUrl, '_blank', 'noopener');
				feedback.done(
					'Verification code sent. Enter the code from your email on the page that opened.'
				);
			} else {
				feedback.done(
					'Verification link sent. Follow it from your inbox, then reload this page.'
				);
			}
		} finally {
			setSending(false);
		}
	}

	const editable = can.editSettings;
	const enabled = (providers ?? []).filter((p) => p.enabled);
	const creating = enabled.filter((p) => p.provisioning === 'jit');
	const providersHref = consoleBucket
		? '/admin/administrators/identity-providers'
		: bucketHref(bucket._id, 'identity-providers');
	const counts = summary;
	const defaultBucket = bucket._id === DEFAULT_BUCKET_ID;
	const applicationsLine =
		defaultBucket && counts?.applications !== undefined
			? `This changes sign-in for ${plural(counts.applications, 'application', 'applications')}.`
			: null;
	const mailReady = summary?.mailDeliveryConfigured !== false;
	const adminMailReady = readiness?.mailDeliveryConfigured ?? mailReady;
	const provedByProvider =
		readiness !== null &&
		readiness.signedInWith !== null &&
		readiness.callerLinkedAt.includes(readiness.signedInWith);
	const provedByPasskey =
		readiness !== null &&
		draft.passkeyLogin &&
		readiness.callerHasPasskey === true &&
		readiness.signedInWithPasskey === true &&
		adminMailReady;
	const mayTurnPasswordsOff = provedByProvider || provedByPasskey;
	const people = consoleBucket ? 'administrators' : 'people';

	/* Why a switch cannot move in the direction it would now move, or null. */
	const passkeyOnlyReady =
		draft.passkeyLogin &&
		mailReady &&
		(draft.registrationOpen || (counts?.passkeyHolders ?? 0) > 0);
	const passwordBlock = !draft.passwordLogin
		? null
		: consoleBucket
			? mayTurnPasswordsOff
				? null
				: draft.passkeyLogin
					? !adminMailReady
						? 'Configure mail delivery first before turning password sign-in off with passkeys.'
						: "To turn it off, sign in with your passkey or through one of this project's identity providers first."
					: "To turn it off, sign in through one of this project's identity providers first. That proves another way in works before this one closes."
			: providers !== null && enabled.length === 0 && !passkeyOnlyReady
				? !draft.passkeyLogin
					? 'Enable an identity provider or passkeys first, otherwise nobody could sign in.'
					: !mailReady
						? 'Configure mail delivery first before going passwordless with passkeys.'
						: 'Open self-service sign-up or wait until at least one user has a passkey before turning password sign-in off.'
				: null;
	const verificationBlock = draft.emailVerificationRequired
		? null
		: !mailReady
			? "This server can't send email yet. An instance administrator must configure mail delivery."
			: consoleBucket && !selfVerified
				? 'Verify your own address first, so the requirement can never lock you out.'
				: null;

	function note(text: string, type: 'info' | 'warning' = 'info') {
		return (
			<Alert
				type={type}
				showIcon
				title={text}
				description={applicationsLine ?? undefined}
			/>
		);
	}

	const countsUnavailable = summaryFailed ? (
		<Typography.Text type="secondary">
			Counts are unavailable right now; the server states them when you save.
		</Typography.Text>
	) : null;

	/*
	 * The page people meet, beside the switches that decide it (specs/091): the draft for an editor, the stored
	 * settings for anyone who can only read them. Below the switches on a narrow window.
	 */
	const preview = (
		<SignInPreview
			bucketId={bucket._id}
			service={bucket.shownName ?? bucket.displayName ?? ''}
			draft={editable ? draft : baseline}
			providers={providers}
			federationOn={summary ? summary.federationEnabled : null}
			loading={contextLoading || (summary === null && !summaryFailed)}
		/>
	);
	const besidePreview = (content: ReactNode) => (
		<Row gutter={[16, 16]}>
			<Col
				xs={24}
				xl={14}
			>
				{content}
			</Col>
			<Col
				xs={24}
				xl={10}
			>
				{preview}
			</Col>
		</Row>
	);

	if (!editable) {
		const yes = (v: boolean) => (v ? 'On' : 'Off');
		return besidePreview(
			<Flex
				vertical
				gap={16}
			>
				<Alert
					type="info"
					showIcon
					title={
						consoleBucket
							? 'Only super administrators can change how administrators sign in.'
							: 'Only members of the team that owns this project can change how people sign in.'
					}
				/>
				<Card>
					<Descriptions
						column={1}
						items={[
							{
								key: 'password',
								label: LABELS.passwordLogin,
								children: yes(baseline.passwordLogin)
							},
							{
								key: 'providers',
								label: 'Identity providers',
								children: `${String(enabled.length)} enabled`
							},
							...(consoleBucket
								? []
								: [
										{
											key: 'passkeys',
											label: LABELS.passkeyLogin,
											children: yes(baseline.passkeyLogin)
										}
									]),
							{
								key: 'totp',
								label: LABELS.totpRequired,
								children: yes(baseline.totpRequired)
							},
							{
								key: 'signup',
								label: LABELS.registrationOpen,
								children: baseline.registrationOpen ? 'Open' : 'Closed'
							},
							{
								key: 'verification',
								label: LABELS.emailVerificationRequired,
								children: baseline.emailVerificationRequired
									? `Required · ${baseline.verificationMethod === 'code' ? '6-digit code' : 'link'}`
									: 'Not required'
							}
						]}
					/>
				</Card>
			</Flex>
		);
	}

	return besidePreview(
		<Flex
			vertical
			gap={16}
		>
			{refusal !== null && (
				<Alert
					type="error"
					showIcon
					title={refusal}
					closable={{ onClose: () => setRefusal(null) }}
				/>
			)}
			{advisory !== null && (
				<Alert
					type="warning"
					showIcon
					title="Saved, with a warning"
					description={advisory}
				/>
			)}

			<Card title="Ways to sign in">
				<Flex
					vertical
					gap={20}
				>
					<Setting
						title={LABELS.passwordLogin}
						control={
							<Switch
								aria-label={LABELS.passwordLogin}
								checked={draft.passwordLogin}
								disabled={passwordBlock !== null}
								onChange={(on) => set('passwordLogin', on)}
							/>
						}
						effect={
							draft.passwordLogin
								? `${consoleBucket ? 'Administrators' : 'People'} sign in with their email and a password. ${consoleBucket ? 'Password reset uses' : 'Password reset and self-service sign-up use'} this too.`
								: draft.passkeyLogin
									? `${consoleBucket ? 'Administrators' : 'People'} sign in with a passkey${enabled.length > 0 ? ' or an identity provider' : ''}; passwords and password reset are off.`
									: `${consoleBucket ? 'Administrators' : 'People'} sign in only through an identity provider; password reset${consoleBucket ? ' is' : ' and self-service sign-up are'} unavailable.`
						}
					>
						{passwordBlock && (
							<Typography.Text type="warning">
								{passwordBlock}{' '}
								{!consoleBucket && (
									<Link href={providersHref}>Identity providers →</Link>
								)}
							</Typography.Text>
						)}
						{baseline.passwordLogin &&
							!draft.passwordLogin &&
							(consoleBucket
								? readiness &&
									note(
										draft.passkeyLogin
											? (readiness.administratorsWithoutPasskey?.length ??
													0) === 0
												? 'Every administrator has a passkey.'
												: `Administrators without a passkey or linked provider will not be able to sign in.`
											: readiness.unlinkedAdministrators.length === 0
												? 'Every administrator has a linked identity.'
												: `These administrators have no linked identity and could no longer sign in: ${readiness.unlinkedAdministrators.map((a) => a.email).join(', ')}.`,
										'warning'
									)
								: draft.passkeyLogin
									? counts?.withoutPasskey !== undefined &&
										note(
											`${counts.withoutPasskey.toLocaleString()} of ${plural(counts.users, 'user has', 'users have')} no working passkey. Saving shows the exact list of people left with no way in.`,
											'warning'
										)
									: counts?.withoutEnabledLink !== undefined &&
										note(
											`${counts.withoutEnabledLink.toLocaleString()} of ${plural(counts.users, 'user has', 'users have')} no account at an enabled identity provider and could no longer sign in.`,
											'warning'
										))}
						{baseline.passwordLogin &&
							!draft.passwordLogin &&
							countsUnavailable}
					</Setting>
					<Flex
						justify="space-between"
						align="center"
						gap={12}
						wrap
					>
						<div>
							<Typography.Text strong>Identity providers</Typography.Text>
							<br />
							<Typography.Text type="secondary">
								{contextLoading
									? '…'
									: enabled.length === 0
										? 'None enabled.'
										: `${String(enabled.length)} enabled: ${enabled.map((p) => p.displayName).join(', ')}${creating.length > 0 ? ` · ${plural(creating.length, 'creates', 'create')} accounts` : ''}`}
							</Typography.Text>
						</div>
						<Link href={providersHref}>Manage →</Link>
					</Flex>
					{/*
					 * Passkeys (specs/139, specs/144): available on ordinary projects and on the administrators' project.
					 * Turning them on is refused at an IP address and only warned about over plain http, as the server
					 * decides; the project read says which.
					 */}
					<Setting
						title={LABELS.passkeyLogin}
						control={
							<Switch
								aria-label={LABELS.passkeyLogin}
								checked={draft.passkeyLogin}
								disabled={
									(!draft.passkeyLogin && bucket.passkeysPossible === false) ||
									(draft.passkeyLogin &&
										consoleBucket &&
										draft.consolePasskeyRequired) ||
									(draft.passkeyLogin &&
										!consoleBucket &&
										draft.passkeyRequired)
								}
								onChange={(on) => set('passkeyLogin', on)}
							/>
						}
						effect={
							draft.passkeyLogin
								? consoleBucket
									? 'Administrators can sign in with a passkey, and add passkeys from their email menu in the console header. A passkey checks a fingerprint, face or screen lock, so it counts as two-step sign-in.'
									: 'People can sign in with a passkey, and add passkeys on their own Sign-in and security page. A passkey checks a fingerprint, face or screen lock, so it counts as two-step sign-in.'
								: `Passkeys are not offered or accepted. Passkeys ${people} already have are kept.`
						}
					>
						{!draft.passkeyLogin && bucket.passkeysPossible === false && (
							<Typography.Text type="warning">
								Passkeys need this instance at a domain name over HTTPS (its
								address is {bucket.issuer ?? 'not a domain name'}).
							</Typography.Text>
						)}
						{draft.passkeyLogin && bucket.passkeysNeedHttps === true && (
							<Typography.Text type="warning">
								Browsers won&apos;t offer passkeys until this instance is served
								over HTTPS.
							</Typography.Text>
						)}
						{draft.passkeyLogin && !mailReady && (
							<Typography.Text type="warning">
								{consoleBucket ? 'Administrators' : 'People'} can&apos;t add
								passkeys until email is set up.
							</Typography.Text>
						)}
						{draft.passkeyLogin &&
							consoleBucket &&
							draft.consolePasskeyRequired && (
								<Typography.Text type="secondary">
									Turn off the console passkey requirement below before turning
									passkeys off.
								</Typography.Text>
							)}
						{draft.passkeyLogin && !consoleBucket && draft.passkeyRequired && (
							<Typography.Text type="secondary">
								Turn off &ldquo;Ask everyone to create a passkey&rdquo; below
								before turning passkeys off.
							</Typography.Text>
						)}
						{/*
						 * Who holds a passkey that signs in at this address (specs/140, specs/144), and, before anyone can,
						 * that passkeys are tied to the instance's address for a project at its root or at a path.
						 */}
						{counts?.passkeyHolders !== undefined &&
							(bucket.passkeyLogin ? (
								<Typography.Text type="secondary">
									{counts.passkeyHolders.toLocaleString()} of{' '}
									{plural(
										counts.users,
										consoleBucket ? 'administrator has' : 'person has',
										consoleBucket ? 'administrators have' : 'people have'
									)}{' '}
									a passkey.
								</Typography.Text>
							) : counts.passkeyHolders > 0 ? (
								<Typography.Text type="secondary">
									{plural(
										counts.passkeyHolders,
										consoleBucket
											? 'administrator has passkeys'
											: 'person has passkeys',
										consoleBucket
											? 'administrators have passkeys'
											: 'people have passkeys'
									)}
									, which don&apos;t work while passkeys are off.
								</Typography.Text>
							) : !consoleBucket &&
							  (bucket.addressForm === 'root' ||
									bucket.addressForm === 'path' ||
									bucket.addressForm === 'unaddressed') &&
							  bucket.issuer ? (
								<Typography.Text type="secondary">
									Passkeys are tied to this project&apos;s address,{' '}
									{new URL(bucket.issuer).hostname}. If you plan to give the
									project an address of its own, do it before people create
									passkeys.
								</Typography.Text>
							) : null)}
					</Setting>
					{consoleBucket && (
						<Setting
							title={LABELS.consolePasskeyRequired}
							control={
								<Switch
									aria-label={LABELS.consolePasskeyRequired}
									checked={draft.consolePasskeyRequired}
									disabled={
										!draft.consolePasskeyRequired &&
										(!draft.passkeyLogin ||
											readiness?.callerHasPasskey !== true ||
											!readiness.signedInWithPasskey)
									}
									onChange={(on) => set('consolePasskeyRequired', on)}
								/>
							}
							effect={
								draft.consolePasskeyRequired
									? 'Administrators can sign in to the console and authorize agents only with a passkey. Passwords and identity providers are refused.'
									: 'Administrators can sign in with any enabled method above.'
							}
						>
							{!draft.consolePasskeyRequired && !draft.passkeyLogin && (
								<Typography.Text type="secondary">
									Turn Passkeys on above first.
								</Typography.Text>
							)}
							{!draft.consolePasskeyRequired &&
								draft.passkeyLogin &&
								readiness !== null &&
								!readiness.callerHasPasskey && (
									<Flex
										gap={8}
										align="center"
										wrap
									>
										<Typography.Text type="warning">
											Add a passkey to your own account first, then sign in with
											it before turning this on.
										</Typography.Text>
										<Link href="/admin?account=passkeys">Add a passkey →</Link>
									</Flex>
								)}
							{!draft.consolePasskeyRequired &&
								draft.passkeyLogin &&
								readiness?.callerHasPasskey === true &&
								readiness.signedInWithPasskey !== true && (
									<Flex
										gap={8}
										align="center"
										wrap
									>
										<Typography.Text type="warning">
											Sign in with your passkey first, then turn this on. That
											proves your passkey works before passwords and providers
											stop reaching the console.
										</Typography.Text>
										<Button
											size="small"
											href={`/admin/login?reauth=1&next=${encodeURIComponent('/admin/administrators/sign-in')}`}
										>
											Sign in again with a passkey
										</Button>
									</Flex>
								)}
							{!baseline.consolePasskeyRequired &&
								draft.consolePasskeyRequired &&
								(readiness?.administratorsWithoutPasskey?.length ?? 0) > 0 &&
								note(
									`${plural(
										readiness?.administratorsWithoutPasskey?.length ?? 0,
										'administrator has',
										'administrators have'
									)} no passkey yet and will be unable to sign in to the console: ${(
										readiness?.administratorsWithoutPasskey ?? []
									)
										.map((a) => a.email)
										.join(', ')}.`,
									'warning'
								)}
						</Setting>
					)}
					{/*
					 * The offer after a password sign-in (specs/141), beneath the switch it depends on: it does nothing while
					 * passkeys are off, so it is shown but cannot be changed then.
					 */}
					{!consoleBucket && (
						<Setting
							title={LABELS.passkeyOffer}
							control={
								<Switch
									aria-label={LABELS.passkeyOffer}
									checked={draft.passkeyOffer}
									disabled={!draft.passkeyLogin}
									onChange={(on) => set('passkeyOffer', on)}
								/>
							}
							effect={
								draft.passkeyOffer
									? 'After someone signs in with their password, they’re asked whether to create a passkey. If they also entered a code, the passkey counts as two-step sign-in right away. If they used only a password, it works like their password until they confirm it from the email we send.'
									: 'People are not asked to create a passkey after signing in. They can still add one on their own Sign-in and security page.'
							}
						/>
					)}
					{!consoleBucket && (
						<Setting
							title={LABELS.passkeyRequired}
							control={
								<Switch
									aria-label={LABELS.passkeyRequired}
									checked={draft.passkeyRequired}
									disabled={!draft.passkeyLogin}
									onChange={(on) => set('passkeyRequired', on)}
								/>
							}
							effect={
								draft.passkeyRequired
									? 'Every password user without a passkey is asked to create one after signing in. They may skip up to 3 times within 14 days on passkey-capable devices; unsupported devices can continue without using a skip.'
									: 'No adoption campaign is running. People are only shown the voluntary passkey offer if enabled above.'
							}
						>
							{counts?.withoutPasskey !== undefined && draft.passkeyLogin && (
								<Typography.Text type="secondary">
									{plural(
										counts.withoutPasskey,
										'active user has',
										'active users have'
									)}{' '}
									no working passkey
									{(counts.passkeyCampaignSkipped ?? 0) > 0
										? ` · ${(counts.passkeyCampaignSkipped ?? 0).toLocaleString()} skipped at least once`
										: ''}
									.
								</Typography.Text>
							)}
						</Setting>
					)}
					{!consoleBucket && (
						<Setting
							title={LABELS.passkeyRecovery}
							control={
								<Switch
									aria-label={LABELS.passkeyRecovery}
									checked={draft.passkeyRecovery}
									disabled={!draft.passkeyLogin}
									onChange={(on) => set('passkeyRecovery', on)}
								/>
							}
							effect={
								draft.passkeyRecovery
									? 'People with a verified email can recover access via a 10-minute browser-bound email link (plus an authenticator code if enrolled). Recovered passkeys are limited to standard two-step sign-in for 72 hours unless confirmed earlier by another full passkey.'
									: 'Off: anyone who loses all passkeys needs an administrator to send them a 24-hour setup link.'
							}
						>
							{draft.passkeyRecovery && (
								<Typography.Text type="warning">
									Someone who controls a user&apos;s inbox (and authenticator
									app, if enrolled) can add a passkey. Keep this off for
									high-assurance projects.
								</Typography.Text>
							)}
						</Setting>
					)}
					{!consoleBucket && (
						<Setting
							title={LABELS.passkeyForFederated}
							control={
								<Switch
									aria-label={LABELS.passkeyForFederated}
									checked={draft.passkeyForFederated}
									disabled={
										!draft.passkeyLogin ||
										(!draft.passkeyForFederated &&
											(counts?.connections ?? 0) > 0)
									}
									onChange={(on) => set('passkeyForFederated', on)}
								/>
							}
							effect={
								draft.passkeyForFederated
									? 'People who sign in only through an identity provider can add a passkey on their Sign-in and security page after a fresh sign-in and emailed link.'
									: 'Off: people who sign in only through an identity provider cannot create a passkey here, so offboarding at the provider ends their access.'
							}
						>
							{!draft.passkeyForFederated && (counts?.connections ?? 0) > 0 && (
								<Typography.Text type="warning">
									Unavailable while a SCIM provisioning connection is
									configured, so directory offboarding controls access.
								</Typography.Text>
							)}
							{draft.passkeyForFederated && (
								<Typography.Text type="warning">
									Passkeys created here stay valid even if the person is removed
									from their identity provider, until revoked here.
								</Typography.Text>
							)}
							{(counts?.providerOnlyPasskeyHolders ?? 0) > 0 && (
								<Typography.Text type="secondary">
									{plural(
										counts?.providerOnlyPasskeyHolders ?? 0,
										'provider-only user holds',
										'provider-only users hold'
									)}{' '}
									a passkey.
								</Typography.Text>
							)}
						</Setting>
					)}
				</Flex>
			</Card>

			<Card title="Authenticator app">
				<Setting
					title="Require an authenticator app for everyone who signs in with a password"
					control={
						<Switch
							aria-label={LABELS.totpRequired}
							checked={draft.totpRequired}
							onChange={(on) => set('totpRequired', on)}
						/>
					}
					effect={
						draft.totpRequired
							? `Password sign-ins also ask for a 6-digit code. ${consoleBucket ? 'Administrators' : 'People'} without an authenticator set one up at their next sign-in.`
							: 'Off: password sign-ins ask for a code only from people who set up an authenticator app.'
					}
				>
					{!draft.passwordLogin && (
						<Typography.Text type="warning">
							Has no effect while password sign-in is off.
						</Typography.Text>
					)}
					{!baseline.totpRequired &&
						draft.totpRequired &&
						draft.passwordLogin &&
						counts?.passwordWithoutAuthenticator !== undefined &&
						note(
							`${plural(counts.passwordWithoutAuthenticator, 'password user has', 'password users have')} no authenticator yet; they set one up at their next sign-in.`
						)}
					{!baseline.totpRequired && draft.totpRequired && countsUnavailable}
				</Setting>
				{!consoleBucket && (
					<Setting
						title={LABELS.totpSelfService}
						control={
							<Switch
								aria-label={LABELS.totpSelfService}
								checked={draft.totpSelfService}
								onChange={(on) => set('totpSelfService', on)}
							/>
						}
						effect={
							draft.totpSelfService
								? 'On their account page, after a link we email them. From then on they type a code at every password sign-in.'
								: 'People cannot set one up themselves. Only those who set one up while the project required it are asked for a code.'
						}
					>
						{draft.totpSelfService && !draft.passwordLogin && (
							<Typography.Text type="warning">
								Has no effect while password sign-in is off.
							</Typography.Text>
						)}
						{draft.totpSelfService &&
							summary?.twoStepSelfService === 'no_mail' && (
								<Typography.Text type="warning">
									Needs a mail server: the link people confirm with is sent by
									email. Set up SMTP in Settings first.
								</Typography.Text>
							)}
					</Setting>
				)}
				<Setting
					title={
						consoleBucket
							? 'Email administrators about sign-ins from a new network or browser'
							: 'Email people about sign-ins from a new network or browser'
					}
					control={
						<Switch
							aria-label={LABELS.newSignInAlerts}
							checked={draft.newSignInAlerts}
							onChange={(on) => set('newSignInAlerts', on)}
						/>
					}
					effect={
						draft.newSignInAlerts
							? 'When an account signs in from a network (its owner, or its country) or a browser it has not used in 90 days, it is emailed where, how and with which browser, never the address, with a "This wasn’t me" link that signs it out everywhere. Only to proven addresses; at most five a day.'
							: 'Nobody is emailed about new sign-ins. Each sign-in is still kept in Activity.'
					}
				>
					{draft.newSignInAlerts && !mailReady && (
						<Typography.Text type="warning">
							Mail isn&apos;t set up on this server, so no email can go. Set up
							SMTP in Settings first.
						</Typography.Text>
					)}
				</Setting>
				<Flex
					vertical
					gap={4}
				>
					<Typography.Text strong>
						Where two-step sign-in is asked
					</Typography.Text>
					{counts && (
						<Typography.Text>
							{counts.users - counts.withoutAuthenticator === 0
								? 'Nobody has set up an authenticator app yet.'
								: `${plural(counts.users - counts.withoutAuthenticator, 'person has', 'people have')} an authenticator app; each is asked for a code at every password sign-in.`}
						</Typography.Text>
					)}
					{(summary?.codeRequiredApps?.length ?? 0) > 0 && (
						<Typography.Text>
							Every sign-in to these applications is two-step:{' '}
							{summary?.codeRequiredApps?.map((app, index) => (
								<span key={app.id}>
									{index > 0 ? ', ' : ''}
									<Link href={applicationHref(bucket._id, app.id)}>
										{app.name}
									</Link>
								</span>
							))}
							.
						</Typography.Text>
					)}
					{(summary?.codeRequiredPaths?.length ?? 0) > 0 && (
						<Typography.Text>
							Apps behind your proxy ask for two-step sign-in on these paths:{' '}
							{summary?.codeRequiredPaths?.map((app, index) => (
								<span key={app.appId}>
									{index > 0 ? '; ' : ''}
									<Link href={behindProxyHref(bucket._id, app.appId, 'access')}>
										{app.name}
									</Link>{' '}
									{app.paths.join(', ')}
								</span>
							))}
							.
						</Typography.Text>
					)}
					<Typography.Text type="secondary">
						People who sign in through a provider are never asked for a code
						here. Apps that require two-step sign-in turn them away.
						{draft.passkeyLogin &&
							' A passkey sign-in is two-step: it meets every requirement here without a code.'}
					</Typography.Text>
				</Flex>
			</Card>

			<PasswordGuessingCard
				bucketId={bucket._id}
				bucketName={bucket.name}
				editable={editable}
			/>

			<AdaptiveMfaCard
				bucketId={bucket._id}
				bucketName={bucket.name}
				initial={bucket.adaptiveMfa}
				editable={editable}
			/>

			<Card title="Sign-up">
				<Setting
					title="Allow self-service sign-up"
					control={
						<Switch
							aria-label={LABELS.registrationOpen}
							checked={draft.registrationOpen}
							onChange={(on) => set('registrationOpen', on)}
						/>
					}
					effect={
						draft.registrationOpen
							? consoleBucket
								? 'Anyone who can reach the console sign-in page can create an administrator account. Each gets a personal team and nothing else.'
								: 'Anyone who can reach the sign-in page can create an account.'
							: consoleBucket
								? 'Administrator accounts are created by super administrators, or linked through an identity provider.'
								: 'Accounts are created by administrators, directories, and identity providers that create accounts.'
					}
				>
					{!consoleBucket && creating.length > 0 && (
						<Typography.Text type="secondary">
							Identity providers create accounts by their own setting, whatever
							this switch says.
						</Typography.Text>
					)}
					{!baseline.registrationOpen &&
						draft.registrationOpen &&
						(consoleBucket || defaultBucket) &&
						note(
							consoleBucket
								? 'Saving asks you to confirm: this opens the console to anyone who can reach it.'
								: "Saving asks you to confirm: the instance's own applications sign people in here.",
							'warning'
						)}
				</Setting>
			</Card>

			<Card title="Email verification">
				<Flex
					vertical
					gap={20}
				>
					<Setting
						title={LABELS.emailVerificationRequired}
						control={
							<Switch
								aria-label={LABELS.emailVerificationRequired}
								checked={draft.emailVerificationRequired}
								disabled={verificationBlock !== null}
								onChange={(on) => set('emailVerificationRequired', on)}
							/>
						}
						effect={
							draft.emailVerificationRequired
								? `Unverified ${people} are sent a message at their next sign-in and cannot continue until they follow it.`
								: consoleBucket
									? 'Administrators can sign in before they have verified their address.'
									: 'People can sign in before they have verified their address. Until they do, applications are told their address is not verified.'
						}
					>
						{verificationBlock && (
							<Flex
								gap={8}
								align="center"
								wrap
							>
								<Typography.Text type="warning">
									{verificationBlock}
								</Typography.Text>
								{mailReady && consoleBucket && !selfVerified && (
									<Button
										size="small"
										loading={sending}
										onClick={() => void onVerifySelf()}
									>
										Send me a verification email
									</Button>
								)}
							</Flex>
						)}
						{draft.emailVerificationRequired && !mailReady && (
							<Typography.Text type="warning">
								This server can&apos;t send email, so unverified {people} cannot
								receive the message.
							</Typography.Text>
						)}
						{!baseline.emailVerificationRequired &&
							draft.emailVerificationRequired &&
							counts &&
							note(
								`${plural(counts.unverified, consoleBucket ? 'administrator hasn’t' : 'user hasn’t', consoleBucket ? 'administrators haven’t' : 'users haven’t')} verified their address.`
							)}
						{!baseline.emailVerificationRequired &&
							draft.emailVerificationRequired &&
							countsUnavailable}
					</Setting>
					<Setting
						title="Method"
						control={
							<Segmented<'link' | 'code'>
								value={draft.verificationMethod}
								onChange={(value) => set('verificationMethod', value)}
								options={[
									{ label: 'Link in an email', value: 'link' },
									{ label: '6-digit code', value: 'code' }
								]}
							/>
						}
						effect={
							draft.verificationMethod === 'code'
								? 'The message carries a 6-digit code they type on the sign-in page.'
								: 'The message carries a link they follow from their inbox.'
						}
					/>
				</Flex>
			</Card>

			<SaveBar
				changes={changes}
				saving={saving}
				onSave={() => void save()}
				onDiscard={() => {
					setRefusal(null);
					setDraft(baseline);
				}}
			/>
		</Flex>
	);
}
