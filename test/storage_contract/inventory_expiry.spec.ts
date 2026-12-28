import { describe, it, expect } from 'bun:test';

import {
	STORAGE_INVENTORY,
	USER_AREA_PREFIX,
	areaForBucket,
	areaNamed,
	indexesFor,
	userAreaFor
} from 'lib/consts/storage_inventory.js';

// Which areas are reaped, pinned exactly rather than merely checked for staleness.
//
// The two failures this guards are opposite and both silent. An area that should expire and does not
// grows without bound — expired verification challenges accumulating forever is the defect that
// prompted this feature. An area that should NOT expire but does deletes production data: clients,
// projects (since removed) and buckets all carried an expiry index before this table, harmless only because they
// never write the field it keys on. Neither shows up in a functional test.

const REAPED_ON_EXPIRES_AT = [
	'AccessToken',
	'AuthorizationCode',
	'BackchannelAuthenticationRequest',
	/*
	 * A person's session at an app behind a proxy (specs/122). Expiry is the control: a session that never
	 * expired would let one sign-in open the app for good.
	 */
	'BehindProxySession',
	/*
	 * A sign-in in front of an app between its start and its callback. Expiry is the control: a record that
	 * outlived its ten minutes would be a callback anyone holding the state could still complete.
	 */
	'BehindProxySignIn',
	'ClientCredentials',
	/*
	 * A connect flow in flight (specs/117). Expiry is the control: a flow that outlived its ten minutes would be
	 * a callback anyone holding the state could still complete.
	 */
	'ConnectState',
	/*
	 * An agent's connect link (specs/119). Expiry is the control: a link the person was told is thirty minutes
	 * long must not act on the thirty-first.
	 */
	'ConnectLink',
	/*
	 * A provisioning connection's deprovisioning tally. Expiry is the mechanism rather than housekeeping:
	 * a slot frees itself one threshold window after it was taken, which is what makes the count rolling.
	 */
	'DeprovisionSlot',
	'DeviceCode',
	/*
	 * Single-use Email OTP challenge for Adaptive MFA step-up (specs/155): expiry enforces the 10-minute lifetime.
	 */
	'EmailOtpChallenge',
	// Both stages of a federated sign-in's round-trip record are short-lived by design (600s, then 120s
	// for the handoff), so this area must reap. A round-trip record that outlived its interaction would
	// be a spendable sign-in.
	'FederationState',
	'Grant',
	/*
	 * Pending invitations into a group. Expiry is the control rather than housekeeping: an invitation
	 * that outlived its window would be a standing offer of access to everything a group owns, and the
	 * one thing an invitation must never become is permanent.
	 */
	'groupInvitations',
	'InitialAccessToken',
	'Interaction',
	/*
	 * The password door's failure counters. Expiry is the control rather than housekeeping: the record
	 * carries the escalation step, so one that never expired would hold an address at the longest
	 * cooldown for good — and would keep counting failures from months ago against it.
	 */
	'LoginThrottle',
	'MailRequestTally',
	/*
	 * A "This wasn't me" link that never expired would let whoever holds an old mail sign the account out and remove
	 * its factor for good; no revocation reaches this area, so expiry is the only end it has short of deletion.
	 */
	'NotMeLink',
	/*
	 * Failed passkey sign-ins per caller and hour (specs/139), and an add or removal prepared on the account page: a
	 * tally that never expired would hold an address refused for good, and a ceremony that never expired would be a
	 * challenge to replay.
	 */
	'PasskeyAttemptTally',
	'PasskeyCeremony',
	/*
	 * Pre-account passkey registration, self-service recovery, admin setup links, and their throttles (specs/145):
	 * expiry enforces each link's 10m/24h lifetime and throttle window.
	 */
	'PasskeyRegistrationChallenge',
	'PasskeyRecoveryChallenge',
	'PasskeyAdminLink',
	'PasskeyLinkThrottle',
	/*
	 * Attacker-list sign-in counts (specs/125). Expiry is the control: the figure an administrator decides with is
	 * the last 7 days, and records that never expired would keep a project's old weeks in it.
	 */
	'PasswordGuessingTally',
	'PasswordResetChallenge',
	'PasswordResetThrottle',
	'PushedAuthorizationRequest',
	'RefreshToken',
	'RegistrationAccessToken',
	'ReplayDetection',
	/*
	 * Daily non-PII security and FoxTrust threat tallies (specs/154). Expiry is the control: dashboards read
	 * the last 7 or 30 UTC days, so records past 31 days must expire automatically.
	 */
	'SecurityTally',
	'Session',
	/*
	 * Team invitation mail counters (specs/103). Expiry is the control: a window that never ended would hold an
	 * address, or an inviter, at their bound for good.
	 */
	'TeamInvitationThrottle',
	/*
	 * Who was emailed about a new sign-in today (specs/138): a claim that never expired would keep an account from ever
	 * being told again about that network and browser, and grow one record per new sign-in for good.
	 */
	'SignInAlertClaim',
	/*
	 * The second factor's three areas, and expiry is the control in each rather than housekeeping. An
	 * enrolment offer that outlived its window would leave a secret nobody proved sitting against a
	 * live account; a failure window that never expired would lock an account out for good on ten
	 * mistyped digits; a spent step that never expired would grow one record per sign-in for good. A mailed link that
	 * never expired would prove a mailbox for good, and a link count that never expired would stop a person for good.
	 */
	'TotpAttempt',
	'TotpEnrollment',
	'TotpLink',
	'TotpLinkThrottle',
	'TotpSpentStep',
	/*
	 * Which account an upstream session signed in. Reaped one session lifetime after the sign-in: a record
	 * that outlived every session it could reach would map a provider's session to an account for good.
	 */
	'UpstreamSession',
	'VerificationChallenge',
	'VerificationResend',
	'adminSession',
	/*
	 * Confirmations for the MCP control plane's high-consequence operations. Reaped, and the expiry is
	 * the control rather than housekeeping: a confirmation that outlived its window could be redeemed
	 * against state that has since changed, which is the failure the two-step gate exists to prevent.
	 */
	'mcpConfirmation',
	/*
	 * Bounded diagnostic summaries of refused administrative MCP connection attempts (specs/146).
	 * Expiry advances to 24 hours after the latest occurrence so old refusals age out automatically.
	 */
	'mcpBlockedAttempts',
	/*
	 * A person's activity (specs/133). Like the error store, its expiry is advanced: every write moves it to 90 days
	 * after the row's latest event, and it is personal data kept only for that long.
	 */
	'personActivity',
	/*
	 * Recorded server faults. The only area whose expiry is *advanced* rather than set once: a group's
	 * `expiresAt` moves forward on every occurrence, so the retention window runs from when a fault was
	 * last seen. Reaping on first-seen would delete the longest-running faults first, which is exactly
	 * backwards for the one area whose purpose is to show what keeps breaking.
	 */
	'errorStore',
	/*
	 * Who was active in which period. Expiry is the control rather than housekeeping: a mark that never
	 * expired would be a permanent record of who used which bucket on which day (FR-021).
	 */
	'activityMarks'
];

const PERMANENT = [
	'Client',
	/* A logo stays until an administrator removes it or the client is deleted. */
	'ClientLogo',
	/* "Last used" stays meaningful however long ago it was; it leaves with its application. */
	'ClientUsage',
	/* The same for an assertion trust (specs/108); it leaves with its provider, connection or bucket. */
	'AssertionUsage',
	/*
	 * An issuer's keys — each bucket's and the root's — leave by their state — retired, and past the
	 * lifetime of every token they could have signed — never by the record's age. An expiry here would
	 * drop the key an issuer is signing with, and every token it minted would stop verifying at once.
	 */
	'bucketKeys',
	/*
	 * A declared protected resource outlives everything except the bucket that owns it. An expiry
	 * here would stop tokens being minted for a live third-party integration with nothing to say why.
	 */
	'protectedResources',
	/*
	 * A SCIM provisioning connection lives until an administrator deletes it. An expiry here would stop a
	 * customer's directory provisioning, and its credentials working, with nothing to say why.
	 */
	'provisioningConnections',
	/*
	 * A refused removal lives as long as the hold that refused it. An expiry here would let a release
	 * re-admit the removal of somebody the administrator releasing it was never shown.
	 */
	'provisioningRefusals',
	/*
	 * An outside authorization server connection lives until an administrator removes it. An expiry here
	 * would stop a project's agents reaching an outside MCP server with nothing to say why.
	 */
	'outsideAuthorizationServers',
	/*
	 * An app behind a proxy lives until an administrator removes it or its project goes. An expiry here would
	 * stop a project's people reaching a web app with nothing to say why.
	 */
	'behindProxyApps',
	/* A connected account is the person's until they, an administrator or a deletion removes it (specs/117). */
	'connectedAccounts',
	/* A passkey works until its person removes it, or a deletion does (specs/139). */
	'passkeys',
	/*
	 * A bucket group and its memberships live until an administrator or the owning directory removes them.
	 * An expiry here would silently change what every relying party lets those people do.
	 */
	'bucketGroups',
	'bucketGroupMembers',
	'userBuckets',
	/*
	 * Groups own every project and bucket, so an expiring group would silently orphan whatever it
	 * owned — permanent for the same reason the two container areas beside it are.
	 */
	'groups',
	'adminAudit',
	/*
	 * The record of which schema migrations a database has had. An expiry here would let a completed
	 * migration be applied a second time — the one thing the record exists to prevent, and the failure
	 * would be silent because a re-run of a migration that has "not been applied" looks like ordinary
	 * work. Migrations are separately required to survive a second application (a standalone `mongod`
	 * cannot write the effect and this record atomically), but that is a safety net, not a licence to
	 * forget on a timer.
	 */
	'schemaMigrations',
	/*
	 * Which client identities may administer this instance. An expiry here would silently restore
	 * access nobody re-granted — the opposite of what an allowlist is for, and a failure an operator
	 * would only notice by an agent working again that should not.
	 */
	'mcpClientPermissions',
	/*
	 * A bucket's frozen usage figures. An expiry here would erase the history a future invoice is computed
	 * from, and a closed month whose figure vanished could not be counted again: its marks are gone too.
	 */
	'activityFigures',
	/*
	 * Durable project migration job records and temporary sealed staged uploads (specs/152). Removed
	 * explicitly by operators or on project destruction, never reaped on a timer while a job might
	 * still need resumption or cutover verification.
	 */
	'migrationJobs',
	'serviceConfig',
	USER_AREA_PREFIX
];

/**
 * @proves Exactly the areas holding expiring records are reaped, on the field the adapter
 * writes, and a permanent area never is.
 */
describe('storage inventory: expiry', () => {
	it('reaps exactly the areas whose records carry an expiry', () => {
		const reaped = STORAGE_INVENTORY.filter((area) => area.reaped !== null).map(
			(area) => area.name
		);

		expect(reaped.sort()).toEqual([...REAPED_ON_EXPIRES_AT].sort());
	});

	it('never reaps an area holding permanent records', () => {
		const permanent = STORAGE_INVENTORY.filter(
			(area) => area.reaped === null
		).map((area) => area.name);

		expect(permanent.sort()).toEqual([...PERMANENT].sort());
	});

	// Accounts for every area, so a new one cannot be added without landing in one of the two lists
	// above and forcing the author to decide which.
	it('classifies every inventoried area', () => {
		expect(REAPED_ON_EXPIRES_AT.length + PERMANENT.length).toBe(
			STORAGE_INVENTORY.length
		);
	});

	it('reaps on expiresAt, the field the adapter writes', () => {
		const fields = new Set(
			STORAGE_INVENTORY.filter((area) => area.reaped !== null).map(
				(area) => area.reaped
			)
		);

		expect([...fields]).toEqual(['expiresAt']);
	});

	it('derives an immediate-expiry index for a reaped area', () => {
		const specs = indexesFor(areaNamed('Session'));

		expect(specs).toContainEqual({
			key: { expiresAt: 1 },
			expireAfterSeconds: 0
		});
	});

	/*
	 * `Client` is permanent and declares ordinary indexes only — the one backing the sweep that reclaims
	 * self-registered clients which never completed an authorization, and the one listing a bucket's
	 * applications. What must stay absent is an
	 * *expiry* index: a stale `expiresAt` surviving an upsert would delete an administrator-created
	 * client, which is why that area is `reaped: null` and why the sweep exists instead. Asserted as
	 * "no expiry index among them" rather than "no indexes at all", so the distinction is the thing
	 * being pinned.
	 */
	it('derives no expiry index for a permanent area', () => {
		const specs = indexesFor(areaNamed('Client'));

		expect(
			specs.some((spec) => spec.expireAfterSeconds !== undefined)
		).toBeFalse();
		expect(indexesFor(areaNamed('serviceConfig'))).toEqual([]);
	});

	// The admin audit trail is required to be immutable, so this one is worth its own assertion
	// rather than resting on the list above. Each index serves one shape the read surface queries;
	// what matters here is that not one of them can remove an entry.
	it('leaves the admin audit trail permanent and indexed for every read shape', () => {
		const audit = areaNamed('adminAudit');
		const specs = indexesFor(audit);

		expect(audit.reaped).toBeNull();
		expect(specs).toEqual([
			{ key: { timestamp: 1, _id: 1 } },
			{ key: { actorId: 1, timestamp: 1 } },
			{ key: { actorEmail: 1, timestamp: 1 } },
			{ key: { action: 1, timestamp: 1 } },
			{ key: { targetType: 1, targetId: 1, timestamp: 1 } },
			{ key: { targetScope: 1, timestamp: 1 } },
			{ key: { ownerGroupId: 1, timestamp: 1 } },
			{ key: { formerOwnerGroupId: 1, timestamp: 1 } },
			{ key: { bucketId: 1, timestamp: 1 } },
			{ key: { formerBucketId: 1, timestamp: 1 } }
		]);
		expect(
			specs.some((spec) => spec.expireAfterSeconds !== undefined)
		).toBeFalse();
		expect(specs.some((spec) => spec.unique === true)).toBeFalse();
	});
});

describe('storage inventory: per-bucket user areas', () => {
	it('composes a bucket area name from the prefix', () => {
		expect(userAreaFor('abc')).toBe('user_abc');
		expect(userAreaFor('redfox')).toBe('user_redfox');
	});

	it('constrains a bucket area with a unique email index and no expiry', () => {
		const area = areaForBucket('abc');

		expect(area.name).toBe('user_abc');
		expect(area.reaped).toBeNull();
		/*
		 * Kept as an exact list, not a containment check: the point of asserting the whole set is that an
		 * index added by accident fails here. The second entry resolves an account from the upstream
		 * identity it holds and is deliberately non-unique — see the comment on the declaration for why
		 * uniqueness lives in code instead. The last two hold a provisioned username and external
		 * identifier unique, sparse because most users carry neither. The two prefix indexes serve the console's
		 * search on a datastore whose ordinary index cannot answer "starts with" (specs/082).
		 */
		expect(indexesFor(area)).toEqual([
			{ key: { email: 1 }, unique: true },
			{ key: { 'federated.providerId': 1, 'federated.sub': 1 } },
			{ key: { userNameKey: 1 }, unique: true, sparse: true },
			{ key: { externalIdKey: 1 }, unique: true, sparse: true },
			{ key: { email: 1 }, prefix: true },
			{ key: { userNameKey: 1 }, sparse: true, prefix: true }
		]);
	});

	// Uniqueness is per collection, so per bucket. Two buckets holding the same address is legitimate;
	// one bucket holding it twice is the race this closes.
	it('scopes uniqueness per bucket', () => {
		expect(areaForBucket('one').name).not.toBe(areaForBucket('two').name);
	});
});
