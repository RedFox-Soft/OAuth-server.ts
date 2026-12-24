import type { EndUserProfile, ScopeDescription } from '../adapters/types.js';
import type { ImportClientInput } from '../admin/clients/import.js';
import type { ImportPasskeyTransport } from '../end_users/import.js';
import { canonicalJson, sha256Hex } from './canonical.js';

export const CAPABILITY_CATEGORIES = [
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

export type CapabilityCategory = (typeof CAPABILITY_CATEGORIES)[number];

export type CapabilityStatus =
	'complete' | 'partial' | 'unavailable' | 'unsupported';

export interface CapabilityEntry {
	status: CapabilityStatus;
	reason?: string;
}

export type SourceCapabilities = Record<CapabilityCategory, CapabilityEntry>;

export interface BundleVerificationKey {
	jwk: unknown;
	sourceIssuer?: string;
	retentionHours?: number;
}

export interface BundleFederationProvider {
	id: string;
	displayName: string;
	enabled: boolean;
	issuer: string;
	clientId: string;
	clientSecret?: string;
	secretUnavailable?: boolean;
	tenant?: string;
	teamId?: string;
	keyId?: string;
	signingKey?: string;
	signingKeyUnavailable?: boolean;
	scopes?: string[];
	emailTrusted?: boolean;
	provisioning?: 'jit' | 'existing_only';
	allowedEmailDomains?: string[];
	emailClaim?: string;
	acceptsGlobalTokenRevocation?: boolean;
	acceptsBackChannelLogout?: boolean;
}

export interface BundleGroup {
	key: string;
	displayName: string;
	id?: string;
}

export interface BundleResource {
	identifier: string;
	name: string;
	scopes: string[];
	scopeDescriptions?: Record<string, ScopeDescription>;
	tokenFormat?: 'jwt' | 'opaque';
	accessTokenTTL?: number;
	trailingSlashSignificant?: boolean;
	checkedBy?: 'server' | 'proxy';
	requireCode?: boolean;
	requirePasskey?: boolean;
	signInEveryMinutes?: number | null;
}

export interface BundleClient extends ImportClientInput {
	secretUnavailable?: boolean;
}

export interface BundleGroupMembership {
	groupKey: string;
	userIds: string[];
}

export interface MigrationBundle {
	version: 1;
	source: string;
	sourceProjectId?: string;
	sourceIssuer: string;
	exportedAt: string;
	capabilities: SourceCapabilities;
	usersFile: string;
	usersSha256: string;
	userCount: number;
	verificationKeys: BundleVerificationKey[];
	federationProviders: BundleFederationProvider[];
	groups: BundleGroup[];
	resources: BundleResource[];
	clients: BundleClient[];
	groupMemberships: BundleGroupMembership[];
}

export interface MigrationUserPasskey {
	credentialId: string;
	publicKey: string;
	rpId: string;
	counter: number;
	backupEligible: boolean;
	backedUp: boolean;
	transports: ImportPasskeyTransport[];
	aaguid: string;
	name?: string;
	createdAt?: string;
}

export interface MigrationUserRecord {
	id: string;
	email: string;
	verified?: boolean;
	active?: boolean;
	passwordHash?: string;
	/* Explicit opt-in/opt-out for pre-seeded lazy password migration (specs/153). */
	lazyPasswordEligible?: boolean;
	userName?: string;
	profile?: EndUserProfile;
	claims?: Record<string, unknown>;
	federated?: Array<{
		providerId: string;
		sub: string;
		linkedAt?: string;
	}>;
	totp?: {
		secret: string;
		enrolledAt?: string;
		lastStep?: number;
		via?: 'self' | 'sign-in';
	};
	webauthnUserId?: string;
	passkeys?: MigrationUserPasskey[];
}

export interface MigrationDecisions {
	includeCategories: Partial<Record<CapabilityCategory, boolean>>;
	missingClientSecretPolicy: 'rotate' | 'skip';
	invalidUserPolicy: 'fail' | 'skip';
	unsupportedPasswordPolicy: 'fail' | 'import-without-password';
	passkeyMismatchPolicy: 'block' | 'skip-mismatched';
	verificationKeyRetentionHours: number;
	/* Marks imported password-less users for lazy password verification (specs/153). */
	markPasswordlessForLazyMigration: boolean;
	/* Excluded from planHash so acknowledging before_cutover steps after planning keeps the fingerprint valid. */
	acknowledgedSteps: string[];
}

export const DEFAULT_MIGRATION_DECISIONS: MigrationDecisions = {
	includeCategories: {},
	missingClientSecretPolicy: 'rotate',
	invalidUserPolicy: 'fail',
	unsupportedPasswordPolicy: 'fail',
	passkeyMismatchPolicy: 'block',
	verificationKeyRetentionHours: 24,
	markPasswordlessForLazyMigration: false,
	acknowledgedSteps: []
};

export function normalizeDecisions(
	partial?: Partial<MigrationDecisions>
): MigrationDecisions {
	const includeCategories: Partial<Record<CapabilityCategory, boolean>> = {};
	for (const category of CAPABILITY_CATEGORIES) {
		includeCategories[category] =
			partial?.includeCategories?.[category] ?? true;
	}
	const acknowledgedSteps = [
		...new Set(
			(partial?.acknowledgedSteps ?? [])
				.map((s) => s.trim())
				.filter((s) => s !== '')
		)
	].sort();
	return {
		includeCategories,
		missingClientSecretPolicy: partial?.missingClientSecretPolicy ?? 'rotate',
		invalidUserPolicy: partial?.invalidUserPolicy ?? 'fail',
		unsupportedPasswordPolicy: partial?.unsupportedPasswordPolicy ?? 'fail',
		passkeyMismatchPolicy: partial?.passkeyMismatchPolicy ?? 'block',
		verificationKeyRetentionHours: partial?.verificationKeyRetentionHours ?? 24,
		markPasswordlessForLazyMigration:
			partial?.markPasswordlessForLazyMigration ?? false,
		acknowledgedSteps
	};
}

export function applyDecisionsOf(decisions: MigrationDecisions) {
	return {
		includeCategories: decisions.includeCategories,
		missingClientSecretPolicy: decisions.missingClientSecretPolicy,
		invalidUserPolicy: decisions.invalidUserPolicy,
		unsupportedPasswordPolicy: decisions.unsupportedPasswordPolicy,
		passkeyMismatchPolicy: decisions.passkeyMismatchPolicy,
		verificationKeyRetentionHours: decisions.verificationKeyRetentionHours,
		markPasswordlessForLazyMigration: decisions.markPasswordlessForLazyMigration
	};
}

export function hashApplyDecisions(decisions: MigrationDecisions): string {
	return sha256Hex(canonicalJson(applyDecisionsOf(decisions)));
}

export type DeveloperStepPhase =
	'before_apply' | 'before_cutover' | 'after_cutover';

export type DeveloperStepSeverity = 'blocking' | 'advisory';

export interface DeveloperStep {
	id: string;
	phase: DeveloperStepPhase;
	severity: DeveloperStepSeverity;
	title: string;
	description: string;
	reason: string;
	relatedIds?: string[];
	acknowledged: boolean;
}

export type IssuerCutoverMode = 'same-issuer' | 'new-issuer';

export interface CategoryPlanSummary {
	total: number;
	toImport: number;
	toSkip: number;
	conflicts: number;
	warnings: number;
	secretsUnavailable: number;
	secretsToRotate: number;
}

export interface PlanIssue {
	code: string;
	category: string;
	message: string;
	relatedId?: string;
	line?: number;
}

export interface MigrationPlan {
	version: 1;
	planHash: string;
	generatedAt: string;
	source: string;
	sourceIssuer: string;
	targetBucketId: string;
	targetIssuer: string;
	targetAddressable: boolean;
	issuerCutoverMode: IssuerCutoverMode;
	bundleSha256: string;
	usersSha256: string;
	targetStateDigest: string;
	capabilities: SourceCapabilities;
	summary: Record<string, CategoryPlanSummary>;
	blockers: PlanIssue[];
	warnings: PlanIssue[];
	steps: DeveloperStep[];
	canApply: boolean;
}

export const MIGRATION_STAGES = [
	'verificationKeys',
	'federationProviders',
	'groups',
	'resources',
	'clients',
	'users',
	'groupMemberships'
] as const;

export type MigrationStage = (typeof MIGRATION_STAGES)[number];

export interface StageCounters {
	created: number;
	skipped: number;
	conflicted: number;
	failed: number;
}

export function emptyStageCounters(): StageCounters {
	return { created: 0, skipped: 0, conflicted: 0, failed: 0 };
}

export function emptyAllCounters(): Record<MigrationStage, StageCounters> {
	return {
		verificationKeys: emptyStageCounters(),
		federationProviders: emptyStageCounters(),
		groups: emptyStageCounters(),
		resources: emptyStageCounters(),
		clients: emptyStageCounters(),
		users: emptyStageCounters(),
		groupMemberships: emptyStageCounters()
	};
}

export interface CheckpointState {
	jobId: string;
	planHash: string;
	targetBucketId: string;
	bundleSha256: string;
	usersSha256: string;
	decisionsSha256: string;
	status: 'in_progress' | 'completed' | 'failed';
	completedStages: MigrationStage[];
	usersProcessedLines: number;
	groupIdMap: Record<string, string>;
	counters: Record<MigrationStage, StageCounters>;
	lastError?: string;
	updatedAt: string;
}

export interface ApplyFailure {
	stage: MigrationStage;
	id: string;
	line?: number;
	reason: string;
}

export interface ApplyReport {
	jobId: string;
	planHash: string;
	targetBucketId: string;
	targetIssuer: string;
	status: 'completed' | 'completed_with_errors' | 'failed';
	counters: Record<MigrationStage, StageCounters>;
	rotatedSecretsFile?: string;
	rotatedSecretsCount: number;
	rotatedSecrets?: Record<string, string>;
	osPermissionWarning?: string;
	steps: DeveloperStep[];
	failures: ApplyFailure[];
}

export interface RotatedSecretsArtifact {
	version: 1;
	jobId: string;
	planHash: string;
	targetBucketId: string;
	generatedAt: string;
	clientSecrets: Record<string, string>;
}

export interface VerifyCheck {
	id: string;
	label: string;
	status: 'pass' | 'fail' | 'warn';
	detail: string;
	remediation?: string;
}

export interface VerifyReport {
	verdict: 'GO' | 'NO-GO';
	planHash: string;
	targetBucketId: string;
	targetIssuer: string;
	checkedAt: string;
	checks: VerifyCheck[];
	unacknowledgedBlockers: DeveloperStep[];
}
