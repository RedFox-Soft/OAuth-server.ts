import path from 'node:path';

import {
	getBucketGroupStore,
	getBucketKeysStore,
	getBucketStore,
	getProtectedResourceStore
} from '../adapters/index.js';
import { DuplicateEndUserError, type UserBucket } from '../adapters/types.js';
import { recordSystemAudit } from '../admin/audit/record.js';
import { toMetadata } from '../admin/clients/service.js';
import { importClient } from '../admin/clients/import.js';
import { ADMIN_BUCKET_ID } from '../admin/consts.js';
import { importFederationProvider } from '../admin/federation/service.js';
import { MIGRATION_ACTOR } from '../consts/admin_audit_routes.js';
import { importEndUser, type ImportEndUserInput } from '../end_users/import.js';
import { isMaskedSecret } from '../helpers/masked_secret.js';
import nanoid from '../helpers/nanoid.js';
import { validatePasswordHash } from '../helpers/password.js';
import { importVerificationKey } from '../keys/verification_import.js';
import { isMcpResource } from '../mcp/resource_server.js';
import { needsSecret } from '../models/client.js';
import { rpIdFor } from '../passkeys/relying_party.js';
import { canonicalizeResourceIdentifier } from '../resources/canonical.js';
import { namespaceOf } from '../resources/namespace.js';
import { validateScopes } from '../resources/scopes.js';
import { applyGroupChange, createGroup } from '../bucket_groups/service.js';
import { jwkKidOf } from './canonical.js';
import { assertValidJobId, type CheckpointStore } from './checkpoint.js';
import { MigrationError } from './errors.js';
import { planMigration } from './plan.js';
import { writeRotatedSecrets } from './secrets_file.js';
import { streamUsersNdjson } from './stream.js';
import {
	emptyAllCounters,
	hashApplyDecisions,
	normalizeDecisions,
	type ApplyFailure,
	type ApplyReport,
	type CheckpointState,
	type MigrationDecisions,
	type MigrationStage,
	type MigrationUserRecord
} from './types.js';

const DEFAULT_CHECKPOINT_EVERY = 50;

function parseOptionalDate(raw: string | undefined): Date | undefined {
	if (!raw) return undefined;
	const ms = Date.parse(raw);
	return Number.isNaN(ms) ? undefined : new Date(ms);
}

function toImportEndUserInput(
	rec: MigrationUserRecord,
	options: {
		includePasskeys: boolean;
		includeTotp: boolean;
		unsupportedPasswordPolicy: MigrationDecisions['unsupportedPasswordPolicy'];
		passkeyMismatchPolicy: MigrationDecisions['passkeyMismatchPolicy'];
		markPasswordlessForLazyMigration: boolean;
		targetRpId: string;
	}
): ImportEndUserInput {
	let passwordHash = rec.passwordHash;
	if (
		passwordHash !== undefined &&
		options.unsupportedPasswordPolicy === 'import-without-password' &&
		!validatePasswordHash(passwordHash).ok
	) {
		passwordHash = undefined;
	}
	const lazyPasswordPending =
		passwordHash === undefined &&
		options.markPasswordlessForLazyMigration &&
		(rec.lazyPasswordEligible === true ||
			(rec.lazyPasswordEligible !== false &&
				!(rec.federated && rec.federated.length > 0)));

	const passkeys =
		options.includePasskeys && rec.passkeys
			? rec.passkeys
					.filter((pk) =>
						options.passkeyMismatchPolicy === 'skip-mismatched'
							? pk.rpId === options.targetRpId
							: true
					)
					.map((pk) => ({
						credentialId: pk.credentialId,
						publicKey: pk.publicKey,
						rpId: pk.rpId,
						counter: pk.counter,
						backupEligible: pk.backupEligible,
						backedUp: pk.backedUp,
						transports: pk.transports,
						aaguid: pk.aaguid,
						...(pk.name !== undefined ? { name: pk.name } : {}),
						...(parseOptionalDate(pk.createdAt)
							? { createdAt: parseOptionalDate(pk.createdAt) }
							: {})
					}))
			: undefined;

	return {
		id: rec.id,
		email: rec.email,
		...(rec.verified !== undefined ? { verified: rec.verified } : {}),
		...(rec.active !== undefined ? { active: rec.active } : {}),
		...(passwordHash !== undefined ? { passwordHash } : {}),
		...(lazyPasswordPending ? { lazyPasswordPending: true } : {}),
		...(rec.userName !== undefined ? { userName: rec.userName } : {}),
		...(rec.profile !== undefined ? { profile: rec.profile } : {}),
		...(rec.claims !== undefined ? { claims: rec.claims } : {}),
		...(rec.federated
			? {
					federated: rec.federated.map((f) => ({
						providerId: f.providerId,
						sub: f.sub,
						...(parseOptionalDate(f.linkedAt)
							? { linkedAt: parseOptionalDate(f.linkedAt) }
							: {})
					}))
				}
			: {}),
		...(options.includeTotp && rec.totp
			? {
					totp: {
						secret: rec.totp.secret,
						...(parseOptionalDate(rec.totp.enrolledAt)
							? { enrolledAt: parseOptionalDate(rec.totp.enrolledAt) }
							: {}),
						...(rec.totp.lastStep !== undefined
							? { lastStep: rec.totp.lastStep }
							: {}),
						...(rec.totp.via !== undefined ? { via: rec.totp.via } : {})
					}
				}
			: {}),
		...(rec.webauthnUserId !== undefined
			? { webauthnUserId: rec.webauthnUserId }
			: {}),
		...(passkeys && passkeys.length > 0 ? { passkeys } : {})
	};
}

export interface ApplyMigrationInput {
	packageDir: string;
	targetBucketId: string;
	confirmPlanHash: string;
	jobId: string;
	decisions?: Partial<MigrationDecisions>;
	checkpointStore: CheckpointStore;
	resume?: boolean;
	returnRotatedSecrets?: boolean;
	rotatedSecretsPath?: string;
	rotatedSecretsFormat?: 'json' | 'env';
	overwriteSecrets?: boolean;
	checkpointEvery?: number;
	onProgress?: (event: {
		stage: MigrationStage;
		processed: number;
		total?: number;
	}) => void;
}

/*
 * Confirmed, idempotent, resumable migration executor (specs/149). Reuses Spec 148 runtime primitives
 * and `importFederationProvider` in strict dependency order, attributes every mutation audit-first to
 * `MIGRATION_ACTOR`, isolates rotated secrets in a separate 0o600 file, and clears the checkpoint only
 * when every stage completes with zero failures.
 */
export async function applyMigration(
	input: ApplyMigrationInput
): Promise<ApplyReport> {
	const jobId = assertValidJobId(input.jobId);
	const decisions = normalizeDecisions(input.decisions);
	const decisionsSha256 = hashApplyDecisions(decisions);
	const checkpointEvery = Math.max(
		1,
		input.checkpointEvery ?? DEFAULT_CHECKPOINT_EVERY
	);

	const initialBucket = await getBucketStore().find(input.targetBucketId);
	if (!initialBucket) {
		throw new MigrationError(
			'validation_error',
			`target project not found: ${input.targetBucketId}`,
			2
		);
	}
	let bucket: UserBucket = initialBucket;
	if (bucket._id === ADMIN_BUCKET_ID || bucket.deletion !== undefined) {
		throw new MigrationError(
			'forbidden_target',
			bucket._id === ADMIN_BUCKET_ID
				? "the administrators' project cannot be migrated into"
				: 'the target project is scheduled for deletion',
			4
		);
	}

	const { plan, validation } = await planMigration({
		packageDir: input.packageDir,
		targetBucketId: input.targetBucketId,
		decisions
	});
	const { bundle } = validation;

	let state: CheckpointState;
	if (input.resume) {
		const saved = await input.checkpointStore.load(jobId);
		if (!saved) {
			throw new MigrationError(
				'checkpoint_mismatch',
				`no saved checkpoint found for jobId "${jobId}"`,
				3
			);
		}
		if (
			!input.confirmPlanHash ||
			saved.planHash !== input.confirmPlanHash ||
			saved.targetBucketId !== bucket._id ||
			saved.bundleSha256 !== validation.bundleSha256 ||
			saved.usersSha256 !== validation.usersSha256 ||
			saved.decisionsSha256 !== decisionsSha256
		) {
			throw new MigrationError(
				'checkpoint_mismatch',
				'saved checkpoint does not match the current planHash, target project, package, or decisions',
				3
			);
		}
		state = {
			...saved,
			status: 'in_progress',
			lastError: undefined,
			updatedAt: new Date().toISOString()
		};
	} else {
		if (!input.confirmPlanHash || input.confirmPlanHash !== plan.planHash) {
			throw new MigrationError(
				'confirmation_refused',
				'confirmation planHash is missing or does not match the live plan',
				3
			);
		}
		if (!plan.canApply) {
			const hasRootBlocker = plan.blockers.some(
				(b) => b.code === 'root_project_verification_keys'
			);
			throw new MigrationError(
				hasRootBlocker ? 'forbidden_target' : 'validation_error',
				`plan has ${String(plan.blockers.length)} unresolved blocker(s); resolve or adjust decisions before apply`,
				hasRootBlocker ? 4 : 2
			);
		}
		state = {
			jobId,
			planHash: plan.planHash,
			targetBucketId: bucket._id,
			bundleSha256: validation.bundleSha256,
			usersSha256: validation.usersSha256,
			decisionsSha256,
			status: 'in_progress',
			completedStages: [],
			usersProcessedLines: 0,
			groupIdMap: {},
			counters: emptyAllCounters(),
			updatedAt: new Date().toISOString()
		};
	}

	const failures: ApplyFailure[] = [];
	const rotatedSecrets: Record<string, string> = {};
	const inc = (cat: keyof MigrationDecisions['includeCategories']) =>
		decisions.includeCategories[cat] !== false;
	const targetRpId = rpIdFor(bucket);
	const namespace = namespaceOf(bucket);
	const stageDone = (stage: MigrationStage) =>
		state.completedStages.includes(stage);
	const markStageDone = async (stage: MigrationStage) => {
		if (!state.completedStages.includes(stage)) {
			state.completedStages.push(stage);
		}
		state.updatedAt = new Date().toISOString();
		await input.checkpointStore.save(state);
	};

	const refreshBucket = async (): Promise<UserBucket> => {
		const latest = await getBucketStore().find(input.targetBucketId);
		if (!latest) {
			throw new MigrationError(
				'io_error',
				`target project disappeared during migration: ${input.targetBucketId}`,
				1
			);
		}
		bucket = latest;
		return latest;
	};

	await input.checkpointStore.save(state);

	try {
		// 1. Verification keys
		if (!stageDone('verificationKeys')) {
			if (inc('verificationKeys')) {
				const keyStore = getBucketKeysStore();
				for (const entry of bundle.verificationKeys) {
					const kid = jwkKidOf(entry.jwk);
					if (kid !== '' && (await keyStore.find(bucket._id, kid))) {
						state.counters.verificationKeys.skipped += 1;
						continue;
					}
					try {
						await importVerificationKey(
							bucket,
							{
								jwk: entry.jwk,
								retentionHours:
									entry.retentionHours ??
									decisions.verificationKeyRetentionHours,
								sourceIssuer: entry.sourceIssuer ?? bundle.sourceIssuer
							},
							async (importedKid) => {
								await recordSystemAudit(
									MIGRATION_ACTOR,
									'bucket.key.import',
									bucket._id,
									{
										kid: importedKid,
										bucketId: bucket._id,
										ownerGroupId: bucket.ownerGroupId
									}
								);
							}
						);
						state.counters.verificationKeys.created += 1;
					} catch (error) {
						state.counters.verificationKeys.failed += 1;
						failures.push({
							stage: 'verificationKeys',
							id: kid || 'unknown',
							reason:
								error instanceof Error ? error.message : 'key import failed'
						});
					}
				}
			} else {
				state.counters.verificationKeys.skipped +=
					bundle.verificationKeys.length;
			}
			input.onProgress?.({
				stage: 'verificationKeys',
				processed: bundle.verificationKeys.length,
				total: bundle.verificationKeys.length
			});
			await markStageDone('verificationKeys');
		}

		// 2. Federation providers
		if (!stageDone('federationProviders')) {
			if (inc('federationProviders')) {
				for (const prov of bundle.federationProviders) {
					await refreshBucket();
					if (bucket.federation.some((p) => p.id === prov.id)) {
						state.counters.federationProviders.skipped += 1;
						continue;
					}
					const maskedClientSecret =
						typeof prov.clientSecret === 'string' &&
						isMaskedSecret(prov.clientSecret);
					const maskedSigningKey =
						typeof prov.signingKey === 'string' &&
						isMaskedSecret(prov.signingKey);
					try {
						await importFederationProvider(
							bucket,
							{
								id: prov.id,
								displayName: prov.displayName,
								enabled: prov.enabled,
								issuer: prov.issuer,
								clientId: prov.clientId,
								...(maskedClientSecret || prov.clientSecret === undefined
									? {}
									: { clientSecret: prov.clientSecret }),
								secretUnavailable:
									prov.secretUnavailable === true || maskedClientSecret,
								...(prov.tenant !== undefined ? { tenant: prov.tenant } : {}),
								...(prov.teamId !== undefined ? { teamId: prov.teamId } : {}),
								...(prov.keyId !== undefined ? { keyId: prov.keyId } : {}),
								...(maskedSigningKey || prov.signingKey === undefined
									? {}
									: { signingKey: prov.signingKey }),
								signingKeyUnavailable:
									prov.signingKeyUnavailable === true || maskedSigningKey,
								...(prov.scopes !== undefined ? { scopes: prov.scopes } : {}),
								...(prov.emailTrusted !== undefined
									? { emailTrusted: prov.emailTrusted }
									: {}),
								...(prov.provisioning !== undefined
									? { provisioning: prov.provisioning }
									: {}),
								...(prov.allowedEmailDomains !== undefined
									? { allowedEmailDomains: prov.allowedEmailDomains }
									: {}),
								...(prov.emailClaim !== undefined
									? { emailClaim: prov.emailClaim }
									: {}),
								...(prov.acceptsGlobalTokenRevocation !== undefined
									? {
											acceptsGlobalTokenRevocation:
												prov.acceptsGlobalTokenRevocation
										}
									: {}),
								...(prov.acceptsBackChannelLogout !== undefined
									? {
											acceptsBackChannelLogout: prov.acceptsBackChannelLogout
										}
									: {})
							},
							async () => {
								await recordSystemAudit(
									MIGRATION_ACTOR,
									'federation.provider.create',
									bucket._id,
									{
										bucketId: bucket._id,
										ownerGroupId: bucket.ownerGroupId,
										attributes: ['federation']
									}
								);
							}
						);
						state.counters.federationProviders.created += 1;
					} catch (error) {
						state.counters.federationProviders.failed += 1;
						failures.push({
							stage: 'federationProviders',
							id: prov.id,
							reason:
								error instanceof Error
									? error.message
									: 'provider import failed'
						});
					}
				}
			} else {
				state.counters.federationProviders.skipped +=
					bundle.federationProviders.length;
			}
			input.onProgress?.({
				stage: 'federationProviders',
				processed: bundle.federationProviders.length,
				total: bundle.federationProviders.length
			});
			await markStageDone('federationProviders');
		}

		// 3. Groups
		if (!stageDone('groups')) {
			if (inc('groups')) {
				const existingGroups = await getBucketGroupStore().query(
					{ bucketId: bucket._id },
					{ startIndex: 0, count: 1000 }
				);
				const byName = new Map(
					existingGroups.groups.map((g) => [g.displayName.toLowerCase(), g])
				);
				for (const group of bundle.groups) {
					const existing = byName.get(group.displayName.toLowerCase());
					if (existing) {
						state.groupIdMap[group.key] = existing._id;
						state.counters.groups.skipped += 1;
						continue;
					}
					const groupId = group.id ?? nanoid();
					try {
						const created = await createGroup(
							bucket,
							{ kind: 'admin' },
							{ id: groupId, displayName: group.displayName },
							async (parts) => {
								await recordSystemAudit(
									MIGRATION_ACTOR,
									'bucketgroup.create',
									groupId,
									{
										bucketId: bucket._id,
										ownerGroupId: bucket.ownerGroupId,
										attributes: parts.attributes
									}
								);
							}
						);
						state.groupIdMap[group.key] = created._id;
						state.counters.groups.created += 1;
					} catch (error) {
						state.counters.groups.failed += 1;
						failures.push({
							stage: 'groups',
							id: group.key,
							reason:
								error instanceof Error ? error.message : 'group import failed'
						});
					}
				}
			} else {
				state.counters.groups.skipped += bundle.groups.length;
			}
			input.onProgress?.({
				stage: 'groups',
				processed: bundle.groups.length,
				total: bundle.groups.length
			});
			await markStageDone('groups');
		}

		// 4. Declared APIs (resources)
		if (!stageDone('resources')) {
			if (inc('resources')) {
				const resourceStore = getProtectedResourceStore();
				for (const res of bundle.resources) {
					const canonical = canonicalizeResourceIdentifier(res.identifier, {
						trailingSlashSignificant: res.trailingSlashSignificant
					});
					if (!canonical.ok || isMcpResource(canonical.identifier)) {
						state.counters.resources.failed += 1;
						failures.push({
							stage: 'resources',
							id: res.identifier,
							reason: 'invalid or reserved resource identifier'
						});
						continue;
					}
					const scopeCheck = validateScopes(res.scopes);
					if (!scopeCheck.ok) {
						state.counters.resources.failed += 1;
						failures.push({
							stage: 'resources',
							id: res.identifier,
							reason: `invalid resource scopes: ${scopeCheck.reason}`
						});
						continue;
					}
					if (await resourceStore.find(namespace, canonical.identifier)) {
						state.counters.resources.skipped += 1;
						continue;
					}
					try {
						await recordSystemAudit(
							MIGRATION_ACTOR,
							'resource.create',
							canonical.identifier,
							{
								bucketId: bucket._id,
								ownerGroupId: bucket.ownerGroupId,
								targetScope: namespace
							}
						);
						await resourceStore.create({
							namespace,
							identifier: canonical.identifier,
							bucketId: bucket._id,
							name: res.name,
							scopes: scopeCheck.scopes,
							...(res.scopeDescriptions
								? { scopeDescriptions: res.scopeDescriptions }
								: {}),
							...(res.tokenFormat ? { tokenFormat: res.tokenFormat } : {}),
							...(res.accessTokenTTL !== undefined
								? { accessTokenTTL: res.accessTokenTTL }
								: {}),
							...(res.trailingSlashSignificant !== undefined
								? { trailingSlashSignificant: res.trailingSlashSignificant }
								: {}),
							...(res.checkedBy ? { checkedBy: res.checkedBy } : {}),
							...(res.requireCode !== undefined
								? { requireCode: res.requireCode }
								: {}),
							...(res.requirePasskey !== undefined
								? { requirePasskey: res.requirePasskey }
								: {}),
							...(res.signInEveryMinutes !== undefined
								? { signInEveryMinutes: res.signInEveryMinutes }
								: {})
						});
						state.counters.resources.created += 1;
					} catch (error) {
						state.counters.resources.failed += 1;
						failures.push({
							stage: 'resources',
							id: canonical.identifier,
							reason:
								error instanceof Error
									? error.message
									: 'resource import failed'
						});
					}
				}
			} else {
				state.counters.resources.skipped += bundle.resources.length;
			}
			input.onProgress?.({
				stage: 'resources',
				processed: bundle.resources.length,
				total: bundle.resources.length
			});
			await markStageDone('resources');
		}

		// 5. Applications (clients)
		if (!stageDone('clients')) {
			if (inc('clients')) {
				for (const client of bundle.clients) {
					const requiresSecret = needsSecret(
						toMetadata(client, client.clientId)
					);
					const masked =
						typeof client.clientSecret === 'string' &&
						isMaskedSecret(client.clientSecret);
					const missingSecret =
						requiresSecret &&
						(masked ||
							client.secretUnavailable === true ||
							client.clientSecret === undefined ||
							client.clientSecret.trim() === '');

					if (missingSecret && decisions.missingClientSecretPolicy === 'skip') {
						state.counters.clients.skipped += 1;
						continue;
					}

					const { secretUnavailable: _su, clientSecret, ...rest } = client;
					try {
						const imported = await importClient(
							bucket,
							{
								...rest,
								...(requiresSecret &&
								!missingSecret &&
								clientSecret !== undefined
									? { clientSecret }
									: {})
							},
							async () => {
								await recordSystemAudit(
									MIGRATION_ACTOR,
									'client.create',
									client.clientId,
									{
										bucketId: bucket._id,
										ownerGroupId: bucket.ownerGroupId,
										clientId: client.clientId
									}
								);
							}
						);
						if (imported.secretGenerated && imported.secret !== undefined) {
							rotatedSecrets[client.clientId] = imported.secret;
						}
						state.counters.clients.created += 1;
					} catch (error) {
						const status =
							error &&
							typeof error === 'object' &&
							'status' in error &&
							typeof error.status === 'number'
								? error.status
								: undefined;
						if (status === 409) {
							state.counters.clients.skipped += 1;
							continue;
						}
						state.counters.clients.failed += 1;
						failures.push({
							stage: 'clients',
							id: client.clientId,
							reason:
								error instanceof Error ? error.message : 'client import failed'
						});
					}
				}
			} else {
				state.counters.clients.skipped += bundle.clients.length;
			}
			input.onProgress?.({
				stage: 'clients',
				processed: bundle.clients.length,
				total: bundle.clients.length
			});
			await markStageDone('clients');
		}

		// Write rotated secrets immediately before streaming users so a later user failure never loses them.
		let rotatedSecretsFile: string | undefined;
		let osPermissionWarning: string | undefined;
		const rotatedCount = Object.keys(rotatedSecrets).length;
		if (rotatedCount > 0 && !input.returnRotatedSecrets) {
			const targetSecretsPath =
				input.rotatedSecretsPath ??
				path.join(
					input.packageDir,
					input.rotatedSecretsFormat === 'env'
						? 'rotated-secrets.env'
						: 'rotated-secrets.json'
				);
			const written = await writeRotatedSecrets({
				outputPath: targetSecretsPath,
				format: input.rotatedSecretsFormat ?? 'json',
				jobId,
				planHash: state.planHash,
				targetBucketId: bucket._id,
				clientSecrets: rotatedSecrets,
				overwrite: input.overwriteSecrets
			});
			rotatedSecretsFile = written.path;
			osPermissionWarning = written.osPermissionWarning;
		}

		// 6. Users (streaming NDJSON with line-offset checkpointing)
		if (!stageDone('users')) {
			if (inc('users')) {
				const usersPath = path.join(input.packageDir, bundle.usersFile);
				let sinceLastCheckpoint = 0;

				await streamUsersNdjson(usersPath, async ({ lineNumber, raw }) => {
					if (lineNumber <= state.usersProcessedLines) return;

					let parsed: MigrationUserRecord;
					try {
						parsed = JSON.parse(raw) as MigrationUserRecord;
					} catch {
						if (decisions.invalidUserPolicy === 'skip') {
							state.counters.users.skipped += 1;
						} else {
							state.counters.users.failed += 1;
							failures.push({
								stage: 'users',
								id: `line-${String(lineNumber)}`,
								line: lineNumber,
								reason: 'invalid JSON'
							});
						}
						state.usersProcessedLines = lineNumber;
						sinceLastCheckpoint += 1;
						if (sinceLastCheckpoint >= checkpointEvery) {
							state.updatedAt = new Date().toISOString();
							await input.checkpointStore.save(state);
							sinceLastCheckpoint = 0;
						}
						return;
					}

					try {
						const endUserInput = toImportEndUserInput(parsed, {
							includePasskeys: inc('passkeys'),
							includeTotp: inc('totpSecrets'),
							unsupportedPasswordPolicy: decisions.unsupportedPasswordPolicy,
							passkeyMismatchPolicy: decisions.passkeyMismatchPolicy,
							markPasswordlessForLazyMigration:
								decisions.markPasswordlessForLazyMigration,
							targetRpId
						});
						await importEndUser(bucket, endUserInput, async () => {
							await recordSystemAudit(
								MIGRATION_ACTOR,
								'enduser.create',
								endUserInput.id,
								{
									bucketId: bucket._id,
									ownerGroupId: bucket.ownerGroupId
								}
							);
						});
						state.counters.users.created += 1;
					} catch (error) {
						if (
							error instanceof DuplicateEndUserError &&
							error.field === 'id'
						) {
							state.counters.users.skipped += 1;
						} else if (
							error &&
							typeof error === 'object' &&
							'status' in error &&
							error.status === 409
						) {
							state.counters.users.conflicted += 1;
						} else if (decisions.invalidUserPolicy === 'skip') {
							state.counters.users.skipped += 1;
						} else {
							state.counters.users.failed += 1;
							failures.push({
								stage: 'users',
								id: parsed.id || `line-${String(lineNumber)}`,
								line: lineNumber,
								reason:
									error instanceof Error ? error.message : 'user import failed'
							});
						}
					}

					state.usersProcessedLines = lineNumber;
					sinceLastCheckpoint += 1;
					if (sinceLastCheckpoint >= checkpointEvery) {
						state.updatedAt = new Date().toISOString();
						await input.checkpointStore.save(state);
						sinceLastCheckpoint = 0;
						input.onProgress?.({
							stage: 'users',
							processed: lineNumber,
							total: bundle.userCount
						});
					}
				});
			} else {
				state.counters.users.skipped += bundle.userCount;
			}
			input.onProgress?.({
				stage: 'users',
				processed: bundle.userCount,
				total: bundle.userCount
			});
			await markStageDone('users');
		}

		// 7. Group memberships
		if (!stageDone('groupMemberships')) {
			if (inc('groups') && inc('users')) {
				const groupStore = getBucketGroupStore();
				for (const membership of bundle.groupMemberships) {
					const groupId = state.groupIdMap[membership.groupKey];
					if (!groupId) {
						state.counters.groupMemberships.skipped +=
							membership.userIds.length;
						continue;
					}
					const group = await groupStore.find(groupId);
					if (!group) {
						state.counters.groupMemberships.failed += 1;
						failures.push({
							stage: 'groupMemberships',
							id: membership.groupKey,
							reason: 'target group not found'
						});
						continue;
					}
					const existingMembers = new Set(await groupStore.memberIds(groupId));
					const toAdd = membership.userIds.filter(
						(uid) => !existingMembers.has(uid)
					);
					if (toAdd.length === 0) {
						state.counters.groupMemberships.skipped +=
							membership.userIds.length;
						continue;
					}
					try {
						await applyGroupChange(
							bucket,
							{ kind: 'admin' },
							group,
							{ add: toAdd },
							async (parts) => {
								await recordSystemAudit(
									MIGRATION_ACTOR,
									'bucketgroup.member.add',
									groupId,
									{
										bucketId: bucket._id,
										ownerGroupId: bucket.ownerGroupId,
										attributes: parts.attributes
									}
								);
							}
						);
						state.counters.groupMemberships.created += toAdd.length;
						state.counters.groupMemberships.skipped +=
							membership.userIds.length - toAdd.length;
					} catch (error) {
						state.counters.groupMemberships.failed += 1;
						failures.push({
							stage: 'groupMemberships',
							id: membership.groupKey,
							reason:
								error instanceof Error
									? error.message
									: 'membership import failed'
						});
					}
				}
			}
			await markStageDone('groupMemberships');
		}

		const status: ApplyReport['status'] =
			failures.length === 0 ? 'completed' : 'completed_with_errors';
		if (status === 'completed') {
			await input.checkpointStore.clear(jobId);
		} else {
			state.status = 'failed';
			state.lastError = `${String(failures.length)} item(s) failed`;
			state.updatedAt = new Date().toISOString();
			await input.checkpointStore.save(state);
		}

		return {
			jobId,
			planHash: state.planHash,
			targetBucketId: bucket._id,
			targetIssuer: plan.targetIssuer,
			status,
			counters: state.counters,
			...(rotatedSecretsFile ? { rotatedSecretsFile } : {}),
			rotatedSecretsCount: rotatedCount,
			...(input.returnRotatedSecrets && rotatedCount > 0
				? { rotatedSecrets }
				: {}),
			...(osPermissionWarning ? { osPermissionWarning } : {}),
			steps: plan.steps,
			failures
		};
	} catch (error) {
		state.status = 'failed';
		state.lastError =
			error instanceof Error ? error.message : 'interrupted migration';
		state.updatedAt = new Date().toISOString();
		await input.checkpointStore.save(state);
		throw error;
	}
}

export function renderCutoverMarkdown(report: ApplyReport): string {
	const lines: string[] = [
		'# Migration Cutover Summary',
		'',
		`- **Job ID**: \`${report.jobId}\``,
		`- **Plan Hash**: \`${report.planHash}\``,
		`- **Target Project**: \`${report.targetBucketId}\` (\`${report.targetIssuer}\`)`,
		`- **Status**: \`${report.status}\``,
		`- **Rotated Secrets Count**: ${String(report.rotatedSecretsCount)}`
	];
	if (report.rotatedSecretsFile) {
		lines.push(
			`- **Rotated Secrets File**: \`${report.rotatedSecretsFile}\` (owner-only 0600)`
		);
	}
	if (report.osPermissionWarning) {
		lines.push(`- **OS Permission Notice**: ${report.osPermissionWarning}`);
	}
	lines.push(
		'',
		'## Counters',
		'',
		'| Stage | Created | Skipped | Conflicted | Failed |',
		'| --- | ---: | ---: | ---: | ---: |'
	);
	for (const [stage, c] of Object.entries(report.counters)) {
		lines.push(
			`| ${stage} | ${String(c.created)} | ${String(c.skipped)} | ${String(c.conflicted)} | ${String(c.failed)} |`
		);
	}
	if (report.failures.length > 0) {
		lines.push('', '## Failures', '');
		for (const f of report.failures) {
			lines.push(
				`- **[${f.stage}]** \`${f.id}\`${f.line ? ` (line ${String(f.line)})` : ''}: ${f.reason}`
			);
		}
	}
	for (const phase of ['before_cutover', 'after_cutover'] as const) {
		const phaseSteps = report.steps.filter((s) => s.phase === phase);
		if (phaseSteps.length === 0) continue;
		lines.push('', `## Developer Steps — \`${phase}\``, '');
		for (const step of phaseSteps) {
			const mark = step.acknowledged ? 'x' : ' ';
			lines.push(
				`- [${mark}] **${step.title}** (\`${step.id}\`, *${step.severity}*): ${step.description}`
			);
		}
	}
	lines.push('');
	return lines.join('\n');
}
