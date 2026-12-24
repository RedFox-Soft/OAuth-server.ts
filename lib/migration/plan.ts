import {
	adapter,
	getBucketGroupStore,
	getBucketKeysStore,
	getBucketStore,
	getProtectedResourceStore,
	getUserStore
} from '../adapters/index.js';
import type { UserBucket } from '../adapters/types.js';
import { isAddressable } from '../admin/auth/bucketAddress.js';
import { ADMIN_BUCKET_ID } from '../admin/consts.js';
import {
	MAX_VERIFICATION_KEY_RETENTION_HOURS,
	MIN_VERIFICATION_KEY_RETENTION_HOURS
} from '../admin/key_lifecycle.js';
import { toMetadata } from '../admin/clients/service.js';
import { issuerFor } from '../configs/issuer.js';
import { isMaskedSecret } from '../helpers/masked_secret.js';
import { needsSecret } from '../models/client.js';
import { rpIdFor } from '../passkeys/relying_party.js';
import { namespaceOf } from '../resources/namespace.js';
import {
	canonicalJson,
	jwkKidOf,
	normalizeIssuer,
	sha256Hex
} from './canonical.js';
import { MigrationError } from './errors.js';
import {
	applyDecisionsOf,
	normalizeDecisions,
	type CategoryPlanSummary,
	type DeveloperStep,
	type MigrationDecisions,
	type MigrationPlan,
	type PlanIssue
} from './types.js';
import {
	validateMigrationPackage,
	type ValidatePackageResult
} from './validate.js';

function emptySummary(total = 0): CategoryPlanSummary {
	return {
		total,
		toImport: 0,
		toSkip: 0,
		conflicts: 0,
		warnings: 0,
		secretsUnavailable: 0,
		secretsToRotate: 0
	};
}

export async function computeTargetStateDigest(bucket: UserBucket): Promise<{
	digest: string;
	existingKids: Set<string>;
	existingProviderIds: Set<string>;
	existingClientIds: Set<string>;
	existingResourceIds: Set<string>;
	existingGroupNames: Set<string>;
	userCount: number;
}> {
	const namespace = namespaceOf(bucket);
	const [keys, resources, clients, groupsResult, userTally] = await Promise.all(
		[
			getBucketKeysStore().listByBucket(bucket._id),
			getProtectedResourceStore().listByBucket(bucket._id),
			adapter('Client').findByIndexed('bucketId', bucket._id),
			getBucketGroupStore().query(
				{ bucketId: bucket._id },
				{ startIndex: 0, count: 1000 }
			),
			getUserStore(bucket._id).tally()
		]
	);

	const existingKids = new Set(keys.map((k) => k.kid));
	const existingProviderIds = new Set(bucket.federation.map((p) => p.id));
	const existingClientIds = new Set(
		clients.map((c) => String(c.clientId)).filter((id) => id !== '')
	);
	const existingResourceIds = new Set(resources.map((r) => r.identifier));
	const existingGroupNames = new Set(
		groupsResult.groups.map((g) => g.displayName.toLowerCase())
	);

	const snapshot = {
		namespace,
		kids: [...existingKids].sort(),
		providers: [...existingProviderIds].sort(),
		clients: [...existingClientIds].sort(),
		resources: [...existingResourceIds].sort(),
		groups: [...existingGroupNames].sort(),
		userCount: userTally.total
	};

	return {
		digest: sha256Hex(canonicalJson(snapshot)),
		existingKids,
		existingProviderIds,
		existingClientIds,
		existingResourceIds,
		existingGroupNames,
		userCount: userTally.total
	};
}

function makeStep(
	acknowledgedSet: ReadonlySet<string>,
	step: Omit<DeveloperStep, 'acknowledged'>
): DeveloperStep {
	return {
		...step,
		acknowledged: acknowledgedSet.has(step.id)
	};
}

/*
 * Strictly read-only migration planner. Builds allow-listed review summaries, issuer cutover mode,
 * 3-phase developer checklist, and a deterministic `planHash` without forwarding any secret values.
 */
export async function planMigration(input: {
	packageDir: string;
	targetBucketId: string;
	decisions?: Partial<MigrationDecisions>;
}): Promise<{ plan: MigrationPlan; validation: ValidatePackageResult }> {
	const decisions = normalizeDecisions(input.decisions);
	const acknowledgedSet = new Set(decisions.acknowledgedSteps);

	if (
		!Number.isFinite(decisions.verificationKeyRetentionHours) ||
		decisions.verificationKeyRetentionHours <
			MIN_VERIFICATION_KEY_RETENTION_HOURS ||
		decisions.verificationKeyRetentionHours >
			MAX_VERIFICATION_KEY_RETENTION_HOURS
	) {
		throw new MigrationError(
			'validation_error',
			`verificationKeyRetentionHours must be between ${String(MIN_VERIFICATION_KEY_RETENTION_HOURS)} and ${String(MAX_VERIFICATION_KEY_RETENTION_HOURS)}`,
			2
		);
	}

	const bucket = await getBucketStore().find(input.targetBucketId);
	if (!bucket) {
		throw new MigrationError(
			'validation_error',
			`target project not found: ${input.targetBucketId}`,
			2
		);
	}

	const validation = await validateMigrationPackage(input.packageDir);
	const { bundle } = validation;
	const targetIssuer = issuerFor(bucket);
	const targetAddressable = isAddressable(bucket);
	const targetRpId = rpIdFor(bucket);
	const issuerCutoverMode =
		normalizeIssuer(bundle.sourceIssuer) === normalizeIssuer(targetIssuer)
			? 'same-issuer'
			: 'new-issuer';

	const targetState = await computeTargetStateDigest(bucket);

	const blockers: PlanIssue[] = [];
	const warnings: PlanIssue[] = [];
	const steps: DeveloperStep[] = [];

	if (bucket._id === ADMIN_BUCKET_ID || bucket.deletion !== undefined) {
		const message =
			bucket._id === ADMIN_BUCKET_ID
				? "the administrators' project cannot be migrated into"
				: 'the target project is scheduled for deletion';
		blockers.push({ code: 'forbidden_target', category: 'target', message });
		steps.push(
			makeStep(acknowledgedSet, {
				id: 'target-project-forbidden',
				phase: 'before_apply',
				severity: 'blocking',
				title: 'Choose a valid target project',
				description:
					'Select an active, non-administrators project that is not scheduled for deletion.',
				reason: message
			})
		);
	}

	for (const err of validation.errors) {
		blockers.push({
			code: 'bundle_validation_error',
			category: err.path,
			message: err.message
		});
	}

	const inc = (cat: keyof MigrationDecisions['includeCategories']) =>
		decisions.includeCategories[cat] !== false;

	// Verification keys
	const vkSummary = emptySummary(bundle.verificationKeys.length);
	if (!inc('verificationKeys')) {
		vkSummary.toSkip = bundle.verificationKeys.length;
	} else if (bundle.verificationKeys.length > 0 && !targetAddressable) {
		vkSummary.toSkip = bundle.verificationKeys.length;
		blockers.push({
			code: 'root_project_verification_keys',
			category: 'verificationKeys',
			message:
				'root-served projects cannot import per-project verification-only keys'
		});
		steps.push(
			makeStep(acknowledgedSet, {
				id: 'root-project-verification-keys',
				phase: 'before_apply',
				severity: 'blocking',
				title: 'Assign a dedicated project address or skip verification keys',
				description:
					'Assign a path, subdomain, or custom host address to the target project, or set includeCategories.verificationKeys to false.',
				reason:
					'Root-served projects share instance signing keys and refuse verification-only key imports.'
			})
		);
	} else {
		for (const entry of bundle.verificationKeys) {
			const kid = jwkKidOf(entry.jwk);
			if (kid !== '' && targetState.existingKids.has(kid)) {
				vkSummary.conflicts += 1;
				vkSummary.toSkip += 1;
			} else {
				vkSummary.toImport += 1;
			}
		}
	}

	if (vkSummary.toImport > 0) {
		steps.push(
			makeStep(acknowledgedSet, {
				id: 'verify-keys-expiry-window',
				phase: 'after_cutover',
				severity: 'advisory',
				title: 'Confirm temporary verification keys expire cleanly',
				description: `Temporary verification-only keys remain published for ${String(decisions.verificationKeyRetentionHours)} h before auto-expiring. Verify old tokens stop needing them before removal.`,
				reason: `${String(vkSummary.toImport)} verification-only key(s) scheduled for import.`
			})
		);
	}

	if (issuerCutoverMode === 'new-issuer') {
		steps.push(
			makeStep(acknowledgedSet, {
				id: 'new-issuer-api-dual-trust',
				phase: 'before_cutover',
				severity: 'blocking',
				title:
					'Update resource servers to trust both issuers during transition',
				description: `Source issuer (${bundle.sourceIssuer}) differs from target issuer (${targetIssuer}). Temporary verification keys alone do not prevent iss-mismatch rejections; configure consuming APIs to trust both issuers or expect immediate token re-issuance.`,
				reason: 'Issuer URL changes across cutover (new-issuer mode).'
			})
		);
	}

	// Federation providers
	const provSummary = emptySummary(bundle.federationProviders.length);
	if (!inc('federationProviders')) {
		provSummary.toSkip = bundle.federationProviders.length;
	} else {
		for (const prov of bundle.federationProviders) {
			if (targetState.existingProviderIds.has(prov.id)) {
				provSummary.conflicts += 1;
				provSummary.toSkip += 1;
				continue;
			}
			const masked =
				validation.maskedProviderSecrets.includes(prov.id) ||
				(typeof prov.clientSecret === 'string' &&
					isMaskedSecret(prov.clientSecret)) ||
				(typeof prov.signingKey === 'string' &&
					isMaskedSecret(prov.signingKey));
			const unavailable =
				masked ||
				prov.secretUnavailable === true ||
				prov.signingKeyUnavailable === true ||
				(prov.clientSecret === undefined && prov.signingKey === undefined);
			if (unavailable) {
				provSummary.secretsUnavailable += 1;
				provSummary.warnings += 1;
				warnings.push({
					code: 'provider_secret_unavailable',
					category: 'federationProviders',
					relatedId: prov.id,
					message: `provider ${prov.id} lacks a usable credential and will be imported disabled`
				});
				steps.push(
					makeStep(acknowledgedSet, {
						id: `configure-provider-secret:${prov.id}`,
						phase: 'before_cutover',
						severity: 'blocking',
						title: `Enter credential for sign-in provider "${prov.id}"`,
						description: `Provider "${prov.id}" will be imported disabled because its credential was unavailable or masked. Enter the real credential in the console and enable it before cutover.`,
						reason: masked
							? 'Masked placeholder detected in exported provider credential.'
							: 'Provider credential was unavailable in the source export.',
						relatedIds: [prov.id]
					})
				);
			}
			provSummary.toImport += 1;
		}
	}

	// Groups
	const groupSummary = emptySummary(bundle.groups.length);
	if (!inc('groups')) {
		groupSummary.toSkip = bundle.groups.length;
	} else {
		for (const group of bundle.groups) {
			if (targetState.existingGroupNames.has(group.displayName.toLowerCase())) {
				groupSummary.conflicts += 1;
				groupSummary.toSkip += 1;
			} else {
				groupSummary.toImport += 1;
			}
		}
	}

	// Declared APIs (resources)
	const resourceSummary = emptySummary(bundle.resources.length);
	if (!inc('resources')) {
		resourceSummary.toSkip = bundle.resources.length;
	} else {
		for (const res of bundle.resources) {
			if (targetState.existingResourceIds.has(res.identifier)) {
				resourceSummary.conflicts += 1;
				resourceSummary.toSkip += 1;
			} else {
				resourceSummary.toImport += 1;
			}
		}
	}

	// Applications (clients)
	const clientSummary = emptySummary(bundle.clients.length);
	if (!inc('clients')) {
		clientSummary.toSkip = bundle.clients.length;
	} else {
		for (const client of bundle.clients) {
			if (targetState.existingClientIds.has(client.clientId)) {
				clientSummary.conflicts += 1;
				clientSummary.toSkip += 1;
				continue;
			}
			const requiresSecret = needsSecret(toMetadata(client, client.clientId));
			const masked =
				validation.maskedClientSecrets.includes(client.clientId) ||
				(typeof client.clientSecret === 'string' &&
					isMaskedSecret(client.clientSecret));
			const unavailable =
				requiresSecret &&
				(masked ||
					client.secretUnavailable === true ||
					client.clientSecret === undefined ||
					client.clientSecret.trim() === '');

			if (unavailable) {
				clientSummary.secretsUnavailable += 1;
				if (decisions.missingClientSecretPolicy === 'skip') {
					clientSummary.toSkip += 1;
					warnings.push({
						code: 'client_secret_unavailable_skipped',
						category: 'clients',
						relatedId: client.clientId,
						message: `confidential application ${client.clientId} skipped because secret is unavailable`
					});
				} else {
					clientSummary.secretsToRotate += 1;
					clientSummary.toImport += 1;
					steps.push(
						makeStep(acknowledgedSet, {
							id: `rotate-client-secret:${client.clientId}`,
							phase: 'before_cutover',
							severity: 'blocking',
							title: `Update rotated client secret for "${client.clientId}"`,
							description: `A fresh secret will be generated during apply and written only to the owner-only rotated-secrets file. Deploy it to the application before cutover.`,
							reason: masked
								? 'Masked placeholder detected in exported clientSecret.'
								: 'Client secret was unavailable in the source export.',
							relatedIds: [client.clientId]
						})
					);
				}
			} else {
				clientSummary.toImport += 1;
			}
		}
	}

	// Users
	const userSummary = emptySummary(validation.userCount);
	if (!inc('users')) {
		userSummary.toSkip = validation.userCount;
	} else {
		const invalidCount = validation.totalInvalidUsers;
		const unsupportedPwCount = validation.unsupportedPasswordLines.length;
		if (invalidCount > 0) {
			if (decisions.invalidUserPolicy === 'fail') {
				for (const issue of validation.invalidUsers) {
					blockers.push({
						code: 'invalid_user_record',
						category: 'users',
						line: issue.line,
						relatedId: issue.id,
						message: `line ${String(issue.line)}: ${issue.reason}`
					});
				}
			} else {
				userSummary.warnings += invalidCount;
				userSummary.toSkip += invalidCount;
				warnings.push({
					code: 'invalid_users_skipped',
					category: 'users',
					message: `${String(invalidCount)} invalid user record(s) will be skipped per operator decision`
				});
			}
		}
		if (unsupportedPwCount > 0) {
			if (decisions.unsupportedPasswordPolicy === 'fail') {
				for (const issue of validation.unsupportedPasswordLines) {
					blockers.push({
						code: 'unsupported_password_hash',
						category: 'users',
						line: issue.line,
						relatedId: issue.id,
						message: `line ${String(issue.line)}: ${issue.reason}`
					});
				}
			} else {
				steps.push(
					makeStep(acknowledgedSet, {
						id: 'reset-unsupported-passwords',
						phase: 'before_cutover',
						severity: 'advisory',
						title: 'Notify affected users to reset passwords',
						description: `${String(unsupportedPwCount)} user(s) carry unsupported password hashes and will be imported without passwords (passwordSet: false). Send password-reset instructions before cutover.`,
						reason: 'Unsupported legacy or malformed password hash format.'
					})
				);
			}
		}
		userSummary.toImport = Math.max(
			0,
			validation.userCount - userSummary.toSkip
		);
		if (decisions.markPasswordlessForLazyMigration) {
			steps.push(
				makeStep(acknowledgedSet, {
					id: 'configure-lazy-password-migration',
					phase: 'before_cutover',
					severity: 'advisory',
					title: 'Configure lazy password migration connector',
					description:
						'Eligible imported password-less users will be marked as pending lazy password verification. Configure and enable the project’s legacy connector (AWS Cognito, Auth0/OIDC, or signed HTTPS webhook) before cutover.',
					reason:
						'Pre-seeded users without password hashes need an active connector to verify their legacy password on first sign-in.'
				})
			);
		}
	}

	// Passkey RP ID compatibility
	const mismatchedRpIds = Object.keys(validation.passkeyRpIdCounts).filter(
		(rpId) => rpId !== targetRpId
	);
	if (inc('users') && inc('passkeys') && mismatchedRpIds.length > 0) {
		const mismatchCount = mismatchedRpIds.reduce(
			(sum, rpId) => sum + (validation.passkeyRpIdCounts[rpId] ?? 0),
			0
		);
		const isBlocking = decisions.passkeyMismatchPolicy === 'block';
		if (isBlocking) {
			blockers.push({
				code: 'passkey_rpid_mismatch',
				category: 'passkeys',
				message: `${String(mismatchCount)} passkey(s) belong to RP ID(s) [${mismatchedRpIds.join(', ')}] instead of target RP ID ${targetRpId}`
			});
		} else {
			warnings.push({
				code: 'passkey_rpid_mismatch_skipped',
				category: 'passkeys',
				message: `${String(mismatchCount)} incompatible passkey(s) will be skipped`
			});
		}
		steps.push(
			makeStep(acknowledgedSet, {
				id: 'passkey-rpid-mismatch',
				phase: 'before_cutover',
				severity: isBlocking ? 'blocking' : 'advisory',
				title: 'Address passkey domain mismatch',
				description: `Passkeys bound to [${mismatchedRpIds.join(', ')}] cannot sign in on ${targetRpId}. Move the custom domain to preserve them, or skip them and ask users to re-register passkeys.`,
				reason: 'WebAuthn RP ID does not match the target project address.'
			})
		);
	}

	// Mandatory cleanup step (always present)
	steps.push(
		makeStep(acknowledgedSet, {
			id: 'cleanup-sensitive-artifacts',
			phase: 'after_cutover',
			severity: 'blocking',
			title: 'Delete temporary sensitive migration artifacts',
			description:
				'Once cutover is confirmed stable, securely delete bundle.json, users.ndjson, and any rotated-secrets file from disk.',
			reason:
				'Migration artifacts contain sensitive credential material and must not remain on disk after cutover.'
		})
	);

	const planHash = sha256Hex(
		canonicalJson({
			version: 1,
			bundleSha256: validation.bundleSha256,
			usersSha256: validation.usersSha256,
			decisions: applyDecisionsOf(decisions),
			targetBucketId: bucket._id,
			targetIssuer,
			targetStateDigest: targetState.digest
		})
	);

	const plan: MigrationPlan = {
		version: 1,
		planHash,
		generatedAt: new Date().toISOString(),
		source: bundle.source,
		sourceIssuer: bundle.sourceIssuer,
		targetBucketId: bucket._id,
		targetIssuer,
		targetAddressable,
		issuerCutoverMode,
		bundleSha256: validation.bundleSha256,
		usersSha256: validation.usersSha256,
		targetStateDigest: targetState.digest,
		capabilities: bundle.capabilities,
		summary: {
			verificationKeys: vkSummary,
			federationProviders: provSummary,
			groups: groupSummary,
			resources: resourceSummary,
			clients: clientSummary,
			users: userSummary
		},
		blockers,
		warnings,
		steps,
		canApply: blockers.length === 0
	};

	return { plan, validation };
}

export function renderPlanMarkdown(plan: MigrationPlan): string {
	const lines: string[] = [
		'# Migration Plan',
		'',
		`- **Plan Hash**: \`${plan.planHash}\``,
		`- **Source**: \`${plan.source}\` (\`${plan.sourceIssuer}\`)`,
		`- **Target Project**: \`${plan.targetBucketId}\` (\`${plan.targetIssuer}\`)`,
		`- **Issuer Cutover Mode**: \`${plan.issuerCutoverMode}\``,
		`- **Ready to Apply**: ${plan.canApply ? 'YES' : 'NO'}`,
		'',
		'## Summary',
		'',
		'| Category | Total | To Import | To Skip | Conflicts | Unavailable Secrets | To Rotate |',
		'| --- | ---: | ---: | ---: | ---: | ---: | ---: |'
	];
	for (const [cat, s] of Object.entries(plan.summary)) {
		lines.push(
			`| ${cat} | ${String(s.total)} | ${String(s.toImport)} | ${String(s.toSkip)} | ${String(s.conflicts)} | ${String(s.secretsUnavailable)} | ${String(s.secretsToRotate)} |`
		);
	}
	if (plan.blockers.length > 0) {
		lines.push('', '## Blockers', '');
		for (const b of plan.blockers) {
			lines.push(`- **[${b.category}]** ${b.message}`);
		}
	}
	if (plan.warnings.length > 0) {
		lines.push('', '## Warnings', '');
		for (const w of plan.warnings) {
			lines.push(`- **[${w.category}]** ${w.message}`);
		}
	}
	for (const phase of [
		'before_apply',
		'before_cutover',
		'after_cutover'
	] as const) {
		const phaseSteps = plan.steps.filter((s) => s.phase === phase);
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
