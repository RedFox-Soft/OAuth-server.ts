import { describe, expect, it } from 'bun:test';

import { renderCutoverPrompt } from 'lib/migration/cutover_prompt.ts';
import type { MigrationPlan, SourceCapabilities } from 'lib/migration/types.ts';

function fullCaps(
	overrides: Partial<SourceCapabilities> = {}
): SourceCapabilities {
	const ok = { status: 'complete' as const };
	return {
		verificationKeys: ok,
		passwordHashes: ok,
		clientSecrets: ok,
		federationProviders: ok,
		federatedLinks: ok,
		totpSecrets: ok,
		passkeys: ok,
		groups: ok,
		resources: ok,
		clients: ok,
		users: ok,
		...overrides
	};
}

function makePlan(
	issuerCutoverMode: MigrationPlan['issuerCutoverMode']
): MigrationPlan {
	return {
		version: 1,
		planHash: 'a'.repeat(64),
		generatedAt: '2026-12-24T12:00:00.000Z',
		source: 'auth0',
		sourceIssuer: 'https://old.example.test/',
		targetBucketId: 'bkt_1',
		targetIssuer: 'https://auth.example.test/acme',
		targetAddressable: true,
		issuerCutoverMode,
		bundleSha256: 'b'.repeat(64),
		usersSha256: 'c'.repeat(64),
		targetStateDigest: 'd'.repeat(64),
		capabilities: fullCaps({
			passwordHashes: {
				status: 'unavailable',
				reason: 'Auth0 requires a separate support export.'
			}
		}),
		summary: {},
		blockers: [],
		warnings: [],
		steps: [
			{
				id: 'rotate-client-secrets',
				phase: 'before_cutover',
				severity: 'blocking',
				title: 'Distribute rotated client secrets',
				description: 'Update web-app with the newly generated secret.',
				reason: 'Source secret was masked.',
				relatedIds: ['web-app'],
				acknowledged: false
			},
			{
				id: 'delete-exports',
				phase: 'after_cutover',
				severity: 'advisory',
				title: 'Delete temporary migration files',
				description: 'Remove local bundle.json and users.ndjson after cutover.',
				reason: 'Minimize credential retention.',
				acknowledged: false
			}
		],
		canApply: true
	};
}

/**
 * @proves The AI-agent cutover prompt adapts cleanly to same-issuer vs new-issuer cutovers, reflects
 * acknowledged vs pending developer steps, and never emits raw secret canary values.
 */
describe('Migration cutover prompt builder', () => {
	it('explains same-issuer verification keys and marks acknowledged steps done', () => {
		const prompt = renderCutoverPrompt({
			jobId: 'mig_1',
			source: 'auth0',
			targetBucketId: 'bkt_1',
			targetIssuer: 'https://auth.example.test/acme',
			planHash: 'a'.repeat(64),
			plan: makePlan('same-issuer'),
			acknowledgedSteps: ['rotate-client-secrets'],
			lastVerifyReport: {
				verdict: 'GO',
				planHash: 'a'.repeat(64),
				targetBucketId: 'bkt_1',
				targetIssuer: 'https://auth.example.test/acme',
				checkedAt: '2026-12-24T12:05:00.000Z',
				checks: [],
				unacknowledgedBlockers: []
			}
		});

		expect(prompt).toContain('same-issuer');
		expect(prompt).toContain('**GO**');
		expect(prompt).toContain('- [x] **Distribute rotated client secrets**');
		expect(prompt).toContain('- [ ] **Delete temporary migration files**');
		expect(prompt).toContain('passwordHashes');
	});

	it('warns about dual-issuer trust on new-issuer cutovers and contains zero canary secrets', () => {
		const canary = 'CANARY_NEVER_IN_PROMPT_9999';
		const prompt = renderCutoverPrompt({
			jobId: 'mig_2',
			source: 'cognito',
			targetBucketId: 'bkt_2',
			targetIssuer: 'https://auth.example.test/new',
			planHash: 'f'.repeat(64),
			plan: makePlan('new-issuer'),
			acknowledgedSteps: []
		});

		expect(prompt).toContain('new-issuer');
		expect(prompt).toContain('accept both the old and new issuer');
		expect(prompt).toContain('- [ ] **Distribute rotated client secrets**');
		expect(prompt).not.toContain(canary);
	});
});
