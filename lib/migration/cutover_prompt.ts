import type { MigrationPlan, VerifyReport } from './types.js';

export interface CutoverPromptInput {
	jobId: string;
	source: string;
	targetBucketId: string;
	targetIssuer: string;
	planHash: string;
	plan: MigrationPlan;
	acknowledgedSteps: readonly string[];
	lastVerifyReport?: VerifyReport;
}

/*
 * Builds a deterministic, strictly allow-listed handoff prompt for an AI coding agent to finish
 * cutover tasks. Never accepts or prints raw secrets, password hashes, TOTP seeds, private keys,
 * or staged package payloads.
 */
export function renderCutoverPrompt(input: CutoverPromptInput): string {
	const ackSet = new Set(input.acknowledgedSteps);
	const lines: string[] = [
		`# FoxAuth Migration Cutover Plan (${input.source})`,
		'',
		`- **Job ID**: \`${input.jobId}\``,
		`- **Target Project ID**: \`${input.targetBucketId}\``,
		`- **Target Issuer**: \`${input.targetIssuer}\``,
		`- **Issuer Cutover Mode**: \`${input.plan.issuerCutoverMode}\``,
		`- **Approved Plan Hash**: \`${input.planHash}\``,
		...(input.lastVerifyReport
			? [
					`- **Latest Verification Verdict**: **${input.lastVerifyReport.verdict}**`
				]
			: []),
		'',
		input.plan.issuerCutoverMode === 'same-issuer'
			? 'This cutover keeps the same issuer URL; imported temporary public verification keys let existing JWTs validate while traffic moves over.'
			: 'This cutover changes the issuer URL (`new-issuer`). Update every downstream API and client to accept both the old and new issuer during the transition window before cutting over.',
		''
	];

	const degradedCapabilities = Object.entries(input.plan.capabilities).filter(
		([, entry]) => entry.status !== 'complete'
	);
	if (degradedCapabilities.length > 0) {
		lines.push('## Source Capability Notes', '');
		for (const [category, entry] of degradedCapabilities) {
			lines.push(
				`- **${category}** (\`${entry.status}\`): ${entry.reason ?? 'Not completely exported by source.'}`
			);
		}
		lines.push('');
	}

	const phases: Array<[string, 'before_cutover' | 'after_cutover']> = [
		['Before Cutover', 'before_cutover'],
		['After Cutover', 'after_cutover']
	];
	for (const [heading, phase] of phases) {
		const steps = input.plan.steps.filter((s) => s.phase === phase);
		if (steps.length === 0) continue;
		lines.push(`## ${heading}`, '');
		for (const step of steps) {
			const done = ackSet.has(step.id) || step.acknowledged;
			const marker = done ? 'x' : ' ';
			const suffix =
				step.relatedIds && step.relatedIds.length > 0
					? ` (affected: ${step.relatedIds.map((id) => `\`${id}\``).join(', ')})`
					: '';
			lines.push(
				`- [${marker}] **${step.title}** (\`${step.id}\`, *${step.severity}*): ${step.description}${suffix}`
			);
		}
		lines.push('');
	}

	lines.push(
		'## Verification & Safety',
		'',
		'1. Complete every unchecked blocking step above (never paste secrets, password hashes, or signing keys into chat or tickets).',
		'2. Acknowledge completed steps in the FoxAuth console (or via `migration_job_acknowledge`).',
		'3. Run the readiness check in the console (or `migration_job_verify`) and confirm the verdict is **GO** before switching traffic.',
		'4. After cutover completes cleanly, delete temporary local migration export files (`bundle.json`, `users.ndjson`, and any rotated-secrets file).'
	);

	return `${lines.join('\n')}\n`;
}
