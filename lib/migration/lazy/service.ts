import { getBucketStore, getUserStore } from '../../adapters/index.js';
import type { UserBucket } from '../../adapters/types.js';
import { AdminError } from '../../admin/auth/rbac.js';
import { canSignIn } from '../../end_users/can_sign_in.js';
import { mailDeliveryConfigured } from '../../mail/mailer.js';
import { invite } from '../../password_reset/challenge.js';
import {
	presentLazyProfile,
	validateAndBuildProfile,
	type ConfigureLazyMigrationInput,
	type LazyPasswordMigrationView
} from './validate.js';

export const DEFAULT_FINALIZE_MAX_EMAILS = 200;
export const MAX_FINALIZE_EMAILS = 500;

export interface LazyMigrationStatusView {
	profile: LazyPasswordMigrationView | null;
	progress: {
		pending: number;
		migrated: number;
	};
	mailConfigured: boolean;
	passwordLogin: boolean;
}

export interface FinalizeLazyMigrationInput {
	sendResetEmails?: boolean;
	maxEmails?: number;
}

export interface FinalizeLazyMigrationReport {
	cleared: number;
	outreach: {
		requested: boolean;
		sent: number;
		skipped: number;
		failed: number;
		capped: boolean;
	};
}

export async function getLazyMigrationStatus(
	bucket: UserBucket
): Promise<LazyMigrationStatusView> {
	const progress = await getUserStore(bucket._id).countLazyPasswordMigration();
	return {
		profile: presentLazyProfile(bucket.lazyPasswordMigration),
		progress,
		mailConfigured: await mailDeliveryConfigured(),
		passwordLogin: bucket.passwordLogin
	};
}

export async function configureLazyMigration(
	bucket: UserBucket,
	input: ConfigureLazyMigrationInput
): Promise<LazyMigrationStatusView> {
	const profile = await validateAndBuildProfile(
		input,
		bucket.lazyPasswordMigration
	);
	if (profile.enabled && !bucket.passwordLogin) {
		throw new AdminError(
			409,
			'cannot enable lazy password migration while password sign-in is disabled for this project',
			{ field: 'enabled' }
		);
	}
	const updated = await getBucketStore().update(bucket._id, {
		lazyPasswordMigration: profile
	});
	if (!updated) throw new AdminError(404, 'project not found');
	return getLazyMigrationStatus(updated);
}

export async function toggleLazyMigration(
	bucket: UserBucket,
	enabled: boolean
): Promise<LazyMigrationStatusView> {
	const existing = bucket.lazyPasswordMigration;
	if (!existing) {
		throw new AdminError(
			404,
			'no lazy password migration connector is configured for this project'
		);
	}
	if (enabled && !bucket.passwordLogin) {
		throw new AdminError(
			409,
			'cannot enable lazy password migration while password sign-in is disabled for this project',
			{ field: 'enabled' }
		);
	}
	const updated = await getBucketStore().update(bucket._id, {
		lazyPasswordMigration: {
			...existing,
			enabled,
			updatedAt: new Date()
		}
	});
	if (!updated) throw new AdminError(404, 'project not found');
	return getLazyMigrationStatus(updated);
}

export async function deleteLazyMigration(bucket: UserBucket): Promise<void> {
	await getBucketStore().update(bucket._id, {
		lazyPasswordMigration: undefined
	});
}

function clampMaxEmails(raw?: number): number {
	const value = raw ?? DEFAULT_FINALIZE_MAX_EMAILS;
	if (!Number.isInteger(value) || value < 1 || value > MAX_FINALIZE_EMAILS) {
		throw new AdminError(
			422,
			`maxEmails must be an integer between 1 and ${String(MAX_FINALIZE_EMAILS)}`,
			{ field: 'maxEmails' }
		);
	}
	return value;
}

/*
 * Pre-validates finalization conditions before the route writes its audit entry so a refused
 * outreach request leaves no misleading finalization audit record and mutates nothing.
 */
export async function assertCanFinalizeLazyMigration(
	bucket: UserBucket,
	input: FinalizeLazyMigrationInput
): Promise<void> {
	if (input.sendResetEmails === true) {
		clampMaxEmails(input.maxEmails);
		if (!(await mailDeliveryConfigured())) {
			throw new AdminError(
				422,
				'mail delivery must be configured before finalizing with password-reset emails',
				{ field: 'sendResetEmails' }
			);
		}
		if (!bucket.passwordLogin) {
			throw new AdminError(
				409,
				'password sign-in must be enabled before finalizing with password-reset emails',
				{ field: 'sendResetEmails' }
			);
		}
	}
	const { pending } = await getUserStore(
		bucket._id
	).countLazyPasswordMigration();
	if (!bucket.lazyPasswordMigration && pending === 0) {
		throw new AdminError(
			404,
			'no lazy password migration connector or pending users exist for this project'
		);
	}
}

export async function finalizeLazyMigration(
	bucket: UserBucket,
	input: FinalizeLazyMigrationInput
): Promise<FinalizeLazyMigrationReport> {
	const requested = input.sendResetEmails === true;
	const maxEmails = requested ? clampMaxEmails(input.maxEmails) : 0;

	/*
	 * Remove the connector profile and its sealed secret first so zero outbound legacy calls can
	 * happen during outreach even if an SMTP server stalls or fails mid-batch.
	 */
	await getBucketStore().update(bucket._id, {
		lazyPasswordMigration: undefined
	});

	const userStore = getUserStore(bucket._id);
	let sent = 0;
	let skipped = 0;
	let failed = 0;
	let capped = false;

	if (requested) {
		const sample = await userStore.listLazyPasswordPending(maxEmails + 1);
		capped = sample.length > maxEmails;
		const batch = sample.slice(0, maxEmails);
		for (const user of batch) {
			if (!canSignIn(user) || user.provisionedBy !== undefined) {
				skipped += 1;
				continue;
			}
			const outcome = await invite(user, bucket);
			if (outcome.outcome === 'sent') {
				sent += 1;
			} else if (outcome.outcome === 'rate_limited') {
				skipped += 1;
			} else {
				failed += 1;
			}
		}
	}

	const cleared = await userStore.clearLazyPasswordPending();
	return {
		cleared,
		outreach: {
			requested,
			sent,
			skipped,
			failed,
			capped
		}
	};
}
