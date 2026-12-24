import type { UserBucket } from '../../adapters/types.js';
import { isMaskedSecret } from '../../helpers/masked_secret.js';
import { Client, needsSecret } from '../../models/client.js';
import { ADMIN_BUCKET_ID } from '../consts.js';
import { AdminError } from '../auth/rbac.js';
import {
	checkedPresentation,
	generateSecret,
	storeLogo,
	toMetadata,
	toView,
	validateAndStore,
	withLogo,
	type AdminClientView,
	type CreateClientInput
} from './service.js';

export type ImportClientRecord = () => Promise<unknown>;

export interface ImportClientInput extends Omit<CreateClientInput, 'clientId'> {
	clientId: string;
	clientSecret?: string;
}

export interface ImportClientResult {
	view: AdminClientView;
	secret?: string;
	secretGenerated: boolean;
}

function normalizeClientId(raw: string): string {
	if (typeof raw !== 'string') {
		throw new AdminError(422, 'clientId must be a non-empty string', {
			field: 'clientId'
		});
	}
	const trimmed = raw.trim();
	if (trimmed === '' || trimmed.length > 256 || /[\s\p{Cc}]/u.test(trimmed)) {
		throw new AdminError(
			422,
			'clientId must be 1–256 printable characters without whitespace',
			{ field: 'clientId' }
		);
	}
	return trimmed;
}

/*
 * Imports an administrator-managed OAuth 2.1 / OIDC application preserving its original `client_id`
 * and optional unmasked `client_secret` (specs/148). Reuses the console's own metadata validation,
 * logo storage, and store-level secret sealing.
 */
export async function importClient(
	bucket: UserBucket,
	input: ImportClientInput,
	record: ImportClientRecord
): Promise<ImportClientResult> {
	if (bucket._id === ADMIN_BUCKET_ID) {
		throw new AdminError(
			403,
			"the administrators' project cannot be imported into"
		);
	}
	if (bucket.deletion !== undefined) {
		throw new AdminError(409, 'this project is scheduled for deletion');
	}

	const clientId = normalizeClientId(input.clientId);
	if (await Client.tryFind(clientId, { administering: true })) {
		throw new AdminError(409, 'clientId already exists', {
			field: 'clientId'
		});
	}

	const logo = checkedPresentation(input);
	const metadata: Record<string, unknown> = {
		...toMetadata(input, clientId),
		bucketId: bucket._id
	};

	const requiresSecret = needsSecret(metadata);
	let generatedSecret: string | undefined;
	let secretGenerated = false;

	if (!requiresSecret) {
		if (input.clientSecret !== undefined) {
			throw new AdminError(422, 'a public client cannot hold a clientSecret', {
				field: 'clientSecret'
			});
		}
	} else if (input.clientSecret !== undefined) {
		if (
			input.clientSecret.trim() === '' ||
			isMaskedSecret(input.clientSecret)
		) {
			throw new AdminError(
				422,
				'clientSecret is empty or looks like a masked placeholder',
				{ field: 'clientSecret' }
			);
		}
		metadata.clientSecret = input.clientSecret;
		metadata.client_secret_expires_at = 0;
	} else {
		generatedSecret = generateSecret();
		metadata.clientSecret = generatedSecret;
		metadata.client_secret_expires_at = 0;
		secretGenerated = true;
	}

	await record();
	const client = await validateAndStore(metadata);
	await storeLogo(clientId, logo);
	return {
		view: await withLogo(toView(client)),
		...(generatedSecret !== undefined ? { secret: generatedSecret } : {}),
		secretGenerated
	};
}
