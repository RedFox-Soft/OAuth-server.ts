import { constants as fsConstants } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';

import { MigrationError } from './errors.js';
import type { RotatedSecretsArtifact } from './types.js';

function formatEnvValue(value: string): string {
	return JSON.stringify(value);
}

function clientIdToEnvKey(clientId: string): string {
	return `FOXAUTH_CLIENT_SECRET_${clientId.replace(/[^A-Za-z0-9]/g, '_').toUpperCase()}`;
}

/*
 * Writes newly rotated application secrets exclusively to a dedicated file created with owner-only
 * permissions (`0o600`) from creation time (no create-then-chmod race). Existing files are refused
 * unless `overwrite` is explicitly requested. Never echoes secret values in errors.
 */
export async function writeRotatedSecrets(input: {
	outputPath: string;
	format: 'json' | 'env';
	jobId: string;
	planHash: string;
	targetBucketId: string;
	clientSecrets: Record<string, string>;
	overwrite?: boolean;
}): Promise<{ path: string; count: number; osPermissionWarning?: string }> {
	const entries = Object.entries(input.clientSecrets).sort(([a], [b]) =>
		a.localeCompare(b)
	);
	const count = entries.length;
	await fs.mkdir(path.dirname(input.outputPath), {
		recursive: true,
		mode: 0o700
	});

	const flags =
		fsConstants.O_WRONLY |
		fsConstants.O_CREAT |
		(input.overwrite === true ? fsConstants.O_TRUNC : fsConstants.O_EXCL);

	let content: string;
	if (input.format === 'env') {
		const lines = [
			`# FoxAuth rotated client secrets (job: ${input.jobId})`,
			`# planHash: ${input.planHash}`,
			...entries.map(
				([clientId, secret]) =>
					`${clientIdToEnvKey(clientId)}=${formatEnvValue(secret)}`
			),
			''
		];
		content = lines.join('\n');
	} else {
		const artifact: RotatedSecretsArtifact = {
			version: 1,
			jobId: input.jobId,
			planHash: input.planHash,
			targetBucketId: input.targetBucketId,
			generatedAt: new Date().toISOString(),
			clientSecrets: Object.fromEntries(entries)
		};
		content = `${JSON.stringify(artifact, null, 2)}\n`;
	}

	let handle: fs.FileHandle;
	try {
		handle = await fs.open(input.outputPath, flags, 0o600);
	} catch (error) {
		if (
			error &&
			typeof error === 'object' &&
			'code' in error &&
			error.code === 'EEXIST'
		) {
			throw new MigrationError(
				'secret_file_exists',
				`rotated secrets file already exists: ${input.outputPath} (pass --overwrite-secrets to replace)`,
				1
			);
		}
		throw new MigrationError(
			'io_error',
			`could not open rotated secrets file for writing: ${input.outputPath}`,
			1
		);
	}

	try {
		await handle.writeFile(content, 'utf8');
	} finally {
		await handle.close();
	}

	const osPermissionWarning =
		process.platform === 'win32'
			? 'Windows does not enforce POSIX 0600 mode bits; restrict host ACLs on this file and delete it after cutover.'
			: undefined;

	return {
		path: input.outputPath,
		count,
		...(osPermissionWarning ? { osPermissionWarning } : {})
	};
}
