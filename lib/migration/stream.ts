import crypto from 'node:crypto';
import fs from 'node:fs';
import readline from 'node:readline';

export interface StreamedLine {
	lineNumber: number;
	raw: string;
}

export interface StreamUsersResult {
	usersSha256: string;
	userCount: number;
}

/*
 * Streams a line-delimited UTF-8 NDJSON user file in O(1) memory while hashing exact raw file bytes
 * so integrity verification and line-offset checkpointing share a single pass.
 */
export async function streamUsersNdjson(
	filePath: string,
	onLine: (line: StreamedLine) => Promise<void> | void
): Promise<StreamUsersResult> {
	const hash = crypto.createHash('sha256');
	const rawStream = fs.createReadStream(filePath);
	rawStream.on('data', (chunk: string | Buffer) => {
		hash.update(chunk);
	});

	const rl = readline.createInterface({
		input: rawStream,
		crlfDelay: Infinity
	});

	let lineNumber = 0;
	let userCount = 0;
	try {
		for await (const raw of rl) {
			lineNumber += 1;
			if (raw.trim() === '') continue;
			userCount += 1;
			await onLine({ lineNumber, raw });
		}
	} finally {
		rl.close();
		rawStream.destroy();
	}

	return {
		usersSha256: hash.digest('hex'),
		userCount
	};
}
