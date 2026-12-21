/*
 * Reproducible single-host Docker benchmark comparing FoxAuth against Keycloak, authentik,
 * Ory Hydra and Zitadel against PostgreSQL 17.
 *
 * Targets run strictly sequentially on an isolated bridge network so they never contend for CPU
 * or memory. Schema initialization and first-boot migrations run before timing starts.
 *
 * Usage:
 *   bun scripts/benchmark_compare.ts
 *   bun scripts/benchmark_compare.ts --only foxauth,keycloak --out bench-results.json
 */

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

type TargetId = 'foxauth' | 'keycloak' | 'authentik' | 'hydra' | 'zitadel';

const ALL_TARGETS: TargetId[] = [
	'foxauth',
	'keycloak',
	'authentik',
	'hydra',
	'zitadel'
];

const NETWORK = 'foxauth-bench-net';
const PG_CONTAINER = 'foxauth-bench-pg';
const PG_IMAGE = 'postgres:17';
const PG_USER = 'bench';
const PG_PASS = 'bench';
const PG_DB = 'bench';
const KC_OPT_IMAGE = 'foxauth-bench-kc-opt:local';
const FOXAUTH_KEYRING_VOL = 'foxauth-bench-keyring';

const COLD_START_RUNS = 3;
const IDLE_SETTLE_MS = 30_000;
const LOAD_CONCURRENCY = 20;
const LOAD_WARMUP_MS = 2_000;
const LOAD_DURATION_MS = 10_000;
const INIT_TIMEOUT_MS = 240_000;
const START_TIMEOUT_MS = 120_000;

interface ImageMeta {
	ref: string;
	id: string;
	digest: string;
	sizeBytes: number;
	version: string;
}

interface ContainerMemory {
	container: string;
	mib: number;
	raw: string;
}

interface EndpointBench {
	url: string;
	requests: number;
	errors: number;
	durationMs: number;
	rps: number;
	p50Ms: number;
	p95Ms: number;
}

interface TargetResult {
	id: TargetId;
	name: string;
	image: ImageMeta;
	appContainers: number;
	coldStartMs: number[];
	coldStartMedianMs: number;
	idleMemory: ContainerMemory[];
	idleMemoryTotalMib: number;
	idlePgMemoryMib: number;
	loadMemory: ContainerMemory[];
	loadMemoryTotalMib: number;
	discovery: EndpointBench;
	jwks: EndpointBench;
	notes: string[];
}

interface HostInfo {
	dockerServerVersion: string;
	cpus: number;
	memTotalBytes: number;
	osType: string;
	architecture: string;
	bunVersion: string;
	measuredAt: string;
	postgres: ImageMeta;
}

interface BenchmarkReport {
	host: HostInfo;
	results: TargetResult[];
}

interface CmdResult {
	exitCode: number;
	stdout: string;
	stderr: string;
}

function runCmd(args: string[], opts?: { cwd?: string }): CmdResult {
	const proc = Bun.spawnSync(args, {
		cwd: opts?.cwd,
		stdout: 'pipe',
		stderr: 'pipe'
	});
	return {
		exitCode: proc.exitCode ?? 1,
		stdout: proc.stdout.toString().trim(),
		stderr: proc.stderr.toString().trim()
	};
}

function mustRun(args: string[], opts?: { cwd?: string }): string {
	const res = runCmd(args, opts);
	if (res.exitCode !== 0) {
		throw new Error(
			`Command failed (${res.exitCode}): ${args.join(' ')}\nstdout: ${res.stdout}\nstderr: ${res.stderr}`
		);
	}
	return res.stdout;
}

function tryRun(args: string[]): void {
	runCmd(args);
}

function log(msg: string): void {
	console.log(`[${new Date().toISOString()}] ${msg}`);
}

function median(values: number[]): number {
	const sorted = [...values].sort((a, b) => a - b);
	const mid = Math.floor(sorted.length / 2);
	if (sorted.length % 2 === 1) {
		return sorted[mid] ?? 0;
	}
	return ((sorted[mid - 1] ?? 0) + (sorted[mid] ?? 0)) / 2;
}

function percentile(values: number[], p: number): number {
	if (values.length === 0) return 0;
	const sorted = [...values].sort((a, b) => a - b);
	const idx = Math.min(
		sorted.length - 1,
		Math.max(0, Math.ceil((p / 100) * sorted.length) - 1)
	);
	return sorted[idx] ?? 0;
}

function parseMemToMib(raw: string): number {
	const used = raw.split('/')[0]?.trim() ?? '';
	const match = /^([0-9]+(?:\.[0-9]+)?)\s*([KMGTP]?i?B)$/i.exec(used);
	if (!match) {
		throw new Error(`Could not parse docker stats memory usage: "${raw}"`);
	}
	const num = Number.parseFloat(match[1]);
	const unit = match[2].toLowerCase();
	switch (unit) {
		case 'b':
			return num / (1024 * 1024);
		case 'kib':
			return num / 1024;
		case 'kb':
			return (num * 1000) / (1024 * 1024);
		case 'mib':
			return num;
		case 'mb':
			return (num * 1_000_000) / (1024 * 1024);
		case 'gib':
			return num * 1024;
		case 'gb':
			return (num * 1_000_000_000) / (1024 * 1024);
		default:
			throw new Error(`Unsupported memory unit "${unit}" in "${raw}"`);
	}
}

function round1(n: number): number {
	return Math.round(n * 10) / 10;
}

function round2(n: number): number {
	return Math.round(n * 100) / 100;
}

function pullImage(ref: string): void {
	log(`Pulling image ${ref}...`);
	mustRun(['docker', 'pull', ref]);
}

function inspectImage(ref: string): ImageMeta {
	const out = mustRun(['docker', 'image', 'inspect', ref]);
	const parsed = JSON.parse(out) as Array<{
		Id?: string;
		Size?: number;
		RepoDigests?: string[];
		Config?: { Labels?: Record<string, string | undefined> | null };
	}>;
	if (parsed.length === 0) {
		throw new Error(`No inspect output for image ${ref}`);
	}
	const item = parsed[0];
	const labels = item.Config?.Labels ?? {};
	const version =
		labels['org.opencontainers.image.version'] ??
		labels['version'] ??
		labels['org.opencontainers.image.revision']?.slice(0, 12) ??
		'unknown';
	const digest = item.RepoDigests?.[0] ?? item.Id ?? '';
	return {
		ref,
		id: item.Id ?? '',
		digest,
		sizeBytes: item.Size ?? 0,
		version
	};
}

function getHostInfo(): HostInfo {
	const raw = mustRun([
		'docker',
		'info',
		'--format',
		'{{.ServerVersion}}|{{.NCPU}}|{{.MemTotal}}|{{.OSType}}|{{.Architecture}}'
	]);
	const [
		dockerServerVersion = '',
		cpusStr = '0',
		memStr = '0',
		osType = '',
		architecture = ''
	] = raw.split('|');
	return {
		dockerServerVersion,
		cpus: Number.parseInt(cpusStr, 10),
		memTotalBytes: Number.parseInt(memStr, 10),
		osType,
		architecture,
		bunVersion: Bun.version,
		measuredAt: new Date().toISOString().slice(0, 10),
		postgres: inspectImage(PG_IMAGE)
	};
}

function cleanupAll(): void {
	const names = mustRun([
		'docker',
		'ps',
		'-a',
		'--filter',
		'name=foxauth-bench',
		'--format',
		'{{.Names}}'
	]);
	for (const name of names.split('\n').filter(Boolean)) {
		tryRun(['docker', 'rm', '-f', name]);
	}
	tryRun(['docker', 'network', 'rm', NETWORK]);
	tryRun(['docker', 'volume', 'rm', FOXAUTH_KEYRING_VOL]);
	tryRun(['docker', 'rmi', '-f', KC_OPT_IMAGE]);
}

function cleanupTargetContainers(containers: string[]): void {
	for (const name of containers) {
		tryRun(['docker', 'rm', '-f', name]);
	}
	tryRun(['docker', 'rm', '-f', PG_CONTAINER]);
	tryRun(['docker', 'network', 'rm', NETWORK]);
}

async function startPostgres(): Promise<void> {
	mustRun(['docker', 'network', 'create', NETWORK]);
	mustRun([
		'docker',
		'run',
		'-d',
		'--name',
		PG_CONTAINER,
		'--network',
		NETWORK,
		'-e',
		`POSTGRES_USER=${PG_USER}`,
		'-e',
		`POSTGRES_PASSWORD=${PG_PASS}`,
		'-e',
		`POSTGRES_DB=${PG_DB}`,
		PG_IMAGE
	]);
	const deadline = Date.now() + 60_000;
	while (Date.now() < deadline) {
		const res = runCmd([
			'docker',
			'exec',
			PG_CONTAINER,
			'pg_isready',
			'-U',
			PG_USER,
			'-d',
			PG_DB
		]);
		if (res.exitCode === 0) return;
		await Bun.sleep(250);
	}
	throw new Error('PostgreSQL did not become ready within 60s');
}

function sampleMemory(containers: string[]): ContainerMemory[] {
	if (containers.length === 0) return [];
	const out = mustRun([
		'docker',
		'stats',
		'--no-stream',
		'--format',
		'{{.Name}}\t{{.MemUsage}}',
		...containers
	]);
	return out
		.split('\n')
		.filter(Boolean)
		.map((line) => {
			const [container = '', raw = ''] = line.split('\t');
			return {
				container,
				mib: round1(parseMemToMib(raw)),
				raw
			};
		});
}

function isContainerRunning(name: string): boolean {
	const res = runCmd([
		'docker',
		'inspect',
		'--format',
		'{{.State.Running}}',
		name
	]);
	return res.exitCode === 0 && res.stdout === 'true';
}

async function waitForDiscovery(
	url: string,
	timeoutMs: number,
	extraCheck?: () => boolean
): Promise<Record<string, unknown>> {
	const deadline = Date.now() + timeoutMs;
	let lastErr = '';
	while (Date.now() < deadline) {
		try {
			const res = await fetch(url, {
				signal: AbortSignal.timeout(2_000),
				headers: { connection: 'close' }
			});
			if (res.status === 200) {
				const body = (await res.json()) as Record<string, unknown>;
				if (
					typeof body.jwks_uri === 'string' &&
					(!extraCheck || extraCheck())
				) {
					return body;
				}
				lastErr = `200 without jwks_uri or extraCheck failed`;
			} else {
				lastErr = `HTTP ${res.status}`;
			}
		} catch (err) {
			lastErr = err instanceof Error ? err.message : String(err);
		}
		await Bun.sleep(50);
	}
	throw new Error(
		`Timed out waiting for discovery at ${url} after ${timeoutMs}ms (last: ${lastErr})`
	);
}

function rewriteOrigin(urlStr: string, hostPort: number): string {
	const parsed = new URL(urlStr);
	return `http://127.0.0.1:${hostPort}${parsed.pathname}${parsed.search}`;
}

async function runLoad(
	url: string,
	durationMs: number,
	recordLatencies: boolean
): Promise<{
	requests: number;
	errors: number;
	elapsedMs: number;
	latencies: number[];
}> {
	const latencies: number[] = [];
	let requests = 0;
	let errors = 0;
	const start = performance.now();
	const end = start + durationMs;

	const workers = Array.from({ length: LOAD_CONCURRENCY }, async () => {
		while (performance.now() < end) {
			const t0 = performance.now();
			try {
				const res = await fetch(url, {
					headers: { connection: 'keep-alive' }
				});
				await res.text();
				const dt = performance.now() - t0;
				requests += 1;
				if (res.status !== 200) {
					errors += 1;
				} else if (recordLatencies) {
					latencies.push(dt);
				}
			} catch {
				requests += 1;
				errors += 1;
			}
		}
	});

	await Promise.all(workers);
	return {
		requests,
		errors,
		elapsedMs: performance.now() - start,
		latencies
	};
}

async function benchEndpoint(url: string): Promise<EndpointBench> {
	await runLoad(url, LOAD_WARMUP_MS, false);
	const res = await runLoad(url, LOAD_DURATION_MS, true);
	return {
		url,
		requests: res.requests,
		errors: res.errors,
		durationMs: round1(res.elapsedMs),
		rps: Math.round((res.requests / res.elapsedMs) * 1000),
		p50Ms: round2(percentile(res.latencies, 50)),
		p95Ms: round2(percentile(res.latencies, 95))
	};
}

async function measureRunningStack(opts: {
	id: TargetId;
	name: string;
	image: ImageMeta;
	appContainers: string[];
	discoveryUrl: string;
	hostPort: number;
	notes: string[];
	extraReadyCheck?: () => boolean;
}): Promise<TargetResult> {
	// Ensure stopped before timed cold starts.
	mustRun(['docker', 'stop', ...opts.appContainers]);

	const coldStartMs: number[] = [];
	let discoveryDoc: Record<string, unknown> = {};

	for (let run = 1; run <= COLD_START_RUNS; run += 1) {
		log(`[${opts.id}] Cold start run ${run}/${COLD_START_RUNS}...`);
		const t0 = performance.now();
		mustRun(['docker', 'start', ...opts.appContainers]);
		discoveryDoc = await waitForDiscovery(
			opts.discoveryUrl,
			START_TIMEOUT_MS,
			opts.extraReadyCheck
		);
		const elapsed = Math.round(performance.now() - t0);
		coldStartMs.push(elapsed);
		log(`[${opts.id}] Cold start run ${run}: ${elapsed} ms`);
		if (run < COLD_START_RUNS) {
			mustRun(['docker', 'stop', ...opts.appContainers]);
		}
	}

	const rawJwksUri =
		typeof discoveryDoc.jwks_uri === 'string' ? discoveryDoc.jwks_uri : '';
	if (!rawJwksUri) {
		throw new Error(`[${opts.id}] Discovery JSON missing jwks_uri`);
	}
	const jwksUrl = rewriteOrigin(rawJwksUri, opts.hostPort);
	log(`[${opts.id}] JWKS URL: ${jwksUrl}`);

	// Warmup requests before idle settle.
	for (let i = 0; i < 10; i += 1) {
		const dRes = await fetch(opts.discoveryUrl);
		await dRes.text();
		const jRes = await fetch(jwksUrl);
		await jRes.text();
	}

	log(`[${opts.id}] Settling ${IDLE_SETTLE_MS / 1000}s for idle RAM...`);
	await Bun.sleep(IDLE_SETTLE_MS);

	const idleAll = sampleMemory([...opts.appContainers, PG_CONTAINER]);
	const idleMemory = idleAll.filter((m) =>
		opts.appContainers.includes(m.container)
	);
	const idlePg = idleAll.find((m) => m.container === PG_CONTAINER);
	const idleMemoryTotalMib = round1(
		idleMemory.reduce((sum, m) => sum + m.mib, 0)
	);
	log(
		`[${opts.id}] Idle RAM (app): ${idleMemoryTotalMib} MiB (pg: ${idlePg?.mib ?? 0} MiB)`
	);

	log(`[${opts.id}] Benchmarking Discovery...`);
	const discovery = await benchEndpoint(opts.discoveryUrl);
	log(
		`[${opts.id}] Discovery: ${discovery.rps} RPS, p50=${discovery.p50Ms}ms, p95=${discovery.p95Ms}ms, errors=${discovery.errors}`
	);

	log(`[${opts.id}] Benchmarking JWKS...`);
	const jwks = await benchEndpoint(jwksUrl);
	log(
		`[${opts.id}] JWKS: ${jwks.rps} RPS, p50=${jwks.p50Ms}ms, p95=${jwks.p95Ms}ms, errors=${jwks.errors}`
	);

	const loadMemory = sampleMemory(opts.appContainers);
	const loadMemoryTotalMib = round1(
		loadMemory.reduce((sum, m) => sum + m.mib, 0)
	);
	log(`[${opts.id}] Load RAM (app): ${loadMemoryTotalMib} MiB`);

	return {
		id: opts.id,
		name: opts.name,
		image: opts.image,
		appContainers: opts.appContainers.length,
		coldStartMs,
		coldStartMedianMs: Math.round(median(coldStartMs)),
		idleMemory,
		idleMemoryTotalMib,
		idlePgMemoryMib: idlePg?.mib ?? 0,
		loadMemory,
		loadMemoryTotalMib,
		discovery,
		jwks,
		notes: opts.notes
	};
}

async function benchFoxAuth(imageRef: string): Promise<TargetResult> {
	const appName = 'foxauth-bench-app';
	const port = 18080;
	const pgUrl = `postgres://${PG_USER}:${PG_PASS}@${PG_CONTAINER}:5432/${PG_DB}`;
	const discoveryUrl = `http://127.0.0.1:${port}/.well-known/openid-configuration`;

	if (!imageRef.endsWith(':local')) {
		pullImage(imageRef);
	}
	const image = inspectImage(imageRef);
	if (image.version === 'unknown') {
		image.version = '2.5.0';
	}

	await startPostgres();
	try {
		tryRun(['docker', 'volume', 'rm', FOXAUTH_KEYRING_VOL]);
		mustRun(['docker', 'volume', 'create', FOXAUTH_KEYRING_VOL]);

		log('[foxauth] Running schema setup and migrations...');
		const setupScript = [
			'chown bun:bun /app/keyring',
			'chmod 700 /app/keyring',
			'bun run db:setup:pg',
			'bun run db:migrate'
		].join(' && ');
		mustRun([
			'docker',
			'run',
			'--rm',
			'--network',
			NETWORK,
			'--user',
			'0:0',
			'-e',
			`ISSUER=http://127.0.0.1:${port}`,
			'-e',
			`POSTGRES_URL=${pgUrl}`,
			'-v',
			`${FOXAUTH_KEYRING_VOL}:/app/keyring`,
			imageRef,
			'sh',
			'-c',
			setupScript
		]);

		// Disable the default per-origin public rate limiter via SQL so this works identically
		// against both bundled and unbundled FoxAuth images.
		const appConfigId = new Bun.CryptoHasher('sha256')
			.update('appConfig')
			.digest('hex')
			.slice(0, 24);
		mustRun([
			'docker',
			'exec',
			PG_CONTAINER,
			'psql',
			'-U',
			PG_USER,
			'-d',
			PG_DB,
			'-v',
			'ON_ERROR_STOP=1',
			'-c',
			`INSERT INTO "serviceConfig" (id, doc, expires_at) VALUES ('${appConfigId}', '{"rateLimit.enabled":false}'::jsonb, NULL) ON CONFLICT (id) DO UPDATE SET doc = EXCLUDED.doc;`
		]);

		mustRun([
			'docker',
			'run',
			'-d',
			'--name',
			appName,
			'--network',
			NETWORK,
			'-p',
			`${port}:3000`,
			'-e',
			`ISSUER=http://127.0.0.1:${port}`,
			'-e',
			`POSTGRES_URL=${pgUrl}`,
			'-v',
			`${FOXAUTH_KEYRING_VOL}:/app/keyring`,
			imageRef
		]);

		await waitForDiscovery(discoveryUrl, INIT_TIMEOUT_MS);

		return await measureRunningStack({
			id: 'foxauth',
			name: 'FoxAuth',
			image,
			appContainers: [appName],
			discoveryUrl,
			hostPort: port,
			notes: [
				'Default per-origin public rate limiter (1,200 req/60s) disabled via serviceConfig for the synthetic localhost load test.',
				'Includes built-in login/consent UI, user store, admin console, and keyring sealing.'
			]
		});
	} finally {
		cleanupTargetContainers([appName]);
		tryRun(['docker', 'volume', 'rm', FOXAUTH_KEYRING_VOL]);
	}
}

async function benchKeycloak(): Promise<TargetResult> {
	const imageRef = 'quay.io/keycloak/keycloak:latest';
	const appName = 'foxauth-bench-kc';
	const port = 18081;
	const discoveryUrl = `http://127.0.0.1:${port}/realms/master/.well-known/openid-configuration`;

	pullImage(imageRef);
	const image = inspectImage(imageRef);

	const tmpDir = mkdtempSync(join(tmpdir(), 'foxauth-bench-kc-'));
	await startPostgres();
	try {
		log('[keycloak] Building optimized Quarkus image (--db=postgres)...');
		writeFileSync(
			join(tmpDir, 'Dockerfile'),
			`FROM ${imageRef}\nRUN /opt/keycloak/bin/kc.sh build --db=postgres\n`
		);
		mustRun(['docker', 'build', '-t', KC_OPT_IMAGE, tmpDir]);

		log('[keycloak] Starting once to run database migrations...');
		mustRun([
			'docker',
			'run',
			'-d',
			'--name',
			appName,
			'--network',
			NETWORK,
			'-p',
			`${port}:8080`,
			'-e',
			'KC_DB=postgres',
			'-e',
			`KC_DB_URL=jdbc:postgresql://${PG_CONTAINER}:5432/${PG_DB}`,
			'-e',
			`KC_DB_USERNAME=${PG_USER}`,
			'-e',
			`KC_DB_PASSWORD=${PG_PASS}`,
			'-e',
			'KC_HTTP_ENABLED=true',
			'-e',
			'KC_HOSTNAME_STRICT=false',
			'-e',
			'KC_BOOTSTRAP_ADMIN_USERNAME=admin',
			'-e',
			'KC_BOOTSTRAP_ADMIN_PASSWORD=admin',
			KC_OPT_IMAGE,
			'start',
			'--optimized'
		]);

		await waitForDiscovery(discoveryUrl, INIT_TIMEOUT_MS);

		return await measureRunningStack({
			id: 'keycloak',
			name: 'Keycloak',
			image,
			appContainers: [appName],
			discoveryUrl,
			hostPort: port,
			notes: [
				'Pre-built with `kc.sh build --db=postgres` and started with `start --optimized` (production mode, not `start-dev`).',
				'Image size reported for stock `quay.io/keycloak/keycloak:latest`.'
			]
		});
	} finally {
		cleanupTargetContainers([appName]);
		tryRun(['docker', 'rmi', '-f', KC_OPT_IMAGE]);
		rmSync(tmpDir, { recursive: true, force: true });
	}
}

async function benchAuthentik(): Promise<TargetResult> {
	const imageRef = 'ghcr.io/goauthentik/server:2026.11.1';
	const serverName = 'foxauth-bench-ak-server';
	const workerName = 'foxauth-bench-ak-worker';
	const port = 18082;
	const discoveryUrl = `http://127.0.0.1:${port}/application/o/bench/.well-known/openid-configuration`;

	pullImage(imageRef);
	const image = inspectImage(imageRef);

	const tmpDir = mkdtempSync(join(tmpdir(), 'foxauth-bench-ak-'));
	const blueprintDir = join(tmpDir, 'custom');
	const blueprintPath = join(blueprintDir, 'bench-oidc.yaml');
	mkdirSync(blueprintDir, { recursive: true });
	writeFileSync(
		blueprintPath,
		[
			'version: 1',
			'metadata:',
			'  name: Bench OIDC Provider',
			'entries:',
			'  - model: authentik_providers_oauth2.oauth2provider',
			'    state: present',
			'    id: bench-oidc-provider',
			'    identifiers:',
			'      name: bench-oidc',
			'    attrs:',
			'      authorization_flow: !Find [authentik_flows.flow, [slug, default-provider-authorization-implicit-consent]]',
			'      invalidation_flow: !Find [authentik_flows.flow, [slug, default-provider-invalidation-flow]]',
			'      client_type: confidential',
			'      client_id: bench-client',
			'      client_secret: bench-secret-0123456789abcdef',
			'      signing_key: !Find [authentik_crypto.certificatekeypair, [name, authentik Self-signed Certificate]]',
			'      redirect_uris:',
			'        - matching_mode: strict',
			'          url: http://127.0.0.1:9999/cb',
			'  - model: authentik_core.application',
			'    state: present',
			'    identifiers:',
			'      slug: bench',
			'    attrs:',
			'      name: Bench',
			'      provider: !KeyOf bench-oidc-provider'
		].join('\n') + '\n'
	);

	await startPostgres();
	try {
		const envArgs = [
			'-e',
			`AUTHENTIK_POSTGRESQL__HOST=${PG_CONTAINER}`,
			'-e',
			`AUTHENTIK_POSTGRESQL__USER=${PG_USER}`,
			'-e',
			`AUTHENTIK_POSTGRESQL__NAME=${PG_DB}`,
			'-e',
			`AUTHENTIK_POSTGRESQL__PASSWORD=${PG_PASS}`,
			'-e',
			'AUTHENTIK_SECRET_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
		];

		log('[authentik] Creating server and worker containers...');
		mustRun([
			'docker',
			'create',
			'--name',
			serverName,
			'--network',
			NETWORK,
			'-p',
			`${port}:9000`,
			...envArgs,
			imageRef,
			'server'
		]);
		mustRun([
			'docker',
			'create',
			'--name',
			workerName,
			'--network',
			NETWORK,
			...envArgs,
			imageRef,
			'worker'
		]);

		// Copy blueprint dir into /blueprints so authentik picks up custom/bench-oidc.yaml without Windows bind-mount issues.
		mustRun(['docker', 'cp', blueprintDir, `${workerName}:/blueprints/`]);

		log(
			'[authentik] Starting server and worker for initial migration & blueprint...'
		);
		mustRun(['docker', 'start', serverName, workerName]);

		await waitForDiscovery(discoveryUrl, INIT_TIMEOUT_MS, () =>
			isContainerRunning(workerName)
		);

		return await measureRunningStack({
			id: 'authentik',
			name: 'authentik',
			image,
			appContainers: [serverName, workerName],
			discoveryUrl,
			hostPort: port,
			extraReadyCheck: () => isContainerRunning(workerName),
			notes: [
				'Official PostgreSQL-only deployment (authentik 2025.10+ dropped Redis): `server` + `worker` containers sharing one image.',
				'Minimal OAuth2Provider/Application blueprint (`bench`) installed before timed cold starts so Discovery and JWKS return HTTP 200.'
			]
		});
	} finally {
		cleanupTargetContainers([serverName, workerName]);
		rmSync(tmpDir, { recursive: true, force: true });
	}
}

async function benchHydra(): Promise<TargetResult> {
	const imageRef = 'oryd/hydra:latest';
	const appName = 'foxauth-bench-hydra';
	const port = 18083;
	const dsn = `postgres://${PG_USER}:${PG_PASS}@${PG_CONTAINER}:5432/${PG_DB}?sslmode=disable`;
	const discoveryUrl = `http://127.0.0.1:${port}/.well-known/openid-configuration`;

	pullImage(imageRef);
	const image = inspectImage(imageRef);

	await startPostgres();
	try {
		log('[hydra] Running SQL migrations...');
		mustRun([
			'docker',
			'run',
			'--rm',
			'--network',
			NETWORK,
			'-e',
			`DSN=${dsn}`,
			imageRef,
			'migrate',
			'sql',
			'-e',
			'--yes'
		]);

		mustRun([
			'docker',
			'run',
			'-d',
			'--name',
			appName,
			'--network',
			NETWORK,
			'-p',
			`${port}:4444`,
			'-e',
			`DSN=${dsn}`,
			'-e',
			`URLS_SELF_ISSUER=http://127.0.0.1:${port}`,
			'-e',
			'SECRETS_SYSTEM=0123456789abcdef0123456789abcdef',
			imageRef,
			'serve',
			'all',
			'--dev'
		]);

		await waitForDiscovery(discoveryUrl, INIT_TIMEOUT_MS);

		return await measureRunningStack({
			id: 'hydra',
			name: 'Ory Hydra',
			image,
			appContainers: [appName],
			discoveryUrl,
			hostPort: port,
			notes: [
				'OAuth 2.0 / OIDC core only: no user store, no login/consent UI, no admin console. Pairing it with a login app or Ory Kratos adds separate containers and memory.',
				'Started with `serve all --dev` (plain HTTP on localhost; PostgreSQL 17 backend).'
			]
		});
	} finally {
		cleanupTargetContainers([appName]);
	}
}

async function benchZitadel(): Promise<TargetResult> {
	const imageRef = 'ghcr.io/zitadel/zitadel:latest';
	const appName = 'foxauth-bench-zitadel';
	const port = 18084;
	const masterKey = '0123456789abcdef0123456789abcdef';
	const discoveryUrl = `http://127.0.0.1:${port}/.well-known/openid-configuration`;

	pullImage(imageRef);
	const image = inspectImage(imageRef);

	await startPostgres();
	try {
		const envArgs = [
			'-e',
			`ZITADEL_DATABASE_POSTGRES_HOST=${PG_CONTAINER}`,
			'-e',
			'ZITADEL_DATABASE_POSTGRES_PORT=5432',
			'-e',
			`ZITADEL_DATABASE_POSTGRES_DATABASE=${PG_DB}`,
			'-e',
			`ZITADEL_DATABASE_POSTGRES_USER_USERNAME=${PG_USER}`,
			'-e',
			`ZITADEL_DATABASE_POSTGRES_USER_PASSWORD=${PG_PASS}`,
			'-e',
			'ZITADEL_DATABASE_POSTGRES_USER_SSL_MODE=disable',
			'-e',
			`ZITADEL_DATABASE_POSTGRES_ADMIN_USERNAME=${PG_USER}`,
			'-e',
			`ZITADEL_DATABASE_POSTGRES_ADMIN_PASSWORD=${PG_PASS}`,
			'-e',
			'ZITADEL_DATABASE_POSTGRES_ADMIN_SSL_MODE=disable',
			'-e',
			'ZITADEL_EXTERNALSECURE=false',
			'-e',
			`ZITADEL_EXTERNALPORT=${port}`,
			'-e',
			'ZITADEL_EXTERNALDOMAIN=127.0.0.1'
		];

		log('[zitadel] Running one-time initialization (init + setup)...');
		mustRun([
			'docker',
			'run',
			'--rm',
			'--network',
			NETWORK,
			...envArgs,
			imageRef,
			'init',
			'zitadel'
		]);
		mustRun([
			'docker',
			'run',
			'--rm',
			'--network',
			NETWORK,
			...envArgs,
			imageRef,
			'setup',
			'--masterkey',
			masterKey,
			'--tlsMode',
			'disabled'
		]);

		mustRun([
			'docker',
			'run',
			'-d',
			'--name',
			appName,
			'--network',
			NETWORK,
			'-p',
			`${port}:8080`,
			...envArgs,
			imageRef,
			'start',
			'--masterkey',
			masterKey,
			'--tlsMode',
			'disabled'
		]);

		await waitForDiscovery(discoveryUrl, INIT_TIMEOUT_MS);

		return await measureRunningStack({
			id: 'zitadel',
			name: 'Zitadel',
			image,
			appContainers: [appName],
			discoveryUrl,
			hostPort: port,
			notes: [
				'One-time `init` and `setup` run before timed cold starts; timed container runs `start --tlsMode disabled` against PostgreSQL 17.'
			]
		});
	} finally {
		cleanupTargetContainers([appName]);
	}
}

function parseArgs(argv: string[]): {
	only: TargetId[];
	outPath?: string;
	foxauthImage: string;
} {
	let only: TargetId[] = [...ALL_TARGETS];
	let outPath: string | undefined;
	let foxauthImage = 'ghcr.io/redfox-soft/oauth-server-ts:2.5.0';

	for (let i = 0; i < argv.length; i += 1) {
		const arg = argv[i];
		if (arg === '--only') {
			const val = argv[i + 1] ?? '';
			i += 1;
			const parsed = val
				.split(',')
				.map((s) => s.trim())
				.filter(Boolean);
			const invalid = parsed.filter(
				(s) => !ALL_TARGETS.includes(s as TargetId)
			);
			if (invalid.length > 0 || parsed.length === 0) {
				throw new Error(
					`Invalid --only value "${val}". Valid targets: ${ALL_TARGETS.join(', ')}`
				);
			}
			only = parsed as TargetId[];
		} else if (arg === '--out') {
			outPath = argv[i + 1];
			i += 1;
		} else if (arg === '--foxauth-image') {
			const val = argv[i + 1];
			if (!val) {
				throw new Error('Missing value for --foxauth-image');
			}
			foxauthImage = val;
			i += 1;
		} else {
			throw new Error(`Unknown argument: ${arg}`);
		}
	}

	return { only, outPath, foxauthImage };
}

async function runTarget(
	id: TargetId,
	foxauthImage: string
): Promise<TargetResult> {
	switch (id) {
		case 'foxauth':
			return benchFoxAuth(foxauthImage);
		case 'keycloak':
			return benchKeycloak();
		case 'authentik':
			return benchAuthentik();
		case 'hydra':
			return benchHydra();
		case 'zitadel':
			return benchZitadel();
	}
}

function printSummary(report: BenchmarkReport): void {
	console.log('\n=== Benchmark Summary ===');
	console.log(
		`Host: Docker ${report.host.dockerServerVersion}, ${report.host.cpus} CPUs, ${round1(report.host.memTotalBytes / 1024 ** 3)} GiB RAM, ${report.host.osType}/${report.host.architecture}`
	);
	console.log(`Date: ${report.host.measuredAt}`);
	console.log('');
	for (const r of report.results) {
		const sizeMb = round1(r.image.sizeBytes / 1_000_000);
		console.log(
			`${r.name.padEnd(10)} | img=${sizeMb}MB | c=${r.appContainers} | start=${r.coldStartMedianMs}ms | idle=${r.idleMemoryTotalMib}MiB | load=${r.loadMemoryTotalMib}MiB | disc=${r.discovery.rps} rps (p95 ${r.discovery.p95Ms}ms, err=${r.discovery.errors}) | jwks=${r.jwks.rps} rps (p95 ${r.jwks.p95Ms}ms, err=${r.jwks.errors})`
		);
	}
}

async function main(): Promise<void> {
	const { only, outPath, foxauthImage } = parseArgs(process.argv.slice(2));
	cleanupAll();

	const host = getHostInfo();
	const results: TargetResult[] = [];

	try {
		for (const id of only) {
			log(`=== Starting benchmark: ${id} ===`);
			results.push(await runTarget(id, foxauthImage));
		}
	} finally {
		cleanupAll();
	}

	const report: BenchmarkReport = { host, results };
	printSummary(report);

	if (outPath) {
		writeFileSync(outPath, JSON.stringify(report, null, '\t') + '\n');
		log(`Wrote JSON report to ${outPath}`);
	} else {
		console.log('\n=== JSON ===');
		console.log(JSON.stringify(report, null, 2));
	}
}

await main();
