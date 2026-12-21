import type { BunPlugin } from 'bun';
import { readFileSync, writeFileSync } from 'node:fs';

/*
 * Bundles the server and database CLI entrypoints for the production container image.
 *
 * Uses `splitting: true` so dynamic imports for PostgreSQL, MongoDB, Sentry, and the MCP server
 * stay in separate lazy chunks and are never parsed when unused. The source tree and `bun start`
 * stay untouched for local development and `bun test`.
 */

// Same CJS→ESM icon redirect as `build.ts` so `@ant-design/icons` renders SSR icons properly and
// unused icons tree-shake cleanly out of the server bundle.
const antdIconsSvgEsm: BunPlugin = {
	name: 'antd-icons-svg-esm',
	setup(build) {
		build.onResolve({ filter: /@ant-design\/icons-svg\/lib\// }, (args) => ({
			path: Bun.resolveSync(args.path.replace('/lib/', '/es/'), args.resolveDir)
		}));
	}
};

const entrypoints = [
	'./lib/index.ts',
	'./database/mongodb.ts',
	'./database/postgres.ts',
	'./database/migrate.ts',
	'./database/keyring.ts',
	'./database/admin_password_sign_in.ts',
	'./database/replace_root_keys.ts'
];

// Test-only dynamic import in `lib/adapters/index.ts` and optional `mongodb` peer dependencies
// that are not installed in this project.
const external = [
	'../../test/models.js',
	'kerberos',
	'@mongodb-js/zstd',
	'@aws-sdk/credential-providers',
	'gcp-metadata',
	'snappy',
	'socks',
	'aws4',
	'mongodb-client-encryption'
];

const result = await Bun.build({
	entrypoints,
	outdir: './dist',
	root: '.',
	target: 'bun',
	splitting: true,
	minify: true,
	plugins: [antdIconsSvgEsm],
	external
});

if (!result.success) {
	for (const log of result.logs) console.error(log);
	throw new AggregateError(result.logs, 'server bundle build failed');
}

const pkg = JSON.parse(readFileSync('./package.json', 'utf8')) as {
	name: string;
	version: string;
	type: string;
	license: string;
};

const runtimePkg = {
	name: pkg.name,
	version: pkg.version,
	type: pkg.type,
	license: pkg.license,
	scripts: {
		start: 'bun dist/lib/index.js',
		'db:setup': 'bun dist/database/mongodb.js',
		'db:setup:pg': 'bun dist/database/postgres.js',
		'db:migrate': 'bun dist/database/migrate.js',
		keyring: 'bun dist/database/keyring.js',
		'admin:password-sign-in': 'bun dist/database/admin_password_sign_in.js',
		'admin:replace-root-keys': 'bun dist/database/replace_root_keys.js'
	}
};

writeFileSync(
	'./dist/package.json',
	JSON.stringify(runtimePkg, null, '\t') + '\n'
);

console.log(
	`built ${entrypoints.length} entrypoints into ./dist (${result.outputs.length} output files)`
);
