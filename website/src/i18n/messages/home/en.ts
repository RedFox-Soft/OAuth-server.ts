import { rich } from '../../types.ts';

/* The values a home-page sentence is built around; each is computed by the view, never written here. */
export interface HomeFacts {
	backends: string;
	tools: number;
}

export default {
	title: 'FoxAuth: Self-Hosted OAuth 2.1, OIDC & MCP Auth Server',
	description:
		'Self-hosted & cloud OAuth 2.1, OpenID Connect and MCP authorization server in TypeScript. Free beta cloud with no user limits, or run on your servers.',
	structuredOffer:
		'Free on FoxAuth Cloud during the beta, with no limit on monthly active users, or free to run on your own servers',
	hero: {
		eyebrow: 'OAuth 2.1 · OpenID Connect · MCP',
		heading: 'OAuth 2.1 & OpenID Connect server for users, APIs and AI agents.',
		lead: 'FoxAuth handles sign-in, enterprise identity providers, directory sync, banking-grade token security and authorization for AI agents. Behind these features are 30 standards that take a team years to build, and all of them are already built and tested. Start free on FoxAuth Cloud during the beta with no user limits, or run the server yourself.',
		getStarted: 'Run it yourself',
		freeAccount: 'Create a free account',
		github: 'View on GitHub',
		guideLead: 'Not sure which setup you need?',
		guideLink: 'Answer two questions',
		specifications: '30 specifications',
		freeUsers: 'Free beta · no user limit',
		quickstartCaption: 'Two commands and a browser tab',
		givesHeading: 'What those two commands give you',
		gives: [
			{
				head: 'A database',
				body: 'started and provisioned, with indexes and a signing key'
			},
			{
				head: 'Admin console',
				body: 'at /admin, with first-run setup for the super administrator'
			},
			{
				head: 'Discovery',
				body: 'at /.well-known/openid-configuration, reflecting the flags you set'
			},
			{
				head: 'No account',
				body: 'with us, no API key, no phone call'
			}
		]
	},
	console: {
		eyebrow: 'The console',
		heading: 'Everything an operator needs, without a second product.',
		lead: "Projects with their applications and APIs, end-users, upstream providers, SCIM connections, settings, SMTP, signing keys, monthly active users and an append-only audit trail, all in one console. You sign into it through the server's own OpenID Connect flow, or through your organisation's identity provider. A change that could lock people out says whom it affects before it applies. An AI agent uses the same API over MCP.",
		screenshotAlt:
			'The FoxAuth admin console listing the applications (OAuth clients) of a project.',
		screenshotCaption:
			"A project's applications in the built-in console. Every change here is an audit entry."
	},
	audiences: {
		eyebrow: 'Who runs it',
		heading: 'Three teams, one server.',
		lead: 'The same binary, the same admin API. What changes, for the most part, is which flags you set.',
		seeAll: 'See all features',
		/* A point is a plain string unless it carries a computed value, in which case it is a function of the facts. */
		cards: [
			{
				title: 'For TypeScript teams',
				body: 'Bun and Elysia, one command to run, and 31 named seams you replace with your own function instead of forking.',
				points: [
					'Runs on Bun; the HTTP layer is Elysia',
					({ backends }: HomeFacts) =>
						`${backends} in production, in-memory for tests`,
					'31 override seams, resolved at call time'
				]
			},
			{
				title: 'For AI-agent builders',
				body: 'Protect your own MCP server with FoxAuth, and let an agent administer the instance through the console’s own code path. There is no separate privileged API to keep in step.',
				points: [
					'Declare your MCP server; get audience-bound tokens (RFC 8707)',
					'Client ID Metadata Documents, so an agent host needs no setup',
					({ tools }: HomeFacts) =>
						`${tools} MCP tools for administration, off until you set mcp.enabled`
				]
			},
			{
				title: 'For regulated industries',
				body: 'The banking-grade profiles are all implemented today. Turn on the flag your regulator asks for.',
				points: [
					'FAPI, IPSIE SL1, DPoP, PAR, mTLS, CIBA, RAR, JARM',
					'Append-only admin audit trail',
					'Per-identity brute-force throttle'
				]
			}
		]
	},
	quickStart: {
		eyebrow: 'Quick start',
		heading: 'A token in five minutes.',
		lead: 'You need no account with us and no API key. After three short pages, you should have a token in your terminal.',
		steps: [
			{
				title: 'Run the server',
				body: 'Docker Compose starts the database, provisions the schema and seeds the admin console. One file per datastore; pick either.'
			},
			{
				title: 'Register a client',
				body: 'Create a project and its first OAuth client in the console, with exact redirect URIs.'
			},
			{
				title: 'Get a token',
				body: 'Walk the Authorization Code flow with PKCE and read the claims out of the ID token.'
			}
		]
	},
	standards: {
		eyebrow: 'Standards',
		heading: '30 specifications, implemented.',
		lead: 'Every entry below is code in the repository, with tests. Each links to the spec it implements. The endpoint reference names the flag that governs each one.',
		reference: 'Endpoint reference'
	},
	mcp: {
		eyebrow: 'An OAuth server for MCP',
		heading: 'Protect your MCP server, and let an agent operate this one.',
		protect: rich(
			'Declare your own MCP server as a protected resource of a project and this server mints tokens whose audience is exactly that resource. Declaring it needs no code on this server and no restart. An agent host discovers it, signs your users in, and comes back with a token your MCP server verifies against the published keys without asking anything. A ',
			{ code: 'client_id' },
			' that is an HTTPS URL is accepted as a client identity document, so a host with nothing to configure still connects.'
		),
		operate: (tools: number) =>
			rich(
				'Turn on ',
				{ code: 'mcp.enabled' },
				' and the management API is served to an AI agent at ',
				{ code: 'POST /mcp' },
				` as an OAuth 2.1 protected resource. Each of the ${tools} tools rebuilds the request the console would have sent and runs the console's own permission checks, validation and audit write, so no privileged back door can drift away from the console.`
			),
		confirm:
			'Destructive and instance-wide operations need two calls: the first returns a confirmation token, the second carries it. Administration over MCP is off by default.',
		protectButton: 'Protect your MCP server',
		allTools: (tools: number) => `All ${tools} MCP tools`
	},
	migration: {
		eyebrow: 'Migrations',
		heading:
			'Move off your current auth server without forcing password resets.',
		body: 'Built-in read-only extractors migrate Keycloak, Auth0, AWS Cognito, Clerk, Firebase Auth, CSV, and FoxAuth projects through one dry-run plan, approval fingerprint, resumable checkpoints, temporary verify_only JWKS keys, and GO/NO-GO cutover checks. Existing passwords keep working via multi-format hash verification or pre-seeded lazy password migration.',
		custom:
			'Moving from Okta, Entra ID, Authentik, Zitadel, or an in-house database? The package format is open, and we build custom extractors and assist with migrations on request.',
		guideButton: 'Migration guide',
		requestButton: 'Request a migration'
	},
	fromBlog: {
		eyebrow: 'From the blog',
		heading: 'Notes from building OAuth 2.1 and MCP in practice.',
		lead: 'Deep dives on MCP protected resources, sender-constrained tokens and enterprise logout.',
		allArticles: 'All blog articles'
	},
	start: {
		eyebrow: 'Start',
		heading: 'Start free, today.',
		lead: 'Create a free account on FoxAuth Cloud during the beta, with no limit on monthly active users, or run the server yourself this afternoon. Paid cloud plans are in development.',
		freeAccount: 'Create a free account',
		getStarted: 'Run it yourself',
		docs: 'Read the docs'
	}
};
