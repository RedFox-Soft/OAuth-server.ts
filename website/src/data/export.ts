import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { z } from 'astro/zod';

/*
 * The Reference section renders only from this file. The schema is deliberately strict about the
 * fields the pages use and permissive (loose) about the rest, so a new field in the export does not
 * break the site while a missing or renamed field the pages depend on fails the build with a named
 * path rather than an empty page.
 */
const Setting = z
	.object({
		key: z.string(),
		domain: z.string(),
		group: z.string(),
		label: z.string(),
		summary: z.string(),
		description: z.string(),
		type: z.string(),
		options: z.array(z.string()).optional(),
		unit: z.string().optional(),
		dependsOn: z.string().nullable(),
		risk: z.string().optional(),
		experimental: z.boolean().optional(),
		/*
		 * Absent means the setting is in force the moment it is saved, which is the normal case; present
		 * means it waits for the next start, and then `restartReason` says what about it cannot be
		 * applied to a running server.
		 */
		apply: z.literal('restart').optional(),
		restartReason: z.string().optional(),
		value: z.unknown()
	})
	.loose();

const Endpoint = z.object({
	method: z.string(),
	path: z.string(),
	flag: z.string().nullable(),
	cors: z.enum(['open', 'client-based', 'none']),
	rate: z.enum(['strict', 'ordinary', 'public', 'exempt'])
});

const McpTool = z
	.object({
		tool: z.string(),
		method: z.string(),
		path: z.string(),
		action: z.string().nullable(),
		consequence: z.enum(['read', 'ordinary', 'high']),
		summary: z.string(),
		bodySchema: z.record(z.string(), z.unknown()).nullable(),
		querySchema: z.record(z.string(), z.unknown()).nullable()
	})
	.loose();

const GuideFlag = z.string();

const GuideQuestion = z.object({
	actor: z.enum(['person', 'program', 'agent']),
	title: z.string(),
	sub: z.string(),
	second: z.string(),
	answers: z.array(
		z.object({ answer: z.string(), title: z.string(), sub: z.string() })
	)
});

const GuidePart = z.enum([
	'person',
	'laptop',
	'browser',
	'server',
	'phone',
	'tv',
	'clock',
	'agent',
	'api',
	'company',
	'directory',
	'fox',
	'cloud',
	'mail',
	'authenticator',
	'globe',
	'team',
	'audit',
	'thief',
	'proxy'
]);

const ProblemMark = z.enum(['password', 'secret', 'open', 'copy', 'missing']);

const Glyph = z.object({ viewBox: z.string(), paths: z.array(z.string()) });

/* A picture of a guide answer, worked out by lib/situation_guide/scene.ts. */
const GuideScene = z.object({
	placement: z.enum(['beside', 'middle']),
	row: z.array(z.string()),
	above: z.array(z.string()),
	nodes: z.array(
		z.object({
			lane: z.string(),
			part: GuidePart,
			role: z.enum(['actor', 'client', 'resource', 'fox', 'outside', 'proxy'])
		})
	),
	links: z.array(
		z.object({
			from: z.string(),
			to: z.string(),
			kind: z.enum(['direct', 'token', 'broken']),
			arc: z.number().int().min(1).optional()
		})
	),
	mark: z.object({ at: z.string(), kind: ProblemMark }).optional(),
	fixed: z.string().optional()
});

const GuideProductGroup = z.enum(['signin', 'mfa', 'access', 'account']);
const GuideEnterpriseGroup = z.enum(['company', 'compliance', 'console']);
const GuideGroup = z.union([GuideProductGroup, GuideEnterpriseGroup]);

const GuideSituation = z.object({
	id: z.string(),
	tab: z.enum(['product', 'enterprise']),
	ask: z
		.object({
			actor: z.enum(['person', 'program', 'agent']),
			answer: z.string()
		})
		.optional(),
	group: GuideGroup.optional(),
	title: z.string(),
	sentence: z.string(),
	protocol: z.string(),
	lanes: z.array(
		z.object({
			id: z.string(),
			label: z.string(),
			kind: z.enum([
				'person',
				'browser',
				'app',
				'api',
				'fox',
				'agent',
				'outside',
				'company',
				'proxy'
			]),
			part: GuidePart
		})
	),
	steps: z.array(
		z.object({
			from: z.string(),
			to: z.string(),
			label: z.string(),
			text: z.string(),
			style: z.enum(['request', 'redirect', 'token', 'refusal']).optional()
		})
	),
	problem: z.object({
		at: z.string(),
		mark: ProblemMark,
		caption: z.string().min(1),
		lanes: z.array(z.string()).optional()
	}),
	fixCaption: z.string().min(1),
	next: z.string().optional(),
	sees: z.object({
		kind: z.enum([
			'signIn',
			'signUp',
			'passkeySignIn',
			'totpCode',
			'companySignIn',
			'consent',
			'agentConsent',
			'adminConsent',
			'serviceConsent',
			'deviceCode',
			'approve',
			'none'
		]),
		lines: z.array(z.string())
	}),
	needs: z.object({
		flags: z.array(GuideFlag).optional(),
		anyOf: z.array(GuideFlag).optional(),
		planFeature: z
			.enum(['enterpriseSignIn', 'customSlug', 'customDomain'])
			.optional(),
		room: z.enum(['applications', 'apis', 'connectedServices']).optional(),
		role: z.enum(['edit', 'manageUsers', 'changeAddress', 'super']).optional()
	}),
	action: z.object({
		kind: z.enum(['form', 'open']),
		label: z.string().optional()
	}),
	goodToKnow: z.array(z.string()),
	prompt: z.string(),
	first: z.boolean().optional(),
	scene: z.object({ problem: GuideScene, solution: GuideScene }),
	optionParts: z.array(GuidePart).min(1)
});

export const DocsExportSchema = z.object({
	schemaVersion: z.literal(1),
	version: z.string(),
	generatedAt: z.string(),
	settings: z.object({
		domains: z.array(
			z.object({ id: z.string(), label: z.string(), blurb: z.string() })
		),
		entries: z.array(Setting)
	}),
	endpoints: z.array(Endpoint),
	alwaysAvailablePrefixes: z.array(z.string()),
	adminApi: z.object({
		audited: z.array(
			z.object({
				action: z.string(),
				method: z.string(),
				path: z.string(),
				targetType: z.string()
			})
		)
	}),
	mcp: z.object({
		tools: z.array(McpTool),
		excluded: z.array(
			z.object({
				method: z.string(),
				path: z.string(),
				reason: z.string(),
				absence: z.enum(['withheld', 'inapplicable'])
			})
		)
	}),
	addonSeams: z.array(z.string()),
	environment: z.array(
		z.object({
			name: z.string(),
			requirement: z.enum(['required', 'optional', 'test-only']),
			description: z.string(),
			example: z.string().optional()
		})
	),
	/*
	 * The datastores an operator can choose. Required rather than optional, like everything else
	 * here: a field the pages need and the export lacks must fail the build, and this one is read
	 * by the guardrail as well as by two pages.
	 */
	storage: z.object({
		backends: z
			.array(
				z.object({
					name: z.string(),
					selectedBy: z.string(),
					label: z.string()
				})
			)
			.min(1)
	}),
	/* The daily usage report (specs/113): the page promises exactly what the server declares it sends. */
	telemetry: z.object({
		destination: z.string(),
		format: z.number(),
		fields: z.array(
			z.object({
				path: z.string(),
				meaning: z.string(),
				values: z.string(),
				absentWhen: z.string().optional()
			})
		),
		rangeLabels: z.array(z.string()),
		reportedSettings: z.array(z.object({ key: z.string(), label: z.string() })),
		unreportedSettings: z.array(
			z.object({ key: z.string(), reason: z.string() })
		)
	}),
	/* The "What do you need?" guide: the console and the site read one declaration. */
	situationGuide: z.object({
		questions: z.array(GuideQuestion),
		productGroups: z.array(
			z.object({ id: GuideProductGroup, label: z.string() })
		),
		enterpriseGroups: z.array(
			z.object({ id: GuideEnterpriseGroup, label: z.string() })
		),
		situations: z.array(GuideSituation).min(1),
		/* The setting each guide flag is read from (GUIDE_FLAG_SETTINGS). */
		flagSettings: z.record(z.string(), z.string()),
		/* The drawings the scenes name (lib/situation_guide/parts.ts) and the drawn screens' example names. */
		parts: z.record(GuidePart, Glyph),
		marks: z.record(ProblemMark, Glyph),
		fixed: Glyph,
		actorParts: z.record(
			z.enum(['person', 'program', 'agent']),
			z.tuple([GuidePart, GuidePart])
		),
		examples: z.object({
			app: z.string(),
			company: z.string(),
			agent: z.string(),
			service: z.string()
		})
	}),
	/*
	 * The proxy configuration for an app behind a proxy (specs/122), for example addresses, built by the function the
	 * console's Connect step uses: the recipe page shows exactly what an administrator is given.
	 */
	behindProxy: z.object({
		example: z.object({ verifyUrl: z.string(), appAddress: z.string() }),
		identityHeaders: z.array(z.string()).min(1),
		recipes: z
			.array(
				z.object({
					kind: z.enum(['caddy', 'traefik', 'nginx']),
					text: z.string().min(1)
				})
			)
			.length(3),
		/* The same for an API whose tokens the proxy checks (specs/123). */
		api: z.object({
			example: z.object({ verifyUrl: z.string(), appAddress: z.string() }),
			identityHeaders: z.array(z.string()).min(1),
			recipes: z
				.array(
					z.object({
						kind: z.enum(['caddy', 'traefik', 'nginx']),
						text: z.string().min(1)
					})
				)
				.length(3)
		}),
		/* The recipes for network conditions (specs/124), for an app and for an API, and the proven proxies. */
		addresses: z.object({
			app: z
				.array(
					z.object({
						kind: z.enum(['caddy', 'traefik', 'nginx']),
						text: z.string().min(1)
					})
				)
				.length(3),
			api: z
				.array(
					z.object({
						kind: z.enum(['caddy', 'traefik', 'nginx']),
						text: z.string().min(1)
					})
				)
				.length(3),
			supported: z.array(z.enum(['caddy', 'traefik', 'nginx']))
		})
	}),
	/* The hourly attack report (specs/114), from the declaration the server counts and builds by. */
	attackReports: z.object({
		destination: z.string(),
		format: z.number(),
		retention: z.string(),
		maxAddresses: z.number(),
		types: z
			.array(
				z.object({
					name: z.string(),
					threshold: z.number(),
					meaning: z.string(),
					notCounted: z.string()
				})
			)
			.min(1),
		probes: z
			.array(z.object({ label: z.string(), paths: z.array(z.string()) }))
			.min(1),
		fields: z.array(
			z.object({
				path: z.string(),
				meaning: z.string(),
				values: z.string(),
				absentWhen: z.string().optional()
			})
		)
	})
});

export type DocsExport = z.infer<typeof DocsExportSchema>;
export type SettingEntry = z.infer<typeof Setting>;
export type EndpointEntry = z.infer<typeof Endpoint>;
export type McpToolEntry = z.infer<typeof McpTool>;
export type GuideQuestionEntry = z.infer<typeof GuideQuestion>;
export type GuideSituationEntry = z.infer<typeof GuideSituation>;
export type GuideSceneEntry = z.infer<typeof GuideScene>;
export type GuidePartName = z.infer<typeof GuidePart>;
export type GuideMarkName = z.infer<typeof ProblemMark>;

let cached: DocsExport | undefined;

export function loadExport(): DocsExport {
	if (cached) return cached;
	// Not import.meta.dirname: the SSR/prerender bundler relocates this module into
	// dist/.prerender/chunks/, which breaks a path relative to the source file's own location.
	// Every documented invocation (dev/check/build/preview) runs with cwd = website/.
	const file = resolve(process.cwd(), 'generated/docs-export.json');
	let raw: unknown;
	try {
		raw = JSON.parse(readFileSync(file, 'utf8'));
	} catch (error) {
		throw new Error(
			`generated/docs-export.json is missing or unreadable — run \`bun run generate\` (${String(error)})`,
			{ cause: error }
		);
	}
	try {
		cached = DocsExportSchema.parse(raw);
	} catch (error) {
		throw new Error(
			`generated/docs-export.json is malformed — run \`bun run generate\`: ${String(error)}`,
			{ cause: error }
		);
	}
	return cached;
}
