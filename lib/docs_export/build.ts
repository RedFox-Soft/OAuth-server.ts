import {
	SETTINGS_CATALOG,
	SETTING_DOMAINS,
	type SettingDescriptor
} from '../admin/settings/catalog.js';
import { ApplicationConfig } from '../configs/application.js';
import {
	alwaysAvailablePrefixes,
	alwaysAvailableRoutes,
	corsClassForPattern,
	gatedRoutes,
	rateClassForPattern,
	type CorsClass,
	type RateClass
} from '../consts/route_classification.js';
import {
	auditedAdminRoutes,
	type AuditedAdminRoute
} from '../consts/admin_audit_routes.js';
import {
	excludedConsoleOperations,
	mcpCatalogue,
	type ExcludedConsoleOperation,
	type McpTool
} from '../mcp/catalogue.js';
import { ADDON_SEAMS } from '../addon/seams.js';
import { edgeAction, edgeTargetType } from '../admin/vocabulary.js';
import {
	BACKEND_SELECTORS,
	PRODUCTION_BACKENDS,
	type BackendName
} from '../adapters/selectBackend.js';
import {
	ENVIRONMENT_VARIABLES,
	type EnvironmentVariable
} from './environment.js';
import {
	RANGE_LABELS,
	REPORT_FIELDS,
	REPORT_FORMAT,
	REPORTED_SETTINGS,
	TELEMETRY_DESTINATION,
	UNREPORTED_SETTINGS,
	type ReportField
} from '../consts/telemetry_fields.js';
import {
	ATTACK_DESTINATION,
	ATTACK_MAX_ADDRESSES,
	ATTACK_REPORT_FIELDS,
	ATTACK_REPORT_FORMAT,
	ATTACK_REPORT_RETENTION,
	ATTACK_TYPES,
	PROBE_PATHS
} from '../consts/attack_report_fields.js';

import {
	GUIDE_ENTERPRISE_GROUPS,
	GUIDE_EXAMPLES,
	GUIDE_FLAG_SETTINGS,
	GUIDE_PRODUCT_GROUPS,
	GUIDE_QUESTIONS,
	GUIDE_SITUATIONS,
	type GuideEnterpriseGroup,
	type GuideGroupDef,
	type GuidePart,
	type GuideProductGroup,
	type GuideQuestion,
	type GuideSituation,
	type ProblemMark
} from '../consts/situation_guide.js';
import {
	GUIDE_FIXED,
	GUIDE_MARKS,
	GUIDE_PARTS,
	type Glyph
} from '../situation_guide/parts.js';
import { sceneOf, type Scene } from '../situation_guide/scene.js';
import {
	GUIDE_ACTOR_PARTS,
	optionPartsOf
} from '../situation_guide/options.js';
import {
	API_IDENTITY_HEADERS,
	IDENTITY_HEADERS,
	ADDRESSES_SUPPORTED,
	PROXY_KINDS,
	recipeFor,
	type ProxyKind,
	type RecipeValues
} from '../behind_proxy/recipes.js';

/*
 * What the website builds its Reference section from. Assembled from the tables the server already
 * keeps as data and guards with drift tests — the settings catalogue, the route classification, the
 * MCP catalogue, the audit route table — so a reference page cannot describe a setting or a route the
 * server does not have, and cannot be edited by hand into disagreement with it.
 *
 * Imports catalogues and tables only, never a route module: `lib/admin/routes.ts` reaches the MongoDB
 * adapter, which connects at import time, and this must be buildable from a checkout with no database.
 *
 * `schemaVersion` is the contract the site pins. Bump it when a field changes shape; add fields freely.
 */

export interface SettingExport extends Omit<
	SettingDescriptor,
	'key' | 'dependsOn'
> {
	readonly key: string;
	readonly dependsOn: string | null;
	/* The value on this build's ApplicationConfig — the shipped default when nothing overrides it. */
	readonly value: unknown;
}

export interface EndpointExport {
	readonly method: string;
	readonly path: string;
	/* The governing feature flag, or null when the route is always served. */
	readonly flag: string | null;
	readonly cors: CorsClass;
	readonly rate: RateClass;
}

export interface McpToolExport extends Omit<
	McpTool,
	'bodySchema' | 'querySchema' | 'action'
> {
	/* The audit action as the trail shows it, which is not always the stored id (specs/100). */
	readonly action: string | null;
	readonly bodySchema: Record<string, unknown> | null;
	readonly querySchema: Record<string, unknown> | null;
}

/* The console's own target and preset mean nothing to the site, so they stay out of the contract. */
export type ExportedSituation = Omit<GuideSituation, 'preset' | 'action'> & {
	readonly action:
		| { readonly kind: 'form' }
		| { readonly kind: 'open'; readonly label: string };
	/* The two pictures, worked out by the rule the console draws by, so the site keeps no picture rule of its own. */
	readonly scene: { readonly problem: Scene; readonly solution: Scene };
	/* The parts its option in the chooser shows, by the same rule. */
	readonly optionParts: readonly GuidePart[];
};

export interface DocsExport {
	readonly schemaVersion: 1;
	readonly version: string;
	readonly generatedAt: string;
	readonly settings: {
		readonly domains: typeof SETTING_DOMAINS;
		readonly entries: readonly SettingExport[];
	};
	readonly endpoints: readonly EndpointExport[];
	readonly alwaysAvailablePrefixes: readonly string[];
	readonly adminApi: {
		readonly audited: readonly AuditedAdminRoute[];
	};
	readonly mcp: {
		readonly tools: readonly McpToolExport[];
		readonly excluded: readonly ExcludedConsoleOperation[];
	};
	readonly addonSeams: readonly string[];
	readonly environment: readonly EnvironmentVariable[];
	/*
	 * The datastores an operator can choose, and what selects each.
	 *
	 * Exported so the website states this from the source rather than from memory. It went in after
	 * PostgreSQL shipped and five comparison tables plus two marketing pages kept saying the server
	 * stores its data in MongoDB — one of them offering that as a reason to choose a competitor.
	 */
	readonly storage: {
		readonly backends: readonly StorageBackendExport[];
	};
	/*
	 * What the daily usage report carries (specs/113), from the same declaration the server builds it from,
	 * so the public page cannot promise less than the server sends.
	 */
	readonly telemetry: {
		readonly destination: string;
		readonly format: number;
		readonly fields: readonly ReportField[];
		readonly rangeLabels: readonly string[];
		readonly reportedSettings: readonly { key: string; label: string }[];
		readonly unreportedSettings: readonly { key: string; reason: string }[];
	};
	/* The "What do you need?" guide, from the data the console renders it from. */
	readonly situationGuide: {
		readonly questions: readonly GuideQuestion[];
		readonly productGroups: readonly GuideGroupDef<GuideProductGroup>[];
		readonly enterpriseGroups: readonly GuideGroupDef<GuideEnterpriseGroup>[];
		readonly situations: readonly ExportedSituation[];
		/* The setting each guide flag is read from, so the site names and links the real key. */
		readonly flagSettings: Readonly<Record<string, string>>;
		/* The drawings the scenes name, and the example names the drawn screens use. */
		readonly parts: Readonly<Record<GuidePart, Glyph>>;
		readonly marks: Readonly<Record<ProblemMark, Glyph>>;
		readonly fixed: Glyph;
		/* Question 1's options: each actor and what it works at. */
		readonly actorParts: typeof GUIDE_ACTOR_PARTS;
		readonly examples: typeof GUIDE_EXAMPLES;
	};
	/*
	 * The proxy configuration for an app behind a proxy (specs/122), built for example addresses by the function the
	 * console's Connect step uses, so the site's recipe page shows the same text an administrator is given.
	 */
	readonly behindProxy: {
		readonly example: RecipeValues;
		readonly identityHeaders: readonly string[];
		readonly recipes: readonly { kind: ProxyKind; text: string }[];
		/* The same for an API whose tokens the proxy checks (specs/123). */
		readonly api: {
			readonly example: RecipeValues;
			readonly identityHeaders: readonly string[];
			readonly recipes: readonly { kind: ProxyKind; text: string }[];
		};
		/*
		 * The recipes for network conditions (specs/124): the same, with the address the proxy saw and the project's
		 * proxy key, for an app and for an API; and which proxies are proven to carry them.
		 */
		readonly addresses: {
			readonly app: readonly { kind: ProxyKind; text: string }[];
			readonly api: readonly { kind: ProxyKind; text: string }[];
			readonly supported: readonly ProxyKind[];
		};
	};
	/* What the hourly attack report carries (specs/114), from the declaration the server counts and builds by. */
	readonly attackReports: {
		readonly destination: string;
		readonly format: number;
		readonly retention: string;
		readonly maxAddresses: number;
		readonly types: readonly {
			name: string;
			threshold: number;
			meaning: string;
			notCounted: string;
		}[];
		readonly probes: readonly { label: string; paths: readonly string[] }[];
		readonly fields: readonly ReportField[];
	};
}

/*
 * What each backend is called in a sentence. Kept beside the export rather than in the adapter,
 * because `postgres` is the identifier a connection string implies and `PostgreSQL` is the word a
 * reader expects — and the website's drift rule searches rendered prose for these exact strings.
 */
const BACKEND_LABELS: Record<BackendName, string> = {
	postgres: 'PostgreSQL',
	mongodb: 'MongoDB',
	memory: 'in-memory'
};

export interface StorageBackendExport {
	readonly name: string;
	/** The environment variable whose presence selects it. */
	readonly selectedBy: string;
	/** What the documentation calls it in a sentence. */
	readonly label: string;
}

export interface DocsExportStamp {
	readonly version: string;
	readonly generatedAt: string;
}

// TypeBox schemas carry symbol-keyed metadata; a JSON round-trip is what strips it to plain data.
function asJson(schema: unknown): Record<string, unknown> | null {
	return schema === null || schema === undefined
		? null
		: (JSON.parse(JSON.stringify(schema)) as Record<string, unknown>);
}

function exportSetting(descriptor: SettingDescriptor): SettingExport {
	const { key, dependsOn, ...rest } = descriptor;
	return {
		...rest,
		key,
		dependsOn: dependsOn ?? null,
		value: ApplicationConfig[key]
	};
}

function exportEndpoint(
	route: { method: string; path: string },
	flag: string | null
): EndpointExport {
	return {
		method: route.method,
		path: route.path,
		flag,
		cors: corsClassForPattern(route.method, route.path),
		rate: rateClassForPattern(route.method, route.path)
	};
}

/*
 * Audit actions as the trail shows them (specs/100), not as it stores them: a reader filters the trail by
 * the name the reference gives.
 */
function exportAuditedRoute(route: AuditedAdminRoute): AuditedAdminRoute {
	return {
		...route,
		action: edgeAction(route.action),
		targetType: edgeTargetType(route.targetType)
	};
}

function exportTool(tool: McpTool): McpToolExport {
	const { bodySchema, querySchema, ...rest } = tool;
	return {
		...rest,
		action: rest.action === null ? null : edgeAction(rest.action),
		bodySchema: asJson(bodySchema),
		querySchema: asJson(querySchema)
	};
}

/* The addresses the site's recipes are shown for: a project named acme on auth.example.com, and the app at grafana. */
const RECIPE_EXAMPLE: RecipeValues = {
	verifyUrl: 'https://auth.example.com/acme/verify/<appId>',
	appAddress: 'https://grafana.example.com'
};

/* The same for an API whose tokens the proxy checks (specs/123): an MCP server at mcp.example.com. */
const API_RECIPE_EXAMPLE: RecipeValues = {
	verifyUrl: 'https://auth.example.com/acme/verify/api/<checkId>',
	appAddress: 'https://mcp.example.com/mcp',
	target: 'api'
};

function exportSituation(situation: GuideSituation): ExportedSituation {
	const { preset: _preset, action, ...rest } = situation;
	return {
		...rest,
		action:
			action.kind === 'open'
				? { kind: 'open', label: action.label }
				: { kind: 'form' },
		scene: sceneOf(situation),
		optionParts: optionPartsOf(situation)
	};
}

/* A bucket-scoped route is the same endpoint at a tenant's address; the reference lists each once. */
function atBareAddress(route: { path: string }): boolean {
	return !route.path.includes(':bucket');
}

export function buildDocsExport(stamp: DocsExportStamp): DocsExport {
	return {
		schemaVersion: 1,
		version: stamp.version,
		generatedAt: stamp.generatedAt,
		settings: {
			domains: SETTING_DOMAINS,
			entries: SETTINGS_CATALOG.map(exportSetting)
		},
		/*
		 * The bare addresses only. Every one of these is also served beneath a named bucket's prefix, and
		 * listing both would double the reference with entries whose only difference is an address — a
		 * reader would have to work out that `/token` and `/:bucket/token` are one endpoint rather than
		 * two. The addressing rule is documented once, in prose, where it can be explained.
		 */
		endpoints: [
			...alwaysAvailableRoutes
				.filter(atBareAddress)
				.map((route) => exportEndpoint(route, null)),
			...gatedRoutes
				.filter(atBareAddress)
				.map((route) => exportEndpoint(route, route.flag))
		],
		alwaysAvailablePrefixes: [...alwaysAvailablePrefixes],
		adminApi: { audited: auditedAdminRoutes.map(exportAuditedRoute) },
		mcp: {
			tools: mcpCatalogue.map(exportTool),
			excluded: [...excludedConsoleOperations]
		},
		addonSeams: [...ADDON_SEAMS],
		environment: ENVIRONMENT_VARIABLES,
		storage: {
			backends: PRODUCTION_BACKENDS.map((name) => ({
				name,
				selectedBy: BACKEND_SELECTORS[name] as string,
				label: BACKEND_LABELS[name]
			}))
		},
		telemetry: {
			destination: TELEMETRY_DESTINATION,
			format: REPORT_FORMAT,
			fields: REPORT_FIELDS,
			rangeLabels: [...RANGE_LABELS],
			reportedSettings: REPORTED_SETTINGS.map((key) => ({
				key,
				label:
					SETTINGS_CATALOG.find((setting) => setting.key === key)?.label ?? key
			})),
			unreportedSettings: Object.entries(UNREPORTED_SETTINGS).map(
				([key, reason]) => ({ key, reason })
			)
		},
		situationGuide: {
			questions: GUIDE_QUESTIONS,
			productGroups: GUIDE_PRODUCT_GROUPS,
			enterpriseGroups: GUIDE_ENTERPRISE_GROUPS,
			situations: GUIDE_SITUATIONS.map(exportSituation),
			flagSettings: { ...GUIDE_FLAG_SETTINGS },
			parts: GUIDE_PARTS,
			marks: GUIDE_MARKS,
			fixed: GUIDE_FIXED,
			actorParts: GUIDE_ACTOR_PARTS,
			examples: GUIDE_EXAMPLES
		},
		behindProxy: {
			example: { ...RECIPE_EXAMPLE },
			identityHeaders: [...IDENTITY_HEADERS],
			/* The placeholder is read back as written: a URL percent-encodes `<`, and a real app id needs no encoding. */
			recipes: PROXY_KINDS.map((kind) => ({
				kind,
				text: recipeFor(kind, RECIPE_EXAMPLE).replaceAll(
					'%3CappId%3E',
					'<appId>'
				)
			})),
			api: {
				example: {
					verifyUrl: API_RECIPE_EXAMPLE.verifyUrl,
					appAddress: API_RECIPE_EXAMPLE.appAddress
				},
				identityHeaders: [...API_IDENTITY_HEADERS],
				recipes: PROXY_KINDS.map((kind) => ({
					kind,
					text: recipeFor(kind, API_RECIPE_EXAMPLE).replaceAll(
						'%3CcheckId%3E',
						'<checkId>'
					)
				}))
			},
			addresses: {
				app: PROXY_KINDS.map((kind) => ({
					kind,
					text: recipeFor(kind, {
						...RECIPE_EXAMPLE,
						addresses: true
					}).replaceAll('%3CappId%3E', '<appId>')
				})),
				api: PROXY_KINDS.map((kind) => ({
					kind,
					text: recipeFor(kind, {
						...API_RECIPE_EXAMPLE,
						addresses: true
					}).replaceAll('%3CcheckId%3E', '<checkId>')
				})),
				supported: PROXY_KINDS.filter((kind) => ADDRESSES_SUPPORTED[kind])
			}
		},
		attackReports: {
			destination: ATTACK_DESTINATION,
			format: ATTACK_REPORT_FORMAT,
			retention: ATTACK_REPORT_RETENTION,
			maxAddresses: ATTACK_MAX_ADDRESSES,
			types: ATTACK_TYPES.map((type) => ({ ...type })),
			probes: PROBE_PATHS.map((probe) => ({
				label: probe.label,
				paths: [...probe.exact, ...probe.prefixes.map((prefix) => `${prefix}…`)]
			})),
			fields: ATTACK_REPORT_FIELDS
		}
	};
}
