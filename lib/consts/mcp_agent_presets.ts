/*
 * Curated MCP agent presets and host connection templates, declared once as plain import-free data
 * so both the console UI and tests can read them without touching the server's model or adapter graph.
 *
 * Permit presets list only officially published, verified Client ID Metadata Document URLs; any other
 * URL-identified host can be discovered directly from Recent blocked attempts on the Agent access page.
 */

export const MCP_AGENT_METADATA_URLS = {
	claudeCode: 'https://claude.ai/oauth/claude-code-client-metadata',
	antigravity: 'https://antigravity.google/oauth/client-metadata.json',
	vscode: 'https://vscode.dev/oauth/client-metadata.json',
	claudeDesktop: 'https://claude.ai/oauth/mcp-oauth-client-metadata',
	chatgpt: 'https://chatgpt.com/oauth/client.json'
} as const;

export const MCP_AGENT_DOMAINS = {
	claude: ['claude.ai', 'anthropic.com'],
	antigravity: ['antigravity.google'],
	cursor: ['cursor.sh', 'cursor.com'],
	vscode: ['vscode.dev', 'visualstudio.com', 'github.dev'],
	chatgpt: ['openai.com', 'chatgpt.com']
} as const;

export interface McpPermitPreset {
	readonly id: string;
	readonly name: string;
	readonly description: string;
	readonly kind: 'identifier' | 'host';
	readonly value: string;
	readonly loopbackExpected: boolean;
}

export interface McpHostSnippet {
	readonly label: string;
	readonly language: 'bash' | 'json';
	readonly content: string;
}

export type McpConnectHostId =
	| 'claude-code'
	| 'antigravity'
	| 'vscode'
	| 'cursor'
	| 'claude-desktop'
	| 'chatgpt'
	| 'generic';

export interface McpConnectHost {
	readonly id: McpConnectHostId;
	readonly name: string;
	readonly summary: string;
	readonly supportsCimd: boolean;
	readonly supportsPreRegistered: boolean;
	readonly steps: readonly string[];
	readonly cimdSnippet: McpHostSnippet | null;
	readonly preRegisteredSnippet: McpHostSnippet | null;
}

export const MCP_PERMIT_PRESETS: readonly McpPermitPreset[] = [
	{
		id: 'claude-code',
		name: 'Claude Code',
		description:
			'Anthropic Claude Code CLI and IDE extensions using its official Client ID Metadata Document.',
		kind: 'identifier',
		value: MCP_AGENT_METADATA_URLS.claudeCode,
		loopbackExpected: true
	},
	{
		id: 'antigravity',
		name: 'Antigravity',
		description:
			'Google Antigravity App, CLI and IDE extensions using its official Client ID Metadata Document.',
		kind: 'identifier',
		value: MCP_AGENT_METADATA_URLS.antigravity,
		loopbackExpected: false
	},
	{
		id: 'vscode',
		name: 'VS Code',
		description:
			'Visual Studio Code using its official Client ID Metadata Document at vscode.dev.',
		kind: 'identifier',
		value: MCP_AGENT_METADATA_URLS.vscode,
		loopbackExpected: false
	},
	{
		id: 'claude-desktop',
		name: 'Claude',
		description:
			'Claude web and desktop connectors using the official Client ID Metadata Document.',
		kind: 'identifier',
		value: MCP_AGENT_METADATA_URLS.claudeDesktop,
		loopbackExpected: false
	},
	{
		id: 'chatgpt',
		name: 'ChatGPT',
		description:
			'OpenAI ChatGPT connectors using the official Client ID Metadata Document (supports private_key_jwt).',
		kind: 'identifier',
		value: MCP_AGENT_METADATA_URLS.chatgpt,
		loopbackExpected: false
	}
];

export const MCP_CONNECT_HOSTS: readonly McpConnectHost[] = [
	{
		id: 'claude-code',
		name: 'Claude Code',
		summary:
			'Supports both its official Client ID Metadata Document (zero client flags) and the pre-registered admin-mcp client.',
		supportsCimd: true,
		supportsPreRegistered: true,
		steps: [
			'Run one of the commands below in your terminal.',
			'Start Claude Code and run /mcp to sign in as your FoxAuth administrator account and approve agent access.',
			'Call whoami to confirm which projects your agent can reach.'
		],
		cimdSnippet: {
			label:
				'URL client identity (recommended when URL client documents are on)',
			language: 'bash',
			content: 'claude mcp add --transport http foxauth {mcpEndpoint}'
		},
		preRegisteredSnippet: {
			label: 'Built-in admin-mcp client (works without URL client documents)',
			language: 'bash',
			content:
				'claude mcp add --transport http --client-id {clientId} foxauth {mcpEndpoint}'
		}
	},
	{
		id: 'antigravity',
		name: 'Antigravity',
		summary:
			'Connects over Streamable HTTP with OAuth discovery and its official Client ID Metadata Document.',
		supportsCimd: true,
		supportsPreRegistered: false,
		steps: [
			'Add the server entry below to ~/.gemini/config/mcp_config.json (or .agents/mcp_config.json for one workspace).',
			'Permit the Antigravity preset on Agent access if it is not already permitted.',
			'Open /mcp (or MCP Servers in Antigravity) and sign in as your FoxAuth administrator account.'
		],
		cimdSnippet: {
			label: 'mcp_config.json',
			language: 'json',
			content: JSON.stringify(
				{
					mcpServers: {
						foxauth: {
							serverUrl: '{mcpEndpoint}'
						}
					}
				},
				null,
				2
			)
		},
		preRegisteredSnippet: null
	},
	{
		id: 'vscode',
		name: 'VS Code',
		summary:
			'Connects over Streamable HTTP with OAuth discovery; uses Client ID Metadata Documents when enabled.',
		supportsCimd: true,
		supportsPreRegistered: false,
		steps: [
			'Add the server entry below to your workspace .vscode/mcp.json (or User MCP settings).',
			'Start the server from the MCP list and sign in as your FoxAuth administrator account.',
			'If refused on first attempt, ask a super administrator to permit VS Code from Recent blocked attempts on Agent access.'
		],
		cimdSnippet: {
			label: '.vscode/mcp.json',
			language: 'json',
			content: JSON.stringify(
				{
					servers: {
						foxauth: {
							type: 'http',
							url: '{mcpEndpoint}'
						}
					}
				},
				null,
				2
			)
		},
		preRegisteredSnippet: null
	},
	{
		id: 'cursor',
		name: 'Cursor',
		summary:
			'Connects over Streamable HTTP with OAuth discovery; requires URL client identity documents (dynamic registration is not allowed on the admin plane).',
		supportsCimd: true,
		supportsPreRegistered: false,
		steps: [
			'Add the server entry below to .cursor/mcp.json (or Cursor Settings → MCP).',
			'Click Connect and complete administrator sign-in in your browser.',
			'If refused on first attempt, ask a super administrator to permit Cursor from Recent blocked attempts on Agent access.'
		],
		cimdSnippet: {
			label: '.cursor/mcp.json',
			language: 'json',
			content: JSON.stringify(
				{
					mcpServers: {
						foxauth: {
							url: '{mcpEndpoint}'
						}
					}
				},
				null,
				2
			)
		},
		preRegisteredSnippet: null
	},
	{
		id: 'claude-desktop',
		name: 'Claude Desktop',
		summary:
			'Connects as a Remote MCP Connector using OAuth discovery and Client ID Metadata Documents.',
		supportsCimd: true,
		supportsPreRegistered: false,
		steps: [
			'Open Settings → Connectors → Add custom connector in Claude Desktop.',
			'Paste the MCP endpoint URL below and save.',
			'Click Connect, sign in with your FoxAuth administrator account, and approve access. If refused, a super administrator can permit its client URL from Recent blocked attempts.'
		],
		cimdSnippet: {
			label: 'Remote MCP Server URL',
			language: 'bash',
			content: '{mcpEndpoint}'
		},
		preRegisteredSnippet: null
	},
	{
		id: 'chatgpt',
		name: 'ChatGPT',
		summary:
			'Connects as an MCP App / Connector using OAuth discovery and its official Client ID Metadata Document (with published JWKS for private_key_jwt).',
		supportsCimd: true,
		supportsPreRegistered: false,
		steps: [
			'Permit the ChatGPT preset on Agent access if it is not already permitted.',
			'In ChatGPT, open Settings → Apps & Connectors → Create (Developer Mode) and paste the MCP endpoint URL below.',
			'Choose OAuth authentication, create the connector, and complete administrator sign-in in your browser.'
		],
		cimdSnippet: {
			label: 'MCP Server URL',
			language: 'bash',
			content: '{mcpEndpoint}'
		},
		preRegisteredSnippet: null
	},
	{
		id: 'generic',
		name: 'Generic OAuth MCP client',
		summary:
			'Any MCP 2026-07-28 compliant Streamable HTTP client using OAuth 2.1 + PKCE (S256) with Resource Indicators.',
		supportsCimd: true,
		supportsPreRegistered: true,
		steps: [
			'Point the client at the MCP endpoint URL; it discovers the authorization server via RFC 9728 metadata.',
			'Either present an HTTPS Client ID Metadata Document URL permitted by a super administrator, or configure the built-in public client_id below with a loopback /callback redirect URI.',
			'Request resource={mcpEndpoint} and scope="openid offline_access" with PKCE S256.'
		],
		cimdSnippet: {
			label: 'Endpoint & OAuth parameters (CIMD)',
			language: 'json',
			content: JSON.stringify(
				{
					mcp_endpoint: '{mcpEndpoint}',
					resource: '{mcpEndpoint}',
					scope: 'openid offline_access',
					pkce: 'S256'
				},
				null,
				2
			)
		},
		preRegisteredSnippet: {
			label: 'Endpoint & OAuth parameters (built-in admin-mcp)',
			language: 'json',
			content: JSON.stringify(
				{
					mcp_endpoint: '{mcpEndpoint}',
					client_id: '{clientId}',
					redirect_uri: 'http://127.0.0.1/callback',
					resource: '{mcpEndpoint}',
					scope: 'openid offline_access',
					pkce: 'S256'
				},
				null,
				2
			)
		}
	}
];

export function renderMcpSnippet(
	template: string,
	params: { mcpEndpoint: string; clientId: string }
): string {
	return template
		.replaceAll('{mcpEndpoint}', params.mcpEndpoint)
		.replaceAll('{clientId}', params.clientId);
}

const BARE_HOSTNAME_PATTERN =
	/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

function matchesDomain(hostname: string, domain: string): boolean {
	return hostname === domain || hostname.endsWith(`.${domain}`);
}

function matchesAnyDomain(
	hostname: string,
	domains: readonly string[]
): boolean {
	return domains.some((domain) => matchesDomain(hostname, domain));
}

function parseIdentityHostAndPath(
	identity: string | null | undefined
): { hostname: string; pathname: string } | null {
	if (!identity) return null;
	const trimmed = identity.trim();
	if (!trimmed) return null;

	if (trimmed.includes('://')) {
		try {
			const parsed = new URL(trimmed);
			if (parsed.protocol !== 'https:') return null;
			return {
				hostname: parsed.hostname.toLowerCase(),
				pathname: parsed.pathname.toLowerCase()
			};
		} catch {
			return null;
		}
	}

	const lower = trimmed.toLowerCase();
	if (!BARE_HOSTNAME_PATTERN.test(lower)) return null;
	return { hostname: lower, pathname: '' };
}

/*
 * Resolves a recognised host identifier from a client metadata URL or bare hostname by matching
 * only the parsed hostname (plus path for Claude Code) against allowlisted domains.
 */
export function agentHostIdForIdentity(
	identity: string | null | undefined
): McpConnectHostId | null {
	const parsed = parseIdentityHostAndPath(identity);
	if (!parsed) return null;
	const { hostname, pathname } = parsed;

	if (matchesAnyDomain(hostname, MCP_AGENT_DOMAINS.claude)) {
		return pathname.includes('claude-code') ? 'claude-code' : 'claude-desktop';
	}
	if (matchesAnyDomain(hostname, MCP_AGENT_DOMAINS.antigravity)) {
		return 'antigravity';
	}
	if (matchesAnyDomain(hostname, MCP_AGENT_DOMAINS.cursor)) {
		return 'cursor';
	}
	if (matchesAnyDomain(hostname, MCP_AGENT_DOMAINS.vscode)) {
		return 'vscode';
	}
	if (matchesAnyDomain(hostname, MCP_AGENT_DOMAINS.chatgpt)) {
		return 'chatgpt';
	}
	return null;
}
