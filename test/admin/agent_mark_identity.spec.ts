import { describe, it, expect } from 'bun:test';

import {
	agentHostIdForIdentity,
	MCP_AGENT_METADATA_URLS,
	MCP_PERMIT_PRESETS,
	type McpConnectHostId
} from 'lib/consts/mcp_agent_presets.ts';
import { agentMarkForIdentity } from 'lib/admin/ui/pages/agentMark.tsx';

/**
 * @proves Recognised MCP agent identities match only allowlisted hostnames and their subdomains,
 * rejecting URL substring spoofing, userinfo smuggling, and non-HTTPS URLs.
 */
describe('MCP agent identity matching', () => {
	it('resolves every curated preset metadata URL to its own host mark', () => {
		expect(MCP_PERMIT_PRESETS.length).toBeGreaterThan(0);
		for (const preset of MCP_PERMIT_PRESETS) {
			expect<string | null>(agentHostIdForIdentity(preset.value)).toBe(
				preset.id
			);
			expect(agentMarkForIdentity(preset.value)).not.toBeNull();
		}
		expect(agentHostIdForIdentity(MCP_AGENT_METADATA_URLS.claudeCode)).toBe(
			'claude-code'
		);
		expect(agentHostIdForIdentity(MCP_AGENT_METADATA_URLS.claudeDesktop)).toBe(
			'claude-desktop'
		);
	});

	it('matches valid bare hostnames, subdomains, and case-insensitive HTTPS URLs', () => {
		const validCases: Array<[string, McpConnectHostId]> = [
			['claude.ai', 'claude-desktop'],
			['sub.claude.ai', 'claude-desktop'],
			['api.anthropic.com', 'claude-desktop'],
			['HTTPS://CLAUDE.AI/oauth/claude-code-client-metadata', 'claude-code'],
			['https://anthropic.com/claude-code/client.json', 'claude-code'],
			['antigravity.google', 'antigravity'],
			['ide.antigravity.google', 'antigravity'],
			['cursor.com', 'cursor'],
			['cursor.sh', 'cursor'],
			['https://api.cursor.com/oauth/client.json', 'cursor'],
			['vscode.dev', 'vscode'],
			['code.visualstudio.com', 'vscode'],
			['github.dev', 'vscode'],
			['openai.com', 'chatgpt'],
			['api.openai.com', 'chatgpt'],
			['chatgpt.com', 'chatgpt']
		];

		for (const [identity, expected] of validCases) {
			expect(agentHostIdForIdentity(identity)).toBe(expected);
			expect(agentMarkForIdentity(identity)).not.toBeNull();
		}
	});

	it('rejects domain-in-path/query, lookalike hosts, userinfo smuggling, and non-HTTPS schemes', () => {
		const spoofedOrInvalid: Array<string | null | undefined> = [
			'https://evil.example/chatgpt.com',
			'https://evil.example/?x=openai.com',
			'https://evil.example/anthropic.com',
			'https://evil.example/cursor.com/',
			'https://evil.example/visualstudio.com',
			'https://evil.example/claude-code',
			'https://evil.example/://claude.ai/',
			'https://evil.example/://antigravity.google/',
			'https://evil-chatgpt.com/client.json',
			'https://chatgpt.com.evil.example/client.json',
			'https://evil-cursor.com/metadata.json',
			'evil-claude.ai',
			'claude.ai.evil.example',
			'https://chatgpt.com@evil.example/client.json',
			'https://claude.ai@evil.example/oauth/claude-code-client-metadata',
			'http://chatgpt.com/oauth/client.json',
			'javascript://chatgpt.com/%0aalert(1)',
			null,
			undefined,
			'',
			'   ',
			'admin-mcp',
			'https://example.com/client.json',
			'evil.example/chatgpt.com'
		];

		for (const identity of spoofedOrInvalid) {
			expect(agentHostIdForIdentity(identity)).toBeNull();
			expect(agentMarkForIdentity(identity)).toBeNull();
		}
	});
});
