import type { ReactElement } from 'react';
import {
	AnthropicFilled,
	ApiOutlined,
	ClaudeFilled,
	GeminiFilled,
	OpenAIFilled
} from '@ant-design/icons';
import type { McpConnectHostId } from '../../../consts/mcp_agent_presets.js';

/*
 * Recognised MCP agent marks, keyed by host/preset id or inferred from a client metadata URL/host.
 *
 * Uses @ant-design/icons wherever Ant Design ships the brand glyph (Claude, Anthropic, Gemini,
 * OpenAI, generic API) and minimal inline SVG only for hosts Ant Design does not ship (VS Code,
 * Cursor) — no external CDN requests and no binary assets under `public/`.
 */

function svgStyle(): {
	display: 'inline-block';
	verticalAlign: '-0.18em';
	flexShrink: 0;
} {
	return {
		display: 'inline-block',
		verticalAlign: '-0.18em',
		flexShrink: 0
	};
}

/* VS Code: classic folded blue ribbon (no icon in @ant-design/icons). */
function vscodeMark(size: number): ReactElement {
	return (
		<svg
			xmlns="http://www.w3.org/2000/svg"
			viewBox="0 0 24 24"
			width={size}
			height={size}
			aria-hidden="true"
			focusable="false"
			style={svgStyle()}
		>
			<path
				fill="#0065A9"
				d="M17.6 2.3L7.9 11.4 3.5 8.1 2 8.9v6.2l1.5.8 4.4-3.3 9.7 9.1 4.4-2.1V4.4l-4.4-2.1z"
			/>
			<path
				fill="#007ACC"
				d="M17.6 2.3L7.9 11.4l9.7 7.1V2.3z"
			/>
			<path
				fill="#1F9CF0"
				d="M17.6 2.3v19.4l4.4-2.1V4.4l-4.4-2.1z"
			/>
		</svg>
	);
}

/* Cursor: isometric faceted cube in currentColor so it adapts to light and dark themes. */
function cursorMark(size: number): ReactElement {
	return (
		<svg
			xmlns="http://www.w3.org/2000/svg"
			viewBox="0 0 24 24"
			width={size}
			height={size}
			aria-hidden="true"
			focusable="false"
			style={svgStyle()}
		>
			<polygon
				points="12,2 21,7 12,12 3,7"
				fill="currentColor"
				fillOpacity="0.92"
			/>
			<polygon
				points="3,7 12,12 12,22 3,17"
				fill="currentColor"
				fillOpacity="0.58"
			/>
			<polygon
				points="21,7 12,12 12,22 21,17"
				fill="currentColor"
				fillOpacity="0.32"
			/>
		</svg>
	);
}

const HOST_MARKS: Record<McpConnectHostId, (size: number) => ReactElement> = {
	'claude-code': (size) => (
		<AnthropicFilled style={{ color: '#D97757', fontSize: size }} />
	),
	antigravity: (size) => (
		<GeminiFilled style={{ color: '#4285F4', fontSize: size }} />
	),
	vscode: vscodeMark,
	cursor: cursorMark,
	'claude-desktop': (size) => (
		<ClaudeFilled style={{ color: '#D97757', fontSize: size }} />
	),
	chatgpt: (size) => <OpenAIFilled style={{ fontSize: size }} />,
	generic: (size) => <ApiOutlined style={{ fontSize: size }} />
};

export function agentMark(id: string, size = 15): ReactElement | null {
	const render = (
		HOST_MARKS as Partial<Record<string, (s: number) => ReactElement>>
	)[id];
	return render ? render(size) : null;
}

/*
 * Infers a recognised agent mark from a permitted or blocked client identity (a metadata URL or
 * bare hostname). Returns null for unrecognised custom clients so tables stay uncluttered.
 */
export function agentMarkForIdentity(
	identity: string | null | undefined,
	size = 15
): ReactElement | null {
	if (!identity) return null;
	const lower = identity.toLowerCase();
	if (lower.includes('claude-code')) return HOST_MARKS['claude-code'](size);
	if (
		lower === 'claude.ai' ||
		lower.endsWith('.claude.ai') ||
		lower.includes('://claude.ai/') ||
		lower.includes('anthropic.com')
	) {
		return HOST_MARKS['claude-desktop'](size);
	}
	if (
		lower === 'antigravity.google' ||
		lower.endsWith('.antigravity.google') ||
		lower.includes('://antigravity.google/')
	) {
		return HOST_MARKS.antigravity(size);
	}
	if (
		lower === 'cursor.sh' ||
		lower === 'cursor.com' ||
		lower.includes('cursor.sh/') ||
		lower.includes('cursor.com/')
	) {
		return cursorMark(size);
	}
	if (
		lower.includes('vscode.dev') ||
		lower.includes('visualstudio.com') ||
		lower.includes('github.dev')
	) {
		return vscodeMark(size);
	}
	if (lower.includes('openai.com') || lower.includes('chatgpt.com')) {
		return <OpenAIFilled style={{ fontSize: size }} />;
	}
	return null;
}
