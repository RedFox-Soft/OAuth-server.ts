import { Alert, Drawer, Flex, Space, Tabs, Typography } from 'antd';
import {
	MCP_CONNECT_HOSTS,
	renderMcpSnippet,
	type McpHostSnippet
} from '../../../consts/mcp_agent_presets.js';
import { Link } from '../frame/router.js';
import { agentMark } from './agentMark.js';

export interface McpConnectView {
	mcpEnabled: boolean;
	clientDocumentsEnabled: boolean;
	mcpEndpoint: string;
	issuer: string;
	reservedClientId: string;
	passkeyRequired: boolean;
	callerHasPasskey: boolean;
	canManage: boolean;
	sessionLifetime: {
		idleTtlSeconds: number;
		maxTtlSeconds: number;
	};
}

export function formatLifetimeHoursOrDays(seconds: number): string {
	if (seconds >= 86_400) {
		const days = Math.round(seconds / 86_400);
		return `${days} ${days === 1 ? 'day' : 'days'}`;
	}
	const hours = Math.max(1, Math.round(seconds / 3600));
	return `${hours} ${hours === 1 ? 'hour' : 'hours'}`;
}

function SnippetBlock({
	snippet,
	endpoint,
	clientId,
	dimmed
}: {
	snippet: McpHostSnippet;
	endpoint: string;
	clientId: string;
	dimmed?: boolean;
}) {
	const rendered = renderMcpSnippet(snippet.content, {
		mcpEndpoint: endpoint,
		clientId
	});
	return (
		<div style={{ opacity: dimmed ? 0.65 : 1 }}>
			<Flex
				justify="space-between"
				align="center"
				style={{ marginBottom: 4 }}
			>
				<Typography.Text
					type="secondary"
					style={{ fontSize: 12.5 }}
				>
					{snippet.label}
				</Typography.Text>
				<Typography.Text
					copyable={{ text: rendered, tooltips: ['Copy', 'Copied'] }}
				/>
			</Flex>
			<pre
				style={{
					margin: 0,
					padding: '8px 12px',
					borderRadius: 6,
					background: 'rgba(127, 127, 127, 0.08)',
					overflowX: 'auto',
					fontSize: 12.5
				}}
			>
				<code>{rendered}</code>
			</pre>
		</div>
	);
}

/*
 * Setup snippets and short steps for connecting an MCP host.
 *
 * Rendered inside a Drawer for super administrators (on demand from the header, keeping the
 * management view compact) and directly as the page body for regular administrators who have
 * no management tables below it.
 */
export function McpConnectPanel({
	connect,
	showEndpointStrip = false
}: {
	connect: McpConnectView;
	showEndpointStrip?: boolean;
}) {
	return (
		<Flex
			vertical
			gap={12}
		>
			<Typography.Text type="secondary">
				Connected agents act with your own permissions and every change is
				recorded in the audit trail under both your account and the agent.
				{connect.passkeyRequired
					? ' Authorizing an agent will ask for your passkey.'
					: ''}
			</Typography.Text>

			<Alert
				type="info"
				showIcon
				title={`Session stays active while used (${formatLifetimeHoursOrDays(connect.sessionLifetime.idleTtlSeconds)} idle, ${formatLifetimeHoursOrDays(connect.sessionLifetime.maxTtlSeconds)} max)`}
				description={
					<>
						Active refreshes keep an agent signed in until{' '}
						{formatLifetimeHoursOrDays(connect.sessionLifetime.idleTtlSeconds)}{' '}
						of inactivity or at most{' '}
						{formatLifetimeHoursOrDays(connect.sessionLifetime.maxTtlSeconds)}{' '}
						from initial sign-in. If an agent stops refreshing after that limit,
						re-authorizing it starts a fresh session; blocked client URLs appear
						under Recent blocked attempts.
						{connect.canManage ? (
							<>
								{' '}
								<Link href="/admin/settings">Adjust lifetimes in Settings</Link>
								.
							</>
						) : null}
					</>
				}
			/>

			{showEndpointStrip ? (
				<Flex
					wrap
					gap={16}
					align="center"
				>
					<Space size={6}>
						<Typography.Text
							type="secondary"
							style={{ fontSize: 12.5 }}
						>
							Endpoint
						</Typography.Text>
						<Typography.Text
							code
							copyable
						>
							{connect.mcpEndpoint}
						</Typography.Text>
					</Space>
					<Space size={6}>
						<Typography.Text
							type="secondary"
							style={{ fontSize: 12.5 }}
						>
							Built-in client
						</Typography.Text>
						<Typography.Text
							code
							copyable
						>
							{connect.reservedClientId}
						</Typography.Text>
					</Space>
				</Flex>
			) : null}

			<Tabs
				size="small"
				items={MCP_CONNECT_HOSTS.map((host) => ({
					key: host.id,
					label: (
						<Space size={6}>
							{agentMark(host.id, 14)}
							<span>{host.name}</span>
						</Space>
					),
					children: (
						<Flex
							vertical
							gap={10}
						>
							<Typography.Text type="secondary">{host.summary}</Typography.Text>
							{host.preRegisteredSnippet && !connect.clientDocumentsEnabled ? (
								<SnippetBlock
									snippet={host.preRegisteredSnippet}
									endpoint={connect.mcpEndpoint}
									clientId={connect.reservedClientId}
								/>
							) : null}
							{host.cimdSnippet ? (
								<SnippetBlock
									snippet={host.cimdSnippet}
									endpoint={connect.mcpEndpoint}
									clientId={connect.reservedClientId}
									dimmed={!connect.clientDocumentsEnabled}
								/>
							) : null}
							{host.preRegisteredSnippet && connect.clientDocumentsEnabled ? (
								<SnippetBlock
									snippet={host.preRegisteredSnippet}
									endpoint={connect.mcpEndpoint}
									clientId={connect.reservedClientId}
								/>
							) : null}
							<ol style={{ margin: '2px 0 0', paddingLeft: 18 }}>
								{host.steps.map((line) => (
									<li
										key={line}
										style={{ marginBottom: 4 }}
									>
										<Typography.Text>{line}</Typography.Text>
									</li>
								))}
							</ol>
						</Flex>
					)
				}))}
			/>
		</Flex>
	);
}

export function McpConnectDrawer({
	open,
	onClose,
	connect
}: {
	open: boolean;
	onClose: () => void;
	connect: McpConnectView | null;
}) {
	return (
		<Drawer
			title="Connect an agent"
			open={open}
			onClose={onClose}
			size="large"
			destroyOnHidden
		>
			{connect ? (
				<McpConnectPanel
					connect={connect}
					showEndpointStrip
				/>
			) : null}
		</Drawer>
	);
}
