import { Alert, Button, Card, Flex, Space, Tabs, Tag, Typography } from 'antd';
import {
	MCP_CONNECT_HOSTS,
	renderMcpSnippet,
	type McpHostSnippet
} from '../../../consts/mcp_agent_presets.js';
import { Link } from '../frame/router.js';

export interface McpConnectView {
	mcpEnabled: boolean;
	clientDocumentsEnabled: boolean;
	mcpEndpoint: string;
	issuer: string;
	reservedClientId: string;
	passkeyRequired: boolean;
	callerHasPasskey: boolean;
	canManage: boolean;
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
		<div style={{ opacity: dimmed ? 0.72 : 1 }}>
			<Flex
				justify="space-between"
				align="center"
				style={{ marginBottom: 4 }}
			>
				<Typography.Text strong>{snippet.label}</Typography.Text>
				<Typography.Text
					copyable={{ text: rendered, tooltips: ['Copy', 'Copied'] }}
				/>
			</Flex>
			<pre
				style={{
					margin: 0,
					padding: '10px 12px',
					borderRadius: 6,
					background: 'rgba(0, 0, 0, 0.04)',
					overflowX: 'auto',
					fontSize: 12.5
				}}
			>
				<code>{rendered}</code>
			</pre>
		</div>
	);
}

export function McpConnectCard({
	connect,
	loading
}: {
	connect: McpConnectView | null;
	loading: boolean;
}) {
	if (!connect && loading) {
		return (
			<Card
				title="Connect an agent"
				loading
				style={{ marginBottom: 16 }}
			/>
		);
	}
	if (!connect) return null;

	return (
		<Card
			title="Connect an agent"
			style={{ marginBottom: 16 }}
			extra={
				connect.mcpEnabled ? (
					<Tag color="green">Ready</Tag>
				) : (
					<Tag color="default">Switched off</Tag>
				)
			}
		>
			<Space
				orientation="vertical"
				size={14}
				style={{ width: '100%' }}
			>
				{!connect.mcpEnabled && !connect.canManage ? (
					<Alert
						type="warning"
						showIcon
						title="Administrative agent access is switched off"
						description="Ask a super administrator to enable administrative MCP on this instance before connecting an agent."
					/>
				) : null}

				{connect.mcpEnabled &&
				connect.passkeyRequired &&
				!connect.callerHasPasskey ? (
					<Alert
						type="warning"
						showIcon
						title="A passkey is required to connect an agent"
						description={
							<Space
								orientation="vertical"
								size={6}
							>
								<span>
									This instance requires a passkey for console and
									administrative agent sign-in. Add a passkey to your account
									before authorizing your agent.
								</span>
								<Link href="/admin/agent-access?account=passkeys">
									<Button
										size="small"
										type="primary"
									>
										Add a passkey
									</Button>
								</Link>
							</Space>
						}
					/>
				) : null}

				{connect.mcpEnabled &&
				connect.passkeyRequired &&
				connect.callerHasPasskey ? (
					<Alert
						type="info"
						showIcon
						title="Passkey sign-in is required"
						description={
							connect.canManage ? (
								<>
									Authorizing an agent will ask for your passkey. Manage this
									policy under{' '}
									<Link href="/admin/administrators/sign-in">
										Administrators → Sign-in
									</Link>
									.
								</>
							) : (
								'Authorizing an agent will ask for your passkey.'
							)
						}
					/>
				) : null}

				{connect.mcpEnabled && !connect.clientDocumentsEnabled ? (
					<Alert
						type="info"
						showIcon
						title="Only the built-in admin-mcp client is active"
						description={
							connect.canManage
								? 'URL-based client identity documents are off, so hosts like VS Code, Cursor or Claude Desktop cannot identify themselves yet. Enable URL client documents above to use them.'
								: 'The built-in admin-mcp client works now. Hosts that identify themselves by URL (such as VS Code, Cursor or Claude Desktop) require a super administrator to enable URL client documents and permit the host.'
						}
					/>
				) : null}

				<Typography.Paragraph style={{ marginBottom: 0 }}>
					An agent connected here acts with your own permissions and every
					change is recorded in the audit trail under both your account and the
					agent. Dynamic client registration cannot administer this instance.
				</Typography.Paragraph>

				<Flex
					wrap="wrap"
					gap={16}
					align="center"
				>
					<div>
						<Typography.Text
							type="secondary"
							style={{ display: 'block', fontSize: 12 }}
						>
							MCP endpoint URL
						</Typography.Text>
						<Typography.Text
							code
							copyable
						>
							{connect.mcpEndpoint}
						</Typography.Text>
					</div>
					<div>
						<Typography.Text
							type="secondary"
							style={{ display: 'block', fontSize: 12 }}
						>
							Built-in client ID
						</Typography.Text>
						<Typography.Text
							code
							copyable
						>
							{connect.reservedClientId}
						</Typography.Text>
					</div>
					<div>
						<Typography.Text
							type="secondary"
							style={{ display: 'block', fontSize: 12 }}
						>
							Client methods
						</Typography.Text>
						<Space size={4}>
							<Tag color={connect.mcpEnabled ? 'green' : 'default'}>
								admin-mcp
							</Tag>
							<Tag
								color={
									connect.mcpEnabled && connect.clientDocumentsEnabled
										? 'green'
										: 'default'
								}
							>
								URL client documents
							</Tag>
						</Space>
					</div>
				</Flex>

				<Tabs
					size="small"
					items={MCP_CONNECT_HOSTS.map((host) => ({
						key: host.id,
						label: host.name,
						children: (
							<Space
								orientation="vertical"
								size={12}
								style={{ width: '100%' }}
							>
								<Typography.Text type="secondary">
									{host.summary}
								</Typography.Text>
								{host.preRegisteredSnippet &&
								!connect.clientDocumentsEnabled ? (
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
								<ol style={{ margin: 0, paddingLeft: 20 }}>
									{host.steps.map((line) => (
										<li key={line}>
											<Typography.Text>{line}</Typography.Text>
										</li>
									))}
								</ol>
							</Space>
						)
					}))}
				/>
			</Space>
		</Card>
	);
}
