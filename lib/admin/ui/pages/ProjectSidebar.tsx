import { useState, type ReactNode } from 'react';
import { Badge, Button, Menu, Select } from 'antd';
import type { MenuProps } from 'antd';
import {
	ApiOutlined,
	AppstoreOutlined,
	ArrowLeftOutlined,
	ClusterOutlined,
	CompassOutlined,
	DashboardOutlined,
	GlobalOutlined,
	KeyOutlined,
	LineChartOutlined,
	LinkOutlined,
	SafetyOutlined,
	SettingOutlined,
	SyncOutlined,
	TeamOutlined,
	UserOutlined
} from '@ant-design/icons';
import { reservedOf } from '../../consts.js';
import { bucketCan } from '../frame/can.js';
import { useMe } from '../frame/me.js';
import { useProject } from '../frame/project.js';
import {
	PROJECT_GUIDE_ITEM,
	PROJECT_NAV_GROUPS,
	PROJECT_OVERVIEW_ITEM,
	projectAreaAllowed,
	projectSwitchHref,
	segmentForNavKey,
	type ProjectNavItem,
	type ProjectNavKey
} from '../frame/projectNav.js';
import { request } from '../frame/request.js';
import { useNavigate } from '../frame/router.js';
import { bucketHref, type PageKey } from '../frame/routes.js';

interface ProjectListEntry {
	_id: string;
	name: string;
	reserved?: 'administrators';
}

const ICONS: Readonly<Record<ProjectNavKey, ReactNode>> = {
	overview: <DashboardOutlined />,
	applications: <AppstoreOutlined />,
	apis: <ApiOutlined />,
	users: <UserOutlined />,
	groups: <TeamOutlined />,
	'sign-in': <SafetyOutlined />,
	'identity-providers': <ClusterOutlined />,
	provisioning: <SyncOutlined />,
	'connected-services': <LinkOutlined />,
	'outside-servers': <GlobalOutlined />,
	activity: <LineChartOutlined />,
	keys: <KeyOutlined />,
	settings: <SettingOutlined />,
	guide: <CompassOutlined />
};

function labelWithTrailing(
	text: string,
	trailing: ReactNode,
	muted = false
): ReactNode {
	return (
		<span
			style={{
				display: 'flex',
				justifyContent: 'space-between',
				alignItems: 'center',
				gap: 8,
				opacity: muted ? 0.58 : 1
			}}
		>
			<span
				style={{
					overflow: 'hidden',
					textOverflow: 'ellipsis',
					whiteSpace: 'nowrap'
				}}
			>
				{text}
			</span>
			{trailing}
		</span>
	);
}

function subtleMeta(text: string): ReactNode {
	return (
		<span
			style={{
				fontSize: 11,
				opacity: 0.65,
				flexShrink: 0,
				fontVariantNumeric: 'tabular-nums'
			}}
		>
			{text}
		</span>
	);
}

/*
 * Contextual sidebar rendered when the operator is inside a project (`/admin/projects/:project/*`).
 * Keeps every project section and child entity page under one structured hierarchy instead of
 * overflowing fifteen horizontal tabs.
 */
export function ProjectSidebar({
	projectId,
	routeKey,
	selectedKey
}: {
	projectId: string;
	routeKey: PageKey;
	selectedKey: ProjectNavKey;
}) {
	const navigate = useNavigate();
	const { me } = useMe();
	const { bucket, summary } = useProject();
	const [projects, setProjects] = useState<ProjectListEntry[]>([]);
	const [projectsLoaded, setProjectsLoaded] = useState(false);
	const [projectsLoading, setProjectsLoading] = useState(false);

	async function loadProjects() {
		setProjectsLoading(true);
		try {
			const res = await request<ProjectListEntry[]>(
				'GET',
				'/admin/api/projects'
			);
			if (res.ok) {
				const visible = res.data.filter(
					(p) =>
						p.reserved !== 'administrators' &&
						reservedOf(p._id) !== 'administrators'
				);
				const ordered = [
					...visible.filter((p) => !reservedOf(p._id)),
					...visible.filter((p) => Boolean(reservedOf(p._id)))
				];
				setProjects(ordered);
				setProjectsLoaded(true);
			}
		} finally {
			setProjectsLoading(false);
		}
	}

	const granted = bucketCan(bucket ? { can: bucket.can } : null);
	const held = summary?.held ?? 0;
	const special = reservedOf(projectId);

	const federationOff =
		me?.features?.federation === false || summary?.federationEnabled === false;
	const scimOff = me?.features?.scim === false;
	const tokenExchangeOff =
		me?.features?.tokenExchange === false ||
		bucket?.assertionGrants?.tokenExchange === false;
	const usesRootKeys =
		bucket?.addressForm === 'root' || bucket?.addressForm === 'unaddressed';

	function renderItem(item: ProjectNavItem) {
		let label: ReactNode = item.label;
		switch (item.key) {
			case 'applications': {
				const count = bucket?.applications ?? summary?.applications;
				if (count !== undefined) {
					label = labelWithTrailing(item.label, subtleMeta(String(count)));
				}
				break;
			}
			case 'apis': {
				const count = bucket?.apis ?? summary?.apis;
				if (count !== undefined) {
					label = labelWithTrailing(item.label, subtleMeta(String(count)));
				}
				break;
			}
			case 'users': {
				if (summary) {
					label = labelWithTrailing(
						item.label,
						subtleMeta(String(summary.users))
					);
				}
				break;
			}
			case 'groups': {
				if (summary) {
					label = labelWithTrailing(
						item.label,
						subtleMeta(String(summary.groups))
					);
				}
				break;
			}
			case 'identity-providers': {
				if (federationOff) {
					label = labelWithTrailing(item.label, subtleMeta('Off'), true);
				} else if (summary) {
					label = labelWithTrailing(
						item.label,
						subtleMeta(String(summary.providers.enabled))
					);
				}
				break;
			}
			case 'provisioning': {
				if (held > 0) {
					label = labelWithTrailing(
						item.label,
						<span
							title={`${String(held)} provisioning connection${held === 1 ? ' is' : 's are'} on hold`}
							style={{ display: 'inline-flex', flexShrink: 0 }}
						>
							<Badge
								count={held}
								size="small"
							/>
						</span>
					);
				} else if (scimOff) {
					label = labelWithTrailing(item.label, subtleMeta('Off'), true);
				} else if (summary) {
					label = labelWithTrailing(
						item.label,
						subtleMeta(String(summary.connections))
					);
				}
				break;
			}
			case 'outside-servers': {
				if (tokenExchangeOff) {
					label = labelWithTrailing(item.label, subtleMeta('Off'), true);
				}
				break;
			}
			case 'keys': {
				if (usesRootKeys) {
					label = labelWithTrailing(item.label, subtleMeta('Root'), true);
				}
				break;
			}
			default:
				break;
		}
		return {
			key: item.key,
			icon: ICONS[item.key],
			label
		};
	}

	const menuItems: NonNullable<MenuProps['items']> = [];

	if (projectAreaAllowed(PROJECT_OVERVIEW_ITEM.key, granted)) {
		menuItems.push(renderItem(PROJECT_OVERVIEW_ITEM));
	}

	for (const group of PROJECT_NAV_GROUPS) {
		const children = group.items
			.filter((item) => projectAreaAllowed(item.key, granted))
			.map((item) => renderItem(item));
		if (children.length > 0) {
			menuItems.push({
				type: 'group',
				label: group.label,
				children
			});
		}
	}

	if (projectAreaAllowed(PROJECT_GUIDE_ITEM.key, granted)) {
		menuItems.push({
			type: 'divider',
			style: {
				borderColor: 'rgba(255, 255, 255, 0.12)',
				margin: '8px 12px'
			}
		});
		menuItems.push(renderItem(PROJECT_GUIDE_ITEM));
	}

	const currentName = bucket?.name ?? '…';
	const switcherOptions = projects.some((p) => p._id === projectId)
		? projects.map((p) => ({ value: p._id, label: p.name }))
		: [
				{ value: projectId, label: currentName },
				...projects.map((p) => ({ value: p._id, label: p.name }))
			];

	return (
		<div
			style={{ display: 'flex', flexDirection: 'column', minHeight: '100%' }}
		>
			<div style={{ color: '#fff', padding: '16px 16px 8px', fontWeight: 600 }}>
				OAuth Admin
			</div>
			<div style={{ padding: '0 12px 12px' }}>
				<Button
					type="text"
					size="small"
					icon={<ArrowLeftOutlined />}
					style={{ color: 'rgba(255, 255, 255, 0.78)', paddingInline: 4 }}
					onClick={() => void navigate('/admin/projects')}
				>
					All projects
				</Button>
				<Select
					aria-label="Switch project"
					style={{ width: '100%', marginTop: 6 }}
					value={projectId}
					loading={projectsLoading}
					showSearch={{ optionFilterProp: 'label' }}
					options={switcherOptions}
					onOpenChange={(open) => {
						if (open && !projectsLoaded) void loadProjects();
					}}
					onChange={(nextId: string) => {
						if (nextId !== projectId) {
							void navigate(projectSwitchHref(nextId, routeKey));
						}
					}}
				/>
				{bucket?.deletion ? (
					<div
						style={{
							marginTop: 6,
							fontSize: 11,
							color: '#faad14',
							paddingInline: 2
						}}
					>
						Deletes {new Date(bucket.deletion.purgeAt).toLocaleDateString()}
					</div>
				) : special === 'default' ? (
					<div
						style={{
							marginTop: 6,
							fontSize: 11,
							color: 'rgba(255, 255, 255, 0.55)',
							paddingInline: 2
						}}
					>
						Default project
					</div>
				) : null}
			</div>
			{/* A fixed id: the generated one differs between the server render and the hydrate under test. */}
			<Menu
				id="console-menu"
				theme="dark"
				mode="inline"
				selectedKeys={[selectedKey]}
				items={menuItems}
				onClick={({ key }) =>
					void navigate(
						bucketHref(projectId, segmentForNavKey(key as ProjectNavKey))
					)
				}
			/>
		</div>
	);
}
