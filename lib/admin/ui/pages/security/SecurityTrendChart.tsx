import { useMemo } from 'react';
import { Flex, Tooltip, Typography } from 'antd';

export interface SecurityChartPoint {
	day: string;
	localAttacks: number;
	listedAttempts: number;
	listedRefused: number;
	networkTor: number;
	networkVpn: number;
	networkHosting: number;
	proxyFactsRefused: number;
	proxyFactsReauth: number;
	newSignInAlerts: number;
	notMeClicks: number;
}

const SERIES = [
	{ key: 'localAttacks', label: 'Local attacks', color: '#cf1322' },
	{ key: 'listedAttempts', label: 'Attacker list', color: '#d46b08' },
	{ key: 'networkRisk', label: 'Tor / VPN / hosting', color: '#1677ff' },
	{ key: 'proxyActions', label: 'Proxy blocks / re-auth', color: '#722ed1' }
] as const;

function networkRiskOf(point: SecurityChartPoint): number {
	return point.networkTor + point.networkVpn + point.networkHosting;
}

function proxyActionsOf(point: SecurityChartPoint): number {
	return point.proxyFactsRefused + point.proxyFactsReauth;
}

function totalOf(point: SecurityChartPoint): number {
	return (
		point.localAttacks +
		point.listedAttempts +
		networkRiskOf(point) +
		proxyActionsOf(point)
	);
}

/*
 * Zero-dependency SVG daily stacked bar chart matching the console's lightweight chart convention
 * (lib/admin/ui/activity/charts.tsx).
 */
export function SecurityTrendChart({
	points
}: {
	points: readonly SecurityChartPoint[];
}) {
	const height = 160;
	const max = useMemo(
		() => Math.max(1, ...points.map((point) => totalOf(point))),
		[points]
	);
	const gap = points.length > 14 ? 2 : 4;

	return (
		<Flex
			vertical
			gap={12}
		>
			<div
				style={{
					display: 'grid',
					gridTemplateColumns: `repeat(${String(points.length)}, minmax(0, 1fr))`,
					gap,
					alignItems: 'end',
					height,
					borderBottom: '1px solid rgba(5, 5, 5, 0.12)',
					paddingBottom: 2
				}}
			>
				{points.map((point) => {
					const local = point.localAttacks;
					const listed = point.listedAttempts;
					const net = networkRiskOf(point);
					const proxy = proxyActionsOf(point);
					const total = local + listed + net + proxy;
					const barHeight =
						total === 0
							? 0
							: Math.max(4, Math.round((total / max) * (height - 8)));
					const segments = [
						{ value: local, color: SERIES[0].color },
						{ value: listed, color: SERIES[1].color },
						{ value: net, color: SERIES[2].color },
						{ value: proxy, color: SERIES[3].color }
					].filter((seg) => seg.value > 0);
					const tip = (
						<div>
							<div>
								<strong>{point.day}</strong>
							</div>
							<div>Local attacks: {local}</div>
							<div>
								Attacker list: {listed} ({point.listedRefused} refused)
							</div>
							<div>
								Tor / VPN / hosting: {net} ({point.networkTor} /{' '}
								{point.networkVpn} / {point.networkHosting})
							</div>
							<div>
								Proxy facts actions: {proxy} ({point.proxyFactsRefused} refused,{' '}
								{point.proxyFactsReauth} re-auth)
							</div>
							<div>
								New sign-in alerts: {point.newSignInAlerts} · Not me:{' '}
								{point.notMeClicks}
							</div>
						</div>
					);
					return (
						<Tooltip
							key={point.day}
							title={tip}
						>
							<div
								style={{
									display: 'flex',
									flexDirection: 'column-reverse',
									justifyContent: 'flex-start',
									height: '100%',
									cursor: 'default'
								}}
							>
								{total === 0 ? (
									<div
										style={{
											height: 2,
											background: 'rgba(5, 5, 5, 0.08)',
											borderRadius: 1
										}}
									/>
								) : (
									<div
										style={{
											height: barHeight,
											display: 'flex',
											flexDirection: 'column-reverse',
											overflow: 'hidden',
											borderRadius: '3px 3px 0 0'
										}}
									>
										{segments.map((seg, idx) => (
											<div
												key={idx}
												style={{
													flexGrow: seg.value,
													background: seg.color,
													minHeight: 2
												}}
											/>
										))}
									</div>
								)}
							</div>
						</Tooltip>
					);
				})}
			</div>
			<Flex
				justify="space-between"
				wrap
				gap={12}
				align="center"
			>
				<Typography.Text
					type="secondary"
					style={{ fontSize: 12 }}
				>
					{points[0]?.day ?? ''} — {points[points.length - 1]?.day ?? ''}
				</Typography.Text>
				<Flex
					wrap
					gap={12}
				>
					{SERIES.map((item) => (
						<Flex
							key={item.key}
							gap={6}
							align="center"
						>
							<span
								style={{
									width: 10,
									height: 10,
									borderRadius: 2,
									background: item.color,
									display: 'inline-block'
								}}
							/>
							<Typography.Text
								type="secondary"
								style={{ fontSize: 12 }}
							>
								{item.label}
							</Typography.Text>
						</Flex>
					))}
				</Flex>
			</Flex>
		</Flex>
	);
}
