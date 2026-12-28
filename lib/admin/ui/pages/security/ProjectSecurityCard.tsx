import { useEffect, useState } from 'react';
import { Card, Col, Row, Statistic, Typography } from 'antd';
import { request } from '../../frame/request.js';
import { Link } from '../../frame/router.js';
import { securityHref } from '../../frame/routes.js';
import type { ProjectSecurityResponse } from '../../../../security_tally/read.js';

/*
 * Compact 7-day Security & FoxTrust summary shown on every project's Overview page (specs/154).
 * Zero PII: aggregate counts only, linking straight to the full Security dashboard filtered to this project.
 */
export function ProjectSecurityCard({ bucketId }: { bucketId: string }) {
	const [data, setData] = useState<ProjectSecurityResponse | null>(null);
	const [failed, setFailed] = useState(false);

	useEffect(() => {
		let live = true;
		void request<ProjectSecurityResponse>(
			'GET',
			`/admin/api/projects/${encodeURIComponent(bucketId)}/security?days=7`
		).then((res) => {
			if (!live) return;
			if (!res.ok) {
				setFailed(true);
				return;
			}
			setFailed(false);
			setData(res.data);
		});
		return () => {
			live = false;
		};
	}, [bucketId]);

	if (failed) return null;

	const totals = data?.totals;
	const localAttacks = totals
		? totals.signinFailures +
			totals.clientAuthFailures +
			totals.adminCredentialFailures +
			totals.mailRequests +
			totals.flood +
			totals.probe
		: 0;
	const listed = totals?.listedAttempts ?? 0;
	const refused = totals?.listedRefused ?? 0;
	const network = totals
		? totals.networkTor + totals.networkVpn + totals.networkHosting
		: 0;
	const alerts = totals?.newSignInAlerts ?? 0;
	const stepUps = totals?.adaptiveChallenged ?? 0;
	const allZero =
		localAttacks === 0 &&
		listed === 0 &&
		network === 0 &&
		alerts === 0 &&
		stepUps === 0;

	return (
		<Card
			title="Security (Last 7 days)"
			size="small"
			loading={!data}
			extra={<Link href={securityHref(bucketId, 7)}>Open Security</Link>}
		>
			{data && allZero ? (
				<Typography.Text type="secondary">
					Monitoring is active — no threat events recorded in the last 7 days.
				</Typography.Text>
			) : (
				<Row gutter={[16, 16]}>
					<Col
						xs={12}
						sm={6}
					>
						<Statistic
							title="Local attacks"
							value={localAttacks}
						/>
					</Col>
					<Col
						xs={12}
						sm={6}
					>
						<Statistic
							title="Listed sign-ins"
							value={listed}
						/>
						{refused > 0 ? (
							<Typography.Text
								type="secondary"
								style={{ fontSize: 12, display: 'block', marginTop: 4 }}
							>
								{`${String(refused)} refused`}
							</Typography.Text>
						) : null}
					</Col>
					<Col
						xs={12}
						sm={6}
					>
						<Statistic
							title="Tor / VPN / hosting"
							value={network}
						/>
					</Col>
					<Col
						xs={12}
						sm={6}
					>
						<Statistic
							title="Adaptive step-ups"
							value={stepUps}
						/>
						{(totals?.adaptivePassed ?? 0) > 0 ? (
							<Typography.Text
								type="secondary"
								style={{ fontSize: 12, display: 'block', marginTop: 4 }}
							>
								{`${String(totals?.adaptivePassed ?? 0)} ok`}
							</Typography.Text>
						) : null}
					</Col>
					<Col
						xs={12}
						sm={6}
					>
						<Statistic
							title="New sign-in alerts"
							value={alerts}
						/>
					</Col>
				</Row>
			)}
		</Card>
	);
}
