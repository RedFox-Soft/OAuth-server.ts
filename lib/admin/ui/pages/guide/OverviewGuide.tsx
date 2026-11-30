import { useEffect, useState } from 'react';
import { Card, Flex, Radio, Typography } from 'antd';
import {
	GUIDE_QUESTIONS,
	guideSituation,
	type GuideActor,
	type GuideFlag
} from '../../../../consts/situation_guide.js';
import type { BucketCan } from '../../frame/can.js';
import { useMe } from '../../frame/me.js';
import { Link } from '../../frame/router.js';
import { bucketHref } from '../../frame/routes.js';
import type { BucketSummary, BucketView } from '../bucketView.js';
import { GuideAnswer } from './AnswerPanel.js';
import { useDiagramPalette } from './SequenceDiagram.js';
import { guideViewerOf } from './viewer.js';

const CSS = `
.og-options { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 200px), 1fr)); gap: 8px; width: 100%; }
.og-options .ant-radio-wrapper.og-option { position: relative; margin: 0; padding: 8px 10px; border: 1px solid var(--gd-line); border-radius: 8px; align-items: center; background: var(--gd-surface); }
.og-options .ant-radio-wrapper.og-option:hover { border-color: var(--gd-accent); }
.og-options .ant-radio-wrapper-checked.og-option { border-color: var(--gd-accent); background: var(--gd-accent-soft); box-shadow: inset 0 0 0 1px var(--gd-accent); }
.og-options .og-option:has(input:focus-visible) { outline: 2px solid var(--gd-accent); outline-offset: 2px; }
.og-options .og-option .ant-radio { position: absolute; width: 1px; height: 1px; overflow: hidden; opacity: 0; pointer-events: none; }
.og-options .og-option .ant-radio + span { padding: 0; width: 100%; }
.og-option .og-sub { display: block; color: var(--gd-muted); font-size: 12px; }
`;

/*
 * What an empty project's Overview shows in place of "No application signs in here yet": the guide's first two
 * questions and a short answer, with a way into the whole guide. It keeps its own choice and writes nothing to the
 * address: the guide page is where a choice is kept.
 */
export function OverviewGuide({
	bucket,
	summary,
	can,
	superAdmin,
	features
}: {
	bucket: BucketView;
	summary: BucketSummary | null;
	can: BucketCan;
	superAdmin: boolean;
	features: Record<GuideFlag, boolean> | undefined;
}) {
	const palette = useDiagramPalette();
	const [actor, setActor] = useState<GuideActor>('person');
	const [answers, setAnswers] = useState<Partial<Record<GuideActor, string>>>(
		{}
	);
	const question =
		GUIDE_QUESTIONS.find((q) => q.actor === actor) ?? GUIDE_QUESTIONS[0];
	const answer = answers[actor] ?? question.answers.at(0)?.answer ?? 'server';
	const situation = guideSituation(answer);
	const viewer = guideViewerOf({ features, superAdmin, can, summary });
	// The switches ride on `me`; read it again, as the guide page does, so a switch saved since shows here.
	const { reload: reloadMe } = useMe();
	useEffect(() => {
		void reloadMe();
	}, [reloadMe]);

	return (
		<Card
			title="What do you need?"
			style={palette}
			extra={
				<Link href={bucketHref(bucket._id, 'guide')}>
					See everything the guide covers
				</Link>
			}
		>
			<style dangerouslySetInnerHTML={{ __html: CSS }} />
			<Flex
				vertical
				gap={16}
			>
				<Typography.Text type="secondary">
					No application signs in here yet. Say what you are building and see
					how it connects.
				</Typography.Text>
				<fieldset style={{ border: 0, margin: 0, padding: 0, minWidth: 0 }}>
					<legend style={{ fontWeight: 600, padding: 0, marginBottom: 8 }}>
						Who is acting?
					</legend>
					<Radio.Group
						className="og-options"
						value={actor}
						onChange={(e) => {
							setActor(e.target.value as GuideActor);
						}}
					>
						{GUIDE_QUESTIONS.map((q) => (
							<Radio
								key={q.actor}
								value={q.actor}
								className="og-option"
							>
								<span>
									<Typography.Text strong>{q.title}</Typography.Text>
									<span className="og-sub">{q.sub}</span>
								</span>
							</Radio>
						))}
					</Radio.Group>
				</fieldset>
				<fieldset style={{ border: 0, margin: 0, padding: 0, minWidth: 0 }}>
					<legend style={{ fontWeight: 600, padding: 0, marginBottom: 8 }}>
						{question.second}
					</legend>
					<Radio.Group
						className="og-options"
						value={answer}
						onChange={(e) => {
							setAnswers((current) => ({
								...current,
								[actor]: e.target.value as string
							}));
						}}
					>
						{question.answers.map((a) => (
							<Radio
								key={a.answer}
								value={a.answer}
								className="og-option"
							>
								<span>
									<Typography.Text strong>{a.title}</Typography.Text>
									<span className="og-sub">{a.sub}</span>
								</span>
							</Radio>
						))}
					</Radio.Group>
				</fieldset>
				{situation && (
					<GuideAnswer
						bucketId={bucket._id}
						situation={situation}
						viewer={viewer}
						issuer={bucket.issuer ?? null}
						scheduled={Boolean(bucket.deletion)}
						compact
					/>
				)}
			</Flex>
		</Card>
	);
}
