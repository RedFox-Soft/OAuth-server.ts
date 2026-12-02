import { getCollection, type CollectionEntry } from 'astro:content';
import { translatedLocales, type LocaleKey } from './seo.ts';
import { sourceHash } from '../i18n/source-hash.ts';

type Entry = CollectionEntry<'compare'>;

export interface CompareData {
	title: string;
	competitor: string;
	description: string;
	lastChecked: string;
	sources: string[];
	bottomLine: string;
	chooseThem: string[];
	chooseUs: string[];
	groups: Entry['data']['groups'];
	faq?: Entry['data']['faq'];
}

export interface CompareEntry {
	slug: string;
	locale: LocaleKey;
	entry: Entry;
	data: CompareData;
	stale: boolean;
}

const TRANSLATION = /^(ru|zh-cn)\/([^/]+)$/;

function englishFields(entry: Entry): CompareData {
	if (!entry.data.competitor) {
		throw new Error(
			`src/content/compare/${entry.id}.mdx has no competitor; every English comparison needs one`
		);
	}
	if (!entry.data.lastChecked) {
		throw new Error(
			`src/content/compare/${entry.id}.mdx has no lastChecked; every English comparison needs one`
		);
	}
	if (!entry.data.sources) {
		throw new Error(
			`src/content/compare/${entry.id}.mdx has no sources; every English comparison needs them`
		);
	}
	if (entry.data.source) {
		throw new Error(
			`src/content/compare/${entry.id}.mdx sets source, which only a translation carries`
		);
	}
	return {
		title: entry.data.title,
		competitor: entry.data.competitor,
		description: entry.data.description,
		lastChecked: entry.data.lastChecked,
		sources: entry.data.sources,
		bottomLine: entry.data.bottomLine,
		chooseThem: entry.data.chooseThem,
		chooseUs: entry.data.chooseUs,
		groups: entry.data.groups,
		faq: entry.data.faq
	};
}

function checkTranslation(entry: Entry): void {
	const { competitor, lastChecked, sources, source } = entry.data;
	const inherited = { competitor, lastChecked, sources };
	const set = Object.entries(inherited).filter(
		([, value]) => value !== undefined
	);
	if (set.length > 0) {
		throw new Error(
			`src/content/compare/${entry.id}.mdx sets ${set.map(([key]) => key).join(', ')}; ` +
				'a translation inherits those from the English comparison'
		);
	}
	if (!source) {
		throw new Error(
			`src/content/compare/${entry.id}.mdx has no source; run bun run i18n:stamp on it after translating`
		);
	}
}

async function partitionedComparisons(): Promise<{
	english: Map<string, { entry: Entry; data: CompareData }>;
	translations: Map<string, Entry>;
}> {
	const entries = await getCollection('compare');
	const english = new Map<string, { entry: Entry; data: CompareData }>();
	const translations = new Map<string, Entry>();

	for (const entry of entries) {
		const match = TRANSLATION.exec(entry.id);
		if (match) {
			if (!translatedLocales().some(({ key }) => key === match[1])) continue;
			checkTranslation(entry);
			translations.set(entry.id, entry);
		} else if (entry.id.includes('/')) {
			throw new Error(
				`src/content/compare/${entry.id}.mdx is in a directory that is not a published language`
			);
		} else {
			english.set(entry.id, { entry, data: englishFields(entry) });
		}
	}

	for (const id of translations.keys()) {
		const [, slug = ''] = id.split('/');
		if (!english.has(slug)) {
			throw new Error(
				`src/content/compare/${id}.mdx translates ${slug}.mdx, which does not exist`
			);
		}
	}

	return { english, translations };
}

export async function englishComparisons(): Promise<CompareEntry[]> {
	const { english } = await partitionedComparisons();
	return [...english.entries()]
		.map(([slug, { entry, data }]) => ({
			slug,
			locale: 'en' as const,
			entry,
			data,
			stale: false
		}))
		.sort((a, b) => a.data.competitor.localeCompare(b.data.competitor));
}

export async function comparisonsFor(
	locale: LocaleKey = 'en'
): Promise<CompareEntry[]> {
	if (locale === 'en') return englishComparisons();
	const { english, translations } = await partitionedComparisons();
	const result: CompareEntry[] = [];

	for (const [slug, { data: enData }] of english) {
		const translation = translations.get(`${locale}/${slug}`);
		if (!translation) continue;
		result.push({
			slug,
			locale,
			entry: translation,
			data: {
				title: translation.data.title,
				competitor: enData.competitor,
				description: translation.data.description,
				lastChecked: enData.lastChecked,
				sources: enData.sources,
				bottomLine: translation.data.bottomLine,
				chooseThem: translation.data.chooseThem,
				chooseUs: translation.data.chooseUs,
				groups: translation.data.groups,
				faq: translation.data.faq
			},
			stale:
				translation.data.source !==
				sourceHash(`src/content/compare/${slug}.mdx`)
		});
	}

	return result.sort((a, b) =>
		a.data.competitor.localeCompare(b.data.competitor)
	);
}
