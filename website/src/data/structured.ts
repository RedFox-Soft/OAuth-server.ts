import {
	LOCALE_DEFINITIONS,
	SITE_ORIGIN,
	localeOf,
	stripLocale,
	type LocaleKey
} from './seo.ts';
import { chrome } from '../i18n/chrome.ts';

/*
 * Typed builders for the structured data the site publishes.
 *
 * The type set is closed and scripts/seo/verify.ts rejects anything outside it, so this file is the
 * only place a new block can come from. Two rules shape what is here:
 *
 *  - Nothing may claim what the page does not visibly say. The verifier enforces a decidable slice
 *    of that — every human-readable string in a block must occur in the page's rendered text — so a
 *    builder must be fed the wording the page actually uses, not a tidier paraphrase.
 *  - Nothing goes in that outlives the copy it describes. A structured price on a page whose terms
 *    later change is worse than no price at all, so `offers` states the licence model rather than a
 *    figure, and Product/Offer, Review and HowTo are deliberately absent.
 */

const REPOSITORY = 'https://github.com/RedFox-Soft/OAuth-server.ts';
const LOGO_PNG = new URL('/logo.png', SITE_ORIGIN).href;

const PUBLISHER = {
	'@type': 'Organization',
	name: 'FoxAuth',
	url: SITE_ORIGIN,
	logo: { '@type': 'ImageObject', url: LOGO_PNG }
};

export interface JsonLd {
	'@context': 'https://schema.org';
	'@type': string;
	[key: string]: unknown;
}

export function organization(): JsonLd {
	return {
		'@context': 'https://schema.org',
		'@type': 'Organization',
		name: 'FoxAuth',
		url: SITE_ORIGIN,
		logo: LOGO_PNG,
		sameAs: [REPOSITORY]
	};
}

export function webSite(locale: LocaleKey = 'en'): JsonLd {
	return {
		'@context': 'https://schema.org',
		'@type': 'WebSite',
		name: 'FoxAuth',
		alternateName: 'OAuth-server.ts',
		url: new URL(locale === 'en' ? '/' : `/${locale}/`, SITE_ORIGIN).href,
		inLanguage: LOCALE_DEFINITIONS[locale].lang
	};
}

export interface SoftwareApplicationInput {
	version?: string;
	locale?: LocaleKey;
	offerDescription?: string;
}

/*
 * The licence is given as the URL of the licence page, which schema.org allows, so a page can carry this block
 * without naming the licence in its own copy.
 */
export function softwareApplication({
	version,
	locale = 'en',
	offerDescription
}: SoftwareApplicationInput): JsonLd {
	return {
		'@context': 'https://schema.org',
		'@type': 'SoftwareApplication',
		name: 'FoxAuth',
		alternateName: 'OAuth-server.ts',
		applicationCategory: 'SecurityApplication',
		operatingSystem: 'Docker, Linux, macOS, Windows',
		url: new URL(locale === 'en' ? '/' : `/${locale}/`, SITE_ORIGIN).href,
		inLanguage: LOCALE_DEFINITIONS[locale].lang,
		downloadUrl: REPOSITORY,
		license: new URL('/license/', SITE_ORIGIN).href,
		...(version ? { softwareVersion: version } : {}),
		offers: {
			'@type': 'Offer',
			price: '0',
			priceCurrency: 'USD',
			description:
				offerDescription ??
				'Free on FoxAuth Cloud during the beta, with no limit on monthly active users, or free to run on your own servers'
		}
	};
}

export interface TechArticleInput {
	/** The page's own h1, verbatim. */
	headline: string;
	description: string;
	canonical: string;
	image?: string;
	dateModified?: string;
	/* The page's <html lang>. */
	inLanguage?: string;
}

export function techArticle({
	headline,
	description,
	canonical,
	image,
	dateModified,
	inLanguage
}: TechArticleInput): JsonLd {
	return {
		'@context': 'https://schema.org',
		'@type': 'TechArticle',
		headline,
		description,
		url: canonical,
		...(image ? { image } : {}),
		author: { '@type': 'Organization', name: 'FoxAuth', url: SITE_ORIGIN },
		publisher: PUBLISHER,
		...(dateModified ? { dateModified } : {}),
		...(inLanguage ? { inLanguage } : {})
	};
}

export interface BlogPostingInput {
	/** The article's own h1, verbatim — the verifier checks it appears in the rendered text. */
	headline: string;
	description: string;
	canonical: string;
	image?: string;
	datePublished: string;
	dateModified?: string;
	inLanguage?: string;
}

/*
 * A blog article. Distinct from techArticle() rather than a reuse of it, because the coverage table
 * has to be able to tell a comparison page from an article, which is the whole job of that table.
 *
 * There is no author parameter: articles are published by the organisation, so an author argument
 * would have one legal value and an opportunity to pass a different one.
 */
export function blogPosting({
	headline,
	description,
	canonical,
	image,
	datePublished,
	dateModified,
	inLanguage
}: BlogPostingInput): JsonLd {
	return {
		'@context': 'https://schema.org',
		'@type': 'BlogPosting',
		headline,
		description,
		url: canonical,
		...(image ? { image } : {}),
		author: { '@type': 'Organization', name: 'FoxAuth', url: SITE_ORIGIN },
		publisher: PUBLISHER,
		datePublished,
		...(dateModified ? { dateModified } : {}),
		...(inLanguage ? { inLanguage } : {})
	};
}

export interface FaqItem {
	question: string;
	answer: string;
}

/** Every question and answer must also be visible on the page — the verifier checks exactly that. */
export function faqPage(items: readonly FaqItem[]): JsonLd {
	return {
		'@context': 'https://schema.org',
		'@type': 'FAQPage',
		mainEntity: items.map((item) => ({
			'@type': 'Question',
			name: item.question,
			acceptedAnswer: { '@type': 'Answer', text: item.answer }
		}))
	};
}

export interface Crumb {
	name: string;
	url: string;
}

export function breadcrumbList(crumbs: readonly Crumb[]): JsonLd {
	return {
		'@context': 'https://schema.org',
		'@type': 'BreadcrumbList',
		itemListElement: crumbs.map((crumb, index) => ({
			'@type': 'ListItem',
			position: index + 1,
			name: crumb.name,
			item: new URL(crumb.url, SITE_ORIGIN).href
		}))
	};
}

/*
 * Breadcrumbs derived from the route. Names come from the section map's vocabulary so they match
 * what the navigation calls each area; the leaf uses the page's own heading, which is the string
 * the page visibly shows. A translated route drops its language segment — `/ru/docs/` is
 * Documentation under the Russian home page, not a page called "ru" — and is named in its language.
 */
export function crumbsFor(route: string, leafName: string): Crumb[] {
	const locale = localeOf(route);
	const breadcrumbs = chrome(locale.key).breadcrumbs;
	const names: Record<string, string> = breadcrumbs;
	const home = locale.key === 'en' ? '/' : `/${locale.key}/`;
	const segments = stripLocale(route).split('/').filter(Boolean);
	if (segments.length === 0) return [];

	const crumbs: Crumb[] = [{ name: breadcrumbs.home, url: home }];
	let path = home.slice(0, -1);
	segments.forEach((segment, index) => {
		path += `/${segment}`;
		const isLeaf = index === segments.length - 1;
		crumbs.push({
			name: isLeaf ? leafName : (names[segment] ?? segment),
			url: `${path}/`
		});
	});
	return crumbs;
}
