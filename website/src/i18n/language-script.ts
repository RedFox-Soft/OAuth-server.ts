import { Script } from 'node:vm';
import { LOCALE_DEFINITIONS, translatedLocales } from '../data/seo.ts';

/*
 * Lightweight language script in <head>, before <body> is parsed.
 *
 * It never redirects visitors (`location.replace`) and never branches on `navigator.userAgent` —
 * browsers and crawlers receive identical pages and identical visible language links. What it does:
 *
 *  - on the single shared 404.html, sets `data-view-lang` from the URL prefix or the reader's first
 *    browser language so the message appears in their language;
 *  - on an English-only page (one with no `link[rel="alternate"][hreflang]`), stamps
 *    `<html data-english-only="<key>">` when the browser's first language is a published translation,
 *    revealing the polite "only in English" notice;
 *  - preserves `#hash` when clicking a language switcher link.
 */

interface ScriptConfig {
	locales: { key: string; lang: string; eligible: readonly string[] }[];
	langToKey: Record<string, string>;
}

function languageScript(config: ScriptConfig): void {
	const html = document.documentElement;
	const pageKey = config.langToKey[html.lang] || 'en';
	const first = (
		navigator.languages.at(0) ||
		navigator.language ||
		''
	).toLowerCase();

	let eligible: { key: string; lang: string } | undefined;
	for (const locale of config.locales) {
		for (const pattern of locale.eligible) {
			const matches = pattern.endsWith('*')
				? first.startsWith(pattern.slice(0, -1))
				: first === pattern;
			if (matches) eligible = locale;
		}
	}

	if (html.hasAttribute('data-not-found')) {
		const prefixed = /^\/(ru|zh-cn)\//.exec(location.pathname);
		html.setAttribute(
			'data-view-lang',
			prefixed?.[1] ? prefixed[1] : eligible ? eligible.key : 'en'
		);
	} else if (eligible && pageKey === 'en') {
		const hasAlternates = !!document.querySelector(
			`link[rel="alternate"][hreflang="${eligible.lang}"]`
		);
		if (!hasAlternates) {
			html.setAttribute('data-english-only', eligible.key);
		}
	}

	document.addEventListener('click', (event) => {
		const target =
			event.target instanceof Element
				? event.target.closest('a[data-lang-switch]')
				: null;
		if (!(target instanceof HTMLAnchorElement)) return;
		if (location.hash) target.href = target.href.split('#')[0] + location.hash;
	});
}

export function languageScriptSource(): string {
	const config: ScriptConfig = {
		locales: translatedLocales().map(({ key, lang, eligible }) => ({
			key,
			lang,
			eligible
		})),
		langToKey: Object.fromEntries(
			Object.values(LOCALE_DEFINITIONS).map(({ key, lang }) => [lang, key])
		)
	};
	// Indentation and line breaks are most of the serialised function's weight, and it ships inline in
	// every page; every statement in the transpiled source ends in `;` or a brace, so joining lines is
	// safe (the build parses the result before it is used — see the check below). Whole-line comments
	// go first: the dev server's transform keeps them, and once lines are joined the first `//` would
	// comment out the rest of the function.
	const body = languageScript
		.toString()
		.replace(/^\s*\/\/.*$/gm, '')
		.replace(/\n\s*/g, '');
	const source = `(${body})(${JSON.stringify(config)});`;
	// Compiled, never run: a syntax error fails the build here rather than in every reader's browser.
	new Script(source);
	return source;
}
