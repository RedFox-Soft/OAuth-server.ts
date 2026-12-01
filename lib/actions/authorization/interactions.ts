import type { OIDCContext } from 'lib/helpers/oidc_context.js';
import type { PipelineParams } from 'lib/consts/param_list.js';
import * as errors from '../../helpers/errors.ts';
import { interactionPolicy } from '../../addon/index.js';
import nanoid from '../../helpers/nanoid.ts';
import omitBy from '../../helpers/_/omit_by.ts';
import { cookieNames } from 'lib/consts/param_list.js';
import { ttl } from 'lib/configs/liveTime.js';
import { Interaction } from 'lib/models/interaction.js';
import { eventBus } from '../../event_bus.js';
import { consentWaived } from '../../shared/consent_waiver.js';
import { getUserStore } from '../../adapters/index.js';
import { languageFromCookieHeader } from '../../i18n/cookie.js';
import { CREATE_PROMPT_REASON } from '../../consts/prompt_create.js';
import { asksForCode, CODE_REASONS } from '../../consts/code_reasons.js';
import {
	acceptLanguageRanges,
	resolveLanguage,
	singleRange,
	storedLocaleRanges,
	uiLocalesRanges,
	type ResolvedLanguage
} from '../../i18n/resolve.js';

/*
 * The login-prompt checks that compare a requested authentication context against the one the
 * session carries. Named here rather than imported so this module does not reach into the prompt's
 * internals; the strings are the prompt's `reason` values, which are already public — they reach a
 * relying party in the interaction details.
 */
const ACR_REASONS = new Set([
	'essential_acr',
	'essential_acrs',
	'sl1_acr_values',
	'step_up_acr_values',
	...CODE_REASONS
]);
/*
 * The application or a requested API requires a code (specs/127, specs/130). After a sign-in that gave none, the
 * person is shown a page that says so and offers what can help (setting one up in this same sign-in, a password
 * instead of a provider), rather than being handed back to the application with an error it may not explain.
 */
export const CODE_REQUIRED_PAGE = 'code-required';
const isAcrReason = (reason: string) => ACR_REASONS.has(reason);

/*
 * The interaction cookie's identity, owned next to the code that writes it.
 *
 * `(name, domain, path)` identifies a cookie, so the path is part of what has to be restated to clear
 * one — and `cookie.remove()` takes its path from the route's cookie schema, which compiles to `/`,
 * never from the cookie being cleared. Every clear therefore addressed a *different* cookie than the
 * one written here, so this cookie was never actually cleared in a browser. Deriving the clearing
 * attributes from the path that sets it is what keeps the two from drifting apart again; see
 * wiki/concepts/cookie-path-scoping.md.
 */
export const interactionCookiePath = (uid: string) => `/ui/${uid}`;

export const expiredInteractionCookie = (uid: string) => ({
	value: '',
	path: interactionCookiePath(uid),
	maxAge: 0,
	expires: new Date(0)
});

// The first prompt of the policy whose checks this request fails, or null when none does.
// What `interaction.started` carries: the failing prompt, without the check that failed it.
export type StartedPrompt = Omit<
	NonNullable<Awaited<ReturnType<typeof pendingPrompt>>>,
	'firstError'
>;

async function pendingPrompt(oidc: OIDCContext<PipelineParams>) {
	for (const poly of interactionPolicy()) {
		if (poly.name === 'consent' && (await consentWaived(oidc))) {
			continue;
		}
		const result = await poly.executeChecks(oidc);
		if (result) {
			return result;
		}
	}
	return null;
}

export default async function interactions(oidc: OIDCContext<PipelineParams>) {
	const pending = await pendingPrompt(oidc);

	// no interaction requested
	if (!pending) {
		// check there's an accountId to continue
		if (!oidc.session.payload.accountId) {
			throw new errors.AccessDenied(
				undefined,
				'authorization request resolved without requesting interactions but no account id was resolved'
			);
		}

		// check there's something granted to continue
		// if only claims parameter is used then it must be combined with openid scope anyway
		// when no scope parameter was provided and none is injected by the AS policy access is
		// denied rather then issuing a code/token without scopes
		const grant = oidc.require('Grant');
		if (
			!grant.getOIDCScopeFiltered(oidc.requestParamOIDCScopes) &&
			Object.keys(oidc.resourceServers).every(
				(resource) =>
					!grant.getResourceScopeFiltered(resource, oidc.requestParamScopes)
			) &&
			!oidc.params.authorization_details
		) {
			throw new errors.AccessDenied(
				undefined,
				'authorization request resolved without requesting interactions but no scope was granted'
			);
		}

		eventBus.emit('authorization.accepted', oidc);
		return;
	}

	const { firstError: failedCheck, ...prompt } = pending;

	// if interaction needed but prompt=none => throw;
	if (oidc.promptPending('none')) {
		throw errors.errorForCode(failedCheck.error, failedCheck.error_description);
	}

	/*
	 * The end user has authenticated and the requested authentication context still is not met, so
	 * another login page cannot change the outcome — that is the unbounded loop this guard closes.
	 * OIDC Core §5.5.1.1 calls for a failed authentication attempt here, not a further prompt.
	 *
	 * `oidc.result.login` is the discriminator between "has not tried yet", which must be shown a
	 * login page, and "tried, and it is still not enough" — the same state the `max_age` check and
	 * both consent checks already read for this purpose. Scoped to the ACR reasons: every other
	 * prompt can legitimately be satisfied by a further interaction.
	 */
	const refused =
		oidc.result?.login !== undefined && asksForCode(prompt.reasons);
	if (oidc.result?.login && prompt.reasons.some(isAcrReason) && !refused) {
		throw new errors.UnmetAuthenticationRequirements(
			failedCheck.error_description
		);
	}

	const uid = nanoid();
	const cookieID = nanoid();
	const { language, alternative } = await interactionLanguage(oidc);
	const languageChosen = oidc.entities.Interaction?.payload.languageChosen;

	const interactionSession = new Interaction(uid, {
		prompt,
		cookieID,
		lastSubmission: oidc.result,
		accountId: oidc.session.payload.accountId,
		params: omitBy({ ...oidc.params }, (val) => typeof val === 'undefined'),
		trusted: oidc.trusted,
		session: oidc.session,
		grant: oidc.entities.Grant,
		/* The address this began at, so it cannot be completed at another bucket's. */
		bucketId: oidc.bucket._id,
		deviceCode: oidc.entities.DeviceCode?.jti,
		// `jti` is a real getter on BaseModel; `parJti` is not one on Interaction, so the carry-forward
		// has to read the payload. Without it the link to the pushed request is severed at the first
		// hand-off and a flow needing two interactions loses it entirely.
		parJti:
			oidc.entities.PushedAuthorizationRequest?.jti ||
			oidc.entities.Interaction?.payload.parJti,
		language,
		...(alternative ? { alternative } : {}),
		...(languageChosen ? { languageChosen } : {})
	});

	await interactionSession.save(ttl.Interaction);
	oidc.entity('Interaction', interactionSession);

	oidc.requireCookies()[cookieNames.interaction].set({
		value: cookieID,
		path: interactionCookiePath(uid),
		// Seconds, not milliseconds: the `* 1000` this carried handed the cookie a ~41-day lifetime for
		// a one-hour interaction (ttl.Interaction is already seconds).
		maxAge: ttl.Interaction
	});

	eventBus.emit('interaction.started', oidc, prompt);
	// `prompt=create` opens on the registration page; it is the login prompt that carries it.
	const page = refused
		? CODE_REQUIRED_PAGE
		: prompt.name === 'login' && prompt.reasons.includes(CREATE_PROMPT_REASON)
			? 'registration'
			: prompt.name;
	const destination = `/ui/${uid}/${page}`;
	return destination;
}

/*
 * The page language of a new interaction (specs/097). A follow-up interaction of the same authorization —
 * consent after the password — takes the one that just finished, so a sign-in never changes language between
 * two of its pages. Otherwise it is decided here, once: the person's own choice, the application's
 * `ui_locales`, the account's stored locale when a session already names the account, then the browser.
 */
async function interactionLanguage(
	oidc: OIDCContext
): Promise<ResolvedLanguage> {
	const previous = oidc.entities.Interaction?.payload;
	if (previous?.language) {
		return previous.alternative
			? { language: previous.language, alternative: previous.alternative }
			: { language: previous.language };
	}
	const accountId = oidc.session.payload.accountId;
	const account = accountId
		? await getUserStore(oidc.signInBucket._id).find(accountId)
		: undefined;
	return resolveLanguage([
		singleRange(languageFromCookieHeader(oidc.get('cookie'))),
		uiLocalesRanges(
			'ui_locales' in oidc.params ? oidc.params.ui_locales : undefined
		),
		storedLocaleRanges(account ?? undefined),
		acceptLanguageRanges(oidc.get('accept-language'))
	]);
}
