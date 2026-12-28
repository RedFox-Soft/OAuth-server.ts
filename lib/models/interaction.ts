import { Type as t, type Static } from '@sinclair/typebox';
import epochTime from '../helpers/epoch_time.js';
import { BaseModel, BaseModelPayload } from './base_model.js';
import type { InteractionResult } from '../helpers/oidc_context.ts';
import { StoredParams } from './stored_params.ts';
import { AlternativeLanguageSchema, LanguageSchema } from '../i18n/schema.ts';
import { AdaptiveSignalSchema } from '../adaptive_mfa/types.ts';
import type { Grant } from './grant.ts';
import type { Session } from './session.ts';

/*
 * The outcome the interaction screens record. Like the stored parameters, it is copied verbatim on save
 * and never re-validated, so the schema states the writers' type rather than checks it.
 */
const Outcome = t.Unsafe<InteractionResult>(t.Record(t.String(), t.Unknown()));

// The prompt the policy stopped at (lib/actions/authorization/interactions.ts); `details` carries the
// consent checks' findings and whatever a deployment's own checks add.
const PendingPrompt = t.Object({
	name: t.String(),
	reasons: t.Array(t.String()),
	details: t.Object(
		{
			missingOIDCScope: t.Optional(t.Array(t.String())),
			missingOIDCClaims: t.Optional(t.Array(t.String())),
			missingResourceScopes: t.Optional(
				t.Record(t.String(), t.Array(t.String()))
			),
			rar: t.Optional(t.Array(t.Unknown())),
			/* The API that asks for a code or a recent sign-in, and the age it allows in seconds (specs/130). */
			api: t.Optional(t.String()),
			apiMaxAge: t.Optional(t.Number()),
			/* The passkey offer (specs/141): whether the passkey it makes is full at once or conditional. */
			kind: t.Optional(t.Union([t.Literal('full'), t.Literal('conditional')])),
			/* Campaign mode under `passkeyRequired` vs. voluntary post-sign-in offer (specs/145). */
			mode: t.Optional(t.Union([t.Literal('offer'), t.Literal('campaign')]))
		},
		{ additionalProperties: true }
	)
});

// `session` is the subset of the Session model the constructor reduces it to. `grant` is deliberately
// NOT declared: the constructor derives `grantId` from the Grant instance and nothing reads the
// instance back, so filtering drops it rather than persisting a live model instance.
export const InteractionPayload = t.Object({
	...BaseModelPayload.properties,
	prompt: t.Optional(PendingPrompt),
	cookieID: t.Optional(t.String()),
	lastSubmission: t.Optional(Outcome),
	accountId: t.Optional(t.String()),
	params: t.Optional(StoredParams),
	trusted: t.Optional(t.Array(t.String())),
	session: t.Optional(
		t.Object(
			{
				accountId: t.String(),
				uid: t.Optional(t.String()),
				cookie: t.Optional(t.String()),
				acr: t.Optional(t.String()),
				amr: t.Optional(t.Array(t.String()))
			},
			{ additionalProperties: true }
		)
	),
	grantId: t.Optional(t.String()),
	deviceCode: t.Optional(t.String()),
	parJti: t.Optional(t.String()),
	/*
	 * The page language, decided once when the sign-in starts and kept for every page of it (specs/097);
	 * `alternative` is the visitor's own non-English language, present exactly when the switcher is shown, and
	 * `languageChosen` marks that the person used it, which is what lets sign-in save the choice to the account.
	 */
	language: t.Optional(LanguageSchema),
	alternative: t.Optional(AlternativeLanguageSchema),
	languageChosen: t.Optional(t.Literal(true)),
	/*
	 * The bucket whose address this interaction began at.
	 *
	 * Recorded so the interaction can only be completed there. Before buckets had hostnames this needed
	 * nothing: every interaction was served from one origin, so carrying a uid "elsewhere" meant editing
	 * a path prefix nothing read. A bucket host makes it a real boundary, and the failure without it is
	 * quiet — the sign-in completes and writes a session cookie onto the origin the request arrived at,
	 * named for the bucket the interaction belonged to, so it completes and then does not exist.
	 *
	 * Optional because an interaction written before this field existed has none, and one that does is
	 * simply not checked — the guard degrades to the behaviour it replaced rather than stranding a
	 * sign-in that is already in flight during a deploy.
	 */
	bucketId: t.Optional(t.String()),
	/*
	 * A sign-in that has passed the password and not yet the second factor. Declared rather than
	 * folded into the freeform `lastSubmission`, because a state that gates authentication should be
	 * visible in the model instead of inferred from an unknown blob.
	 *
	 * Its presence is what stops the sign-in completing: the login POST writes this *instead of*
	 * `result` when the bucket requires a code, and only the code POST turns it into a `result`.
	 * Living on the interaction gives it the interaction's own TTL, so a half-finished sign-in
	 * expires with the attempt it belongs to and needs no expiry logic of its own.
	 */
	/*
	 * The passkey offer of this interaction was counted as a showing (specs/141 research R4). A reload, or a browser that
	 * asks for the page twice, is the same showing: counted once, so "Don't ask again" still waits for the second sign-in.
	 */
	passkeyOfferCounted: t.Optional(t.Literal(true)),
	secondFactor: t.Optional(
		t.Object({
			accountId: t.String(),
			/* The "remember me" choice, carried across the code step so it is not lost. */
			transient: t.Optional(t.Boolean()),
			/* Wrong codes in this attempt. The per-account window lives in the TotpAttempt area. */
			attempts: t.Number(),
			/*
			 * Set up from an application that requires a code (specs/127), in a project that does not require one: the
			 * person's own choice, proved as on their own page — a fresh password and a link mailed to them first.
			 */
			selfService: t.Optional(t.Boolean()),
			/*
			 * The credential before the code was a conditional passkey (specs/141 research R2): the code completes the
			 * sign-in with that passkey's methods, never a password's.
			 */
			passkey: t.Optional(t.Literal(true)),
			/*
			 * The password door saw a device that can make passkeys and a ticked "Remember me" (specs/141 research R3), so
			 * the completed sign-in may lead to the passkey offer.
			 */
			offer: t.Optional(t.Literal(true))
		})
	),
	/*
	 * A sign-in that proved the password of an account whose address is unverified, in a bucket that
	 * verifies by link. It is what lets this interaction ask for the link again without naming it: the
	 * link's token is its own reference, so it can never be put on the page, and a resend keyed by
	 * anything the browser sends would let anyone mail anyone. Living on the interaction bounds it by the
	 * interaction's TTL and its cookie.
	 */
	pendingVerification: t.Optional(
		t.Object({
			accountId: t.String(),
			bucketId: t.String()
		})
	),
	/*
	 * An upstream identity whose address matched an account holding only a password. Linked when this
	 * interaction's sign-in completes as that account, and dropped when it completes as any other — the
	 * assertion proved control of the address, not of whoever set the password. Declared inline rather
	 * than imported from lib/federation/types.ts, which would put the federation graph in every model's.
	 */
	pendingLink: t.Optional(
		t.Object({
			accountId: t.String(),
			bucketId: t.String(),
			providerId: t.String(),
			sub: t.String(),
			claims: t.Optional(t.Record(t.String(), t.Unknown())),
			/* Declared here as well as in lib/federation/types.ts: undeclared, it would be dropped on persist. */
			sid: t.Optional(t.String()),
			sessionExpiry: t.Optional(t.Integer())
		})
	),
	/*
	 * The challenge the sign-in page's passkey offer carries (specs/139 research R7): 32 random bytes, base64url, and
	 * when it stops working (epoch seconds, five minutes on). On the interaction because Safari opens the passkey
	 * prompt only from a click with no request in between, so the page must hold it before the click; one per
	 * interaction, rewritten at every render, and taken off by the passkey door before it verifies anything.
	 */
	passkeyChallenge: t.Optional(
		t.Object({
			value: t.String(),
			exp: t.Number()
		})
	),
	/*
	 * Pre-account passkey registration in flight on this interaction (specs/145 Q2=A, S4): holds the challenge id,
	 * submitted email, verification method, and once proved, the WebAuthn creation parameters.
	 */
	passkeyRegistration: t.Optional(
		t.Object({
			id: t.String(),
			email: t.String(),
			method: t.Union([t.Literal('link'), t.Literal('code')]),
			verified: t.Boolean(),
			userId: t.Optional(t.String()),
			challenge: t.Optional(t.String()),
			rpId: t.Optional(t.String()),
			origin: t.Optional(t.String()),
			exp: t.Number()
		})
	),
	/*
	 * Self-service passkey recovery in flight on this interaction (specs/145 S3): holds the challenge id, account id,
	 * whether an enrolled authenticator code was verified, and the WebAuthn creation parameters.
	 */
	passkeyRecovery: t.Optional(
		t.Object({
			id: t.String(),
			accountId: t.String(),
			email: t.Optional(t.String()),
			totpVerified: t.Optional(t.Boolean()),
			totpAttempts: t.Optional(t.Number()),
			userId: t.Optional(t.String()),
			challenge: t.Optional(t.String()),
			rpId: t.Optional(t.String()),
			origin: t.Optional(t.String()),
			exp: t.Number()
		})
	),
	/*
	 * Pending Adaptive MFA step-up challenge for this interaction (specs/155). Present when risk evaluation
	 * matched active signals after credential proof or on a weak existing SSO session.
	 */
	adaptiveStepUp: t.Optional(
		t.Object(
			{
				accountId: t.String(),
				bucketId: t.String(),
				signals: t.Array(AdaptiveSignalSchema, { minItems: 1, maxItems: 7 }),
				/* True when triggered from an existing weak SSO session (password step skipped). */
				fromSsoSession: t.Boolean(),
				baseMethod: t.Union([
					t.Literal('password'),
					t.Literal('passkey_conditional')
				]),
				/* Active EmailOtpChallenge id when routed to /ui/:uid/email-otp. */
				emailOtpId: t.Optional(t.String())
			},
			{ additionalProperties: false }
		)
	),
	result: t.Optional(Outcome)
});
export type InteractionPayloadType = Static<typeof InteractionPayload>;

/*
 * What a new interaction is made from: its payload, where `session` and `grant` may still be the live
 * models, which the constructor reduces to what the record stores. The models are imported as types
 * only, which are erased, so this adds no edge to the model graph (wiki: model-graph-import-order).
 */
type InteractionInit = Record<string, unknown> & {
	session?: Session | InteractionPayloadType['session'];
	grant?: Grant;
};

// The part of a session an interaction keeps; a session nobody has signed in to keeps none.
function storedSession(session: Session): InteractionPayloadType['session'] {
	const { accountId, uid, jti, acr, amr } = session.payload;
	if (!accountId) return undefined;
	return {
		accountId,
		...(uid ? { uid } : undefined),
		...(jti ? { cookie: jti } : undefined),
		...(acr ? { acr } : undefined),
		...(amr ? { amr } : undefined)
	};
}

export class Interaction extends BaseModel<InteractionPayloadType> {
	static schema = InteractionPayload;

	// Read back from storage, the stored payload alone (that is how tryFind builds one); new, an id and a payload.
	constructor(payload: InteractionPayloadType);
	constructor(jti: string, payload: InteractionInit);
	constructor(jti: string | InteractionPayloadType, payload?: InteractionInit) {
		if (typeof jti === 'string' && payload) {
			const { session, grant, ...rest } = payload;
			super({
				jti,
				...rest,
				session:
					session instanceof BaseModel ? storedSession(session) : session,
				...(grant?.id ? { grantId: grant.id } : undefined)
			});
		} else if (typeof jti !== 'string') {
			super(jti);
		} else {
			throw new TypeError('a new interaction needs a payload');
		}
	}

	// Every interaction is created with its identifier (the constructor requires one).
	get uid(): string {
		return this.id;
	}

	set uid(value: string) {
		this.id = value;
	}

	/*
	 * Saved again without changing when it expires. Clamped, because both ends of the unclamped range
	 * write the wrong thing through MongoAdapter.upsert: a TTL of exactly 0 is falsy there, so no
	 * `expiresAt` is written and an interaction seconds from death is left non-expiring; a negative one
	 * back-dates `expiresAt` and kills the record mid-request. Both are reachable when the interaction
	 * expires between being read and being saved. One second is the floor lib/totp/verify.ts uses too.
	 */
	persist() {
		const remaining = (this.payload.exp ?? epochTime()) - epochTime();
		return this.save(Math.max(1, remaining));
	}

	async save(ttl: number) {
		if (typeof ttl !== 'number') {
			throw new TypeError('"ttl" argument must be a number');
		}
		return super.save(ttl);
	}
}
