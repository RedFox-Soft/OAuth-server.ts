import { t } from 'elysia';

import {
	BUCKET_SLUG_MAX_LENGTH,
	BUCKET_SLUG_PATTERN
} from '../../consts/reserved_names.js';

const VerificationMethod = t.Union([t.Literal('link'), t.Literal('code')]);

/*
 * `passwordLogin` is here; `federation` deliberately is not. Providers are reachable only through their own
 * routes, so a bucket PATCH cannot replace a set of upstream secrets in a request whose audit entry would
 * say only `federation` — and write-time issuer validation keeps a single choke point.
 */
/*
 * The bucket's address, distinct from `name` beside it: `name` is the display name an operator reads
 * in a list ("Default users"), `slug` is the path segment its endpoints live beneath and the path
 * component of its issuer identifier. The shape rules live in `lib/consts/reserved_names.ts` so this
 * schema and the router share one declaration; the route adds what a pattern cannot check — that the
 * slug is not reserved and not already taken.
 */
const BucketSlug = t.String({
	pattern: BUCKET_SLUG_PATTERN,
	maxLength: BUCKET_SLUG_MAX_LENGTH
});

/*
 * The other address form. Shape is judged in the route rather than by a pattern here, because the
 * refusals have to say what was wrong — "a hostname, not a URL — remove the scheme" is what turns a
 * mistake into one correction, and a pattern can only say that a string did not match it.
 *
 * `slug` is optional above it, and exactly one of the two is required. That is checked in the route
 * too: TypeBox can express the union, but the message it produces for a body carrying both names
 * neither field and reads as a schema error rather than as the rule it broke.
 */
const BucketHost = t.String({ minLength: 1, maxLength: 253 });

/*
 * The name the bucket's end users know the service by, shown at the top of the page where they allow an app access
 * ("Acme ID"). Distinct from `name`, the operator's label in a list. Blank text is refused in the route,
 * for the reason `BucketHost` gives: the answer should name the rule it broke.
 */
const BucketDisplayName = t.String({ minLength: 1, maxLength: 60 });

/*
 * A project's own name reaches the subject of the mail its people are sent, under the operator's mail identity, so it
 * is bounded like a team's (specs/103). Only new values are judged: a stored name is never re-validated.
 */
const PROJECT_NAME_MAX_LENGTH = 100;

/*
 * How a slug is used: as a path segment beneath the instance (`auth.example.com/acme`) or as a subdomain of
 * it (`acme.auth.example.com`) — specs/101. It goes with `slug` only; a hostname is a form of its own.
 * Omitted means a path whatever `projects.addressForms` says, so a request an existing integration already
 * sends keeps the meaning it had.
 */
const AddressForm = t.Union([t.Literal('path'), t.Literal('subdomain')]);

export const CreateBucketBody = t.Object({
	name: t.String({ minLength: 1, maxLength: PROJECT_NAME_MAX_LENGTH }),
	displayName: t.Optional(BucketDisplayName),
	slug: t.Optional(BucketSlug),
	host: t.Optional(BucketHost),
	addressForm: t.Optional(AddressForm),
	passwordLogin: t.Optional(t.Boolean()),
	registrationOpen: t.Optional(t.Boolean()),
	emailVerificationRequired: t.Optional(t.Boolean()),
	verificationMethod: t.Optional(VerificationMethod),
	totpRequired: t.Optional(t.Boolean()),
	/* The team the project is created in (specs/087); without it, the caller's active team. */
	teamId: t.Optional(t.String({ minLength: 1 }))
});

/*
 * Moving a bucket to a new address. Its own body, because it is its own operation.
 *
 * `confirm` is the second call. The preview that precedes it names every application, provisioning
 * connection, identity provider and declared resource the change reaches, and an operator who has not
 * seen that list has not been told what the change costs — so the change refuses until they say they have.
 *
 * `expect` is what they saw, counted, and the confirming call must carry it (specs/081 FR-013): an application
 * or a provider added while the preview was open would otherwise be broken by a consent given before it
 * existed. Counts rather than names for the reason the deletion's `expect` gives — a count is what survives
 * a large set — and each list is short enough that a changed member set without a changed count is a
 * residue the operator already accepted for the rest.
 */
/* Whole numbers by `multipleOf`, as the resource body spells it: `t.Integer` coerces through a string branch. */
const PreviewCount = t.Number({ minimum: 0, multipleOf: 1 });

export const ChangeBucketAddressBody = t.Object({
	slug: t.Optional(BucketSlug),
	host: t.Optional(t.String({ minLength: 1, maxLength: 253 })),
	addressForm: t.Optional(AddressForm),
	confirm: t.Optional(t.Boolean()),
	expect: t.Optional(
		t.Object({
			applications: PreviewCount,
			connections: PreviewCount,
			providers: PreviewCount,
			resources: PreviewCount,
			/* Present when the preview said passkeys stop working (specs/140). */
			passkeyPeople: t.Optional(PreviewCount),
			passkeyOnly: t.Optional(PreviewCount),
			/* Present when an application, API, or proxy path requiring a passkey would refuse everyone (specs/142, 143). */
			appsRequiringPasskey: t.Optional(PreviewCount),
			apisRequiringPasskey: t.Optional(PreviewCount),
			pathsRequiringPasskey: t.Optional(PreviewCount)
		})
	)
});

/*
 * Moving a bucket, with everything it holds, to another administrator group (specs/075). The one
 * body in which a group is named: every other body leaves it out (lib/admin/groups/schema.ts), and this
 * route proves the caller's standing in both groups before honouring it.
 *
 * `confirm` is the second call, as for an address change: the preview counts what moves with the bucket,
 * and the move refuses until the caller has seen it.
 */
export const MoveBucketOwnerBody = t.Object({
	teamId: t.String({ minLength: 1 }),
	confirm: t.Optional(t.Boolean())
});

export const UpdateBucketBody = t.Object({
	name: t.Optional(
		t.String({ minLength: 1, maxLength: PROJECT_NAME_MAX_LENGTH })
	),
	/* `null` removes it, and the pages go back to showing the bucket's address. */
	displayName: t.Optional(t.Union([BucketDisplayName, t.Null()])),
	/*
	 * `slug` is deliberately absent, so a bucket's address is fixed once chosen.
	 *
	 * Not because changing it is unthinkable — an operator can mistype one — but because it is not an
	 * ordinary edit and this body is where ordinary edits live. Changing a slug changes the bucket's
	 * issuer identifier, so every client integrated with it stops validating tokens on the next
	 * request; for the administrators bucket it also moves the issuer the admin console authenticates
	 * against, locking operators out of the surface that could move it back.
	 *
	 * Admitting it here would grant that consequence the same weight as renaming a display name: one
	 * audit action for both, and on the agent-facing surface one `ordinary` classification covering
	 * both, so the two-call confirmation gate would never see it. Raising this whole operation to
	 * `high` instead would gate every flag and label change behind a confirmation, which is the wrong
	 * trade in the other direction.
	 *
	 * The right shape is a rename operation of its own — its own route, its own audit action, its own
	 * `high` classification — and that is a feature rather than a field. Until it exists, an address is
	 * chosen once.
	 */
	passwordLogin: t.Optional(t.Boolean()),
	registrationOpen: t.Optional(t.Boolean()),
	emailVerificationRequired: t.Optional(t.Boolean()),
	verificationMethod: t.Optional(VerificationMethod),
	/*
	 * Governs the password door only — a federated sign-in is never gated by it, because the upstream
	 * provider owns its own factor policy. Accepted while `passwordLogin` is off, where it is inert;
	 * the route says so rather than refusing.
	 */
	totpRequired: t.Optional(t.Boolean()),
	/*
	 * Whether people may turn on two-step verification themselves, on their own account page (specs/126). Absent
	 * means yes; it has effect only while password sign-in is open and mail can be sent, and it is refused on the
	 * administrators' project, whose people have no account pages.
	 */
	totpSelfService: t.Optional(t.Boolean()),
	/*
	 * Whether people may sign in with a passkey and add passkeys (specs/139, specs/144). Absent means off.
	 * Turning it on is refused while the instance is served at an IP address, which can never be a passkey's
	 * site. Turning it off deletes no passkey, and goes through the preview below when someone could then
	 * sign in only with one.
	 */
	passkeyLogin: t.Optional(t.Boolean()),
	/*
	 * Whether people are offered a passkey after a sign-in with a password (specs/141). Absent means on; it has no
	 * effect while `passkeyLogin` is off, and is refused on the administrators' project.
	 */
	passkeyOffer: t.Optional(t.Boolean()),
	/*
	 * Opt-in self-service passkey recovery via browser-bound email link (specs/145 Q1=A). Absent means off.
	 * Refused on the administrators' project (422) and while `passkeyLogin` is off (409).
	 */
	passkeyRecovery: t.Optional(t.Boolean()),
	/*
	 * Project-wide adoption campaign ("Ask everyone to create a passkey", specs/145 US4). Absent means off.
	 * Refused on the administrators' project (422) and while `passkeyLogin` is off (409).
	 */
	passkeyRequired: t.Optional(t.Boolean()),
	/*
	 * Opt-in passkey creation on `/account/security` for provider-only users (specs/145 US5). Absent means off.
	 * Refused on the administrators' project (422), while `passkeyLogin` is off (409), and while SCIM is configured (409).
	 */
	passkeyForFederated: t.Optional(t.Boolean()),
	/*
	 * Whether signing in to the console and authorizing administrative MCP agents requires a passkey (specs/144).
	 * Valid only on the administrators' project (422 elsewhere). Requires passkeys on and a passkey-authenticated
	 * super administrator holding a working passkey; goes through the preview below naming administrators without one.
	 */
	consolePasskeyRequired: t.Optional(t.Boolean()),
	/*
	 * Whether the project's people are emailed about a sign-in from a new network or browser, with a link that signs
	 * them out everywhere (specs/138). Absent means off, and on for the administrators' project.
	 */
	newSignInAlerts: t.Optional(t.Boolean()),
	/*
	 * What a password sign-in from an address on FoxTrust's attacker list meets (specs/125): `nothing`, `count` or
	 * `refuse`, and networks never checked against the list, each optionally until a date. Choosing `refuse` is a
	 * tightening and goes through the preview below; it is refused on the administrators' project.
	 */
	passwordGuessing: t.Optional(
		t.Object(
			{
				mode: t.Union([
					t.Literal('nothing'),
					t.Literal('count'),
					t.Literal('step_up'),
					t.Literal('refuse')
				]),
				exempt: t.Array(
					t.Object(
						{
							network: t.String({ minLength: 1, maxLength: 60 }),
							until: t.Optional(t.String({ format: 'date-time' }))
						},
						{ additionalProperties: false }
					),
					{ maxItems: 100 }
				)
			},
			{ additionalProperties: false }
		)
	),
	/* Transparent, fact-based Adaptive MFA policy (specs/155). Reuses `passwordGuessing.exempt`. */
	adaptiveMfa: t.Optional(
		t.Object(
			{
				mode: t.Union([
					t.Literal('off'),
					t.Literal('count'),
					t.Literal('step_up')
				]),
				fallback: t.Union([t.Literal('email_otp'), t.Literal('totp_enroll')]),
				signals: t.Object(
					{
						tor: t.Optional(t.Boolean()),
						vpn: t.Optional(t.Boolean()),
						hosting: t.Optional(t.Boolean()),
						countries: t.Optional(
							t.Object(
								{
									rule: t.Union([t.Literal('only'), t.Literal('not')]),
									codes: t.Array(t.String({ minLength: 2, maxLength: 2 }), {
										minItems: 1,
										maxItems: 250
									})
								},
								{ additionalProperties: false }
							)
						),
						newCountry: t.Optional(t.Boolean()),
						newDevice: t.Optional(t.Boolean())
					},
					{ additionalProperties: false }
				)
			},
			{ additionalProperties: false }
		)
	),
	/*
	 * Consent to the preview (specs/083). A change that tightens who can get in — passwords off, verification
	 * or an authenticator required, sign-up opened on a bucket served at the root — answers 409 with what it
	 * would do to whom, counted, and is applied only when repeated with `confirm` and those counts as
	 * `expect`, so a consent given before people arrived does not cover them. Every other change ignores both.
	 */
	confirm: t.Optional(t.Boolean()),
	expect: t.Optional(
		t.Object({
			withoutEnabledLink: t.Optional(PreviewCount),
			unverified: t.Optional(PreviewCount),
			passwordWithoutAuthenticator: t.Optional(PreviewCount),
			applications: t.Optional(PreviewCount),
			listedAttempts: t.Optional(PreviewCount),
			listedRightPassword: t.Optional(PreviewCount),
			passkeyOnly: t.Optional(PreviewCount),
			appsRequiringPasskey: t.Optional(PreviewCount),
			apisRequiringPasskey: t.Optional(PreviewCount),
			pathsRequiringPasskey: t.Optional(PreviewCount),
			withoutPasskey: t.Optional(PreviewCount),
			withoutWayIn: t.Optional(PreviewCount),
			adaptiveCounted: t.Optional(PreviewCount),
			passwordWithoutFactor: t.Optional(PreviewCount)
		})
	)
});

/*
 * What a bucket deletion may take with it, and how many the caller reviewed before deciding.
 *
 * `expect` is a count where an application blocker is a list of ids, and the asymmetry is the
 * point rather than an optimisation: a client is configuration an administrator named, an end-user
 * is a person, and nothing here asks an administrator to decide about people by name. A count also
 * survives a bucket holding thousands, where a list would not.
 *
 * What it accepts in exchange is stated rather than hidden: a count cannot tell "the same accounts"
 * from "one left and one arrived". The residue is a single account in a bucket the administrator has
 * already decided to destroy entirely.
 */
export const DeleteBucketQuery = t.Object({
	cascade: t.Optional(t.Literal('endusers')),
	expect: t.Optional(t.Numeric({ minimum: 0 }))
});

/* Issuing a proxy key takes nothing: the server draws the key (specs/124 research R5). */
export const IssueProxyKeyBody = t.Object({}, { additionalProperties: false });

/*
 * A project's figures and choice for FoxTrust's attacker list (specs/125 contracts/admin-api.md). `yourAddress` is the
 * requesting administrator's own address, for the console's "Your address now"; nothing here is an address from the
 * list or one the server saw.
 */
export const PasswordGuessingResponse = t.Object({
	mode: t.Union([
		t.Literal('nothing'),
		t.Literal('count'),
		t.Literal('step_up'),
		t.Literal('refuse')
	]),
	modeIsDefault: t.Boolean(),
	exempt: t.Array(
		t.Object({ network: t.String(), until: t.Optional(t.String()) })
	),
	list: t.Union([
		t.Literal('off'),
		t.Literal('not-yet'),
		t.Literal('current'),
		t.Literal('out-of-date'),
		t.Literal('unknown-format')
	]),
	days: t.Number(),
	counts: t.Object({
		listedAttempts: t.Number(),
		listedRightPassword: t.Number(),
		stepUp: t.Number(),
		refused: t.Number()
	}),
	refuseAvailable: t.Boolean(),
	yourAddress: t.Union([t.String(), t.Null()])
});
