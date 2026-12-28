import { t } from 'elysia';

/* Defined with Elysia's own TypeBox instance to avoid dual-TypeBox mismatch (wiki/concepts/typebox-dual-type-resolution.md). */
export const SecurityCountersSchema = t.Object(
	{
		signinFailures: t.Integer({ minimum: 0 }),
		clientAuthFailures: t.Integer({ minimum: 0 }),
		adminCredentialFailures: t.Integer({ minimum: 0 }),
		mailRequests: t.Integer({ minimum: 0 }),
		flood: t.Integer({ minimum: 0 }),
		probe: t.Integer({ minimum: 0 }),
		listedAttempts: t.Integer({ minimum: 0 }),
		listedRightPassword: t.Integer({ minimum: 0 }),
		listedRefused: t.Integer({ minimum: 0 }),
		networkTor: t.Integer({ minimum: 0 }),
		networkVpn: t.Integer({ minimum: 0 }),
		networkHosting: t.Integer({ minimum: 0 }),
		proxyFactsRefused: t.Integer({ minimum: 0 }),
		proxyFactsReauth: t.Integer({ minimum: 0 }),
		newSignInAlerts: t.Integer({ minimum: 0 }),
		notMeClicks: t.Integer({ minimum: 0 }),
		listedStepUp: t.Integer({ minimum: 0 }),
		adaptiveCounted: t.Integer({ minimum: 0 }),
		adaptiveChallenged: t.Integer({ minimum: 0 }),
		adaptivePassed: t.Integer({ minimum: 0 }),
		adaptiveFailed: t.Integer({ minimum: 0 }),
		adaptiveEmailOtpSent: t.Integer({ minimum: 0 }),
		adaptiveSignalAttackerList: t.Integer({ minimum: 0 }),
		adaptiveSignalTor: t.Integer({ minimum: 0 }),
		adaptiveSignalVpn: t.Integer({ minimum: 0 }),
		adaptiveSignalHosting: t.Integer({ minimum: 0 }),
		adaptiveSignalCountry: t.Integer({ minimum: 0 }),
		adaptiveSignalNewCountry: t.Integer({ minimum: 0 }),
		adaptiveSignalNewDevice: t.Integer({ minimum: 0 })
	},
	{ additionalProperties: false }
);

export const SecurityWindowSchema = t.Union([t.Literal(7), t.Literal(30)]);

export const SecurityQuerySchema = t.Object(
	{
		days: t.Optional(t.Union([t.Literal('7'), t.Literal('30')]))
	},
	{ additionalProperties: false }
);

export const SecurityDayPointSchema = t.Object(
	{
		day: t.String(),
		localAttacks: t.Integer({ minimum: 0 }),
		listedAttempts: t.Integer({ minimum: 0 }),
		listedStepUp: t.Integer({ minimum: 0 }),
		listedRefused: t.Integer({ minimum: 0 }),
		networkTor: t.Integer({ minimum: 0 }),
		networkVpn: t.Integer({ minimum: 0 }),
		networkHosting: t.Integer({ minimum: 0 }),
		proxyFactsRefused: t.Integer({ minimum: 0 }),
		proxyFactsReauth: t.Integer({ minimum: 0 }),
		newSignInAlerts: t.Integer({ minimum: 0 }),
		notMeClicks: t.Integer({ minimum: 0 }),
		adaptiveCounted: t.Integer({ minimum: 0 }),
		adaptiveChallenged: t.Integer({ minimum: 0 }),
		adaptivePassed: t.Integer({ minimum: 0 }),
		adaptiveFailed: t.Integer({ minimum: 0 })
	},
	{ additionalProperties: false }
);

export const ProjectSecurityRowSchema = t.Object(
	{
		projectId: t.String(),
		name: t.String(),
		reserved: t.Union([
			t.Literal('administrators'),
			t.Literal('default'),
			t.Null()
		]),
		passwordGuessingMode: t.Union([
			t.Literal('nothing'),
			t.Literal('count'),
			t.Literal('step_up'),
			t.Literal('refuse')
		]),
		adaptiveMfaMode: t.Union([
			t.Literal('off'),
			t.Literal('count'),
			t.Literal('step_up')
		]),
		totals: SecurityCountersSchema
	},
	{ additionalProperties: false }
);

export const SecurityNudgeSchema = t.Object(
	{
		id: t.String(),
		severity: t.Union([t.Literal('info'), t.Literal('warning')]),
		kind: t.Union([
			t.Literal('observation_with_hits'),
			t.Literal('adaptive_observation_with_hits'),
			t.Literal('layer_off'),
			t.Literal('layer_unhealthy'),
			t.Literal('caller_address_unconfigured')
		]),
		message: t.String(),
		projectId: t.Union([t.String(), t.Null()]),
		target: t.Union([
			t.Literal('project_sign_in'),
			t.Literal('settings_integrations'),
			t.Literal('settings_signin_abuse')
		]),
		count: t.Union([t.Integer({ minimum: 0 }), t.Null()])
	},
	{ additionalProperties: false }
);

export const FoxTrustLayerStatusSchema = t.Object(
	{
		attackReports: t.Object(
			{
				enabled: t.Boolean(),
				offBecause: t.Optional(
					t.Union([t.Literal('setting'), t.Literal('no-datastore')])
				),
				lastDeliveredAt: t.Union([t.String(), t.Null()])
			},
			{ additionalProperties: false }
		),
		attackerList: t.Object(
			{
				enabled: t.Boolean(),
				state: t.Union([
					t.Literal('off'),
					t.Literal('not-yet'),
					t.Literal('current'),
					t.Literal('out-of-date'),
					t.Literal('unknown-format')
				]),
				builtAt: t.Union([t.String(), t.Null()]),
				entries: t.Union([t.Integer({ minimum: 0 }), t.Null()]),
				projectsCounting: t.Integer({ minimum: 0 }),
				projectsSteppingUp: t.Integer({ minimum: 0 }),
				projectsRefusing: t.Integer({ minimum: 0 })
			},
			{ additionalProperties: false }
		),
		networkFacts: t.Object(
			{
				enabled: t.Boolean(),
				state: t.Union([
					t.Literal('off'),
					t.Literal('not-yet'),
					t.Literal('current'),
					t.Literal('stale')
				]),
				builtAt: t.Union([t.String(), t.Null()]),
				ageSeconds: t.Union([t.Integer({ minimum: 0 }), t.Null()]),
				ranges: t.Union([t.Integer({ minimum: 0 }), t.Null()])
			},
			{ additionalProperties: false }
		),
		addressLookup: t.Object(
			{
				enabled: t.Boolean(),
				state: t.Union([
					t.Literal('off'),
					t.Literal('key-unreadable'),
					t.Literal('on'),
					t.Literal('stopped'),
					t.Literal('reporting-off'),
					t.Literal('waiting')
				]),
				usedToday: t.Union([t.Integer({ minimum: 0 }), t.Null()]),
				limitToday: t.Union([t.Integer({ minimum: 0 }), t.Null()]),
				nextTryAfter: t.Union([t.String(), t.Null()])
			},
			{ additionalProperties: false }
		)
	},
	{ additionalProperties: false }
);

export const SecurityOverviewResponseSchema = t.Object(
	{
		days: SecurityWindowSchema,
		from: t.String(),
		to: t.String(),
		scope: t.Union([t.Literal('instance'), t.Literal('teams')]),
		totals: SecurityCountersSchema,
		instanceAttacks: t.Union([SecurityCountersSchema, t.Null()]),
		daily: t.Array(SecurityDayPointSchema),
		projects: t.Array(ProjectSecurityRowSchema),
		foxtrust: t.Union([FoxTrustLayerStatusSchema, t.Null()]),
		callerAddressSource: t.Union([t.String(), t.Null()]),
		nudges: t.Array(SecurityNudgeSchema)
	},
	{ additionalProperties: false }
);

export const ProjectSecurityResponseSchema = t.Object(
	{
		projectId: t.String(),
		name: t.String(),
		days: SecurityWindowSchema,
		from: t.String(),
		to: t.String(),
		passwordGuessingMode: t.Union([
			t.Literal('nothing'),
			t.Literal('count'),
			t.Literal('step_up'),
			t.Literal('refuse')
		]),
		adaptiveMfaMode: t.Union([
			t.Literal('off'),
			t.Literal('count'),
			t.Literal('step_up')
		]),
		refuseAvailable: t.Boolean(),
		totals: SecurityCountersSchema,
		daily: t.Array(SecurityDayPointSchema),
		nudges: t.Array(SecurityNudgeSchema)
	},
	{ additionalProperties: false }
);
