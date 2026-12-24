import { t } from 'elysia';

const CapabilityBoolMap = t.Record(t.String(), t.Boolean());

export const MigrationDecisionsBody = t.Object(
	{
		includeCategories: t.Optional(CapabilityBoolMap),
		missingClientSecretPolicy: t.Optional(
			t.Union([t.Literal('rotate'), t.Literal('skip')])
		),
		invalidUserPolicy: t.Optional(
			t.Union([t.Literal('fail'), t.Literal('skip')])
		),
		unsupportedPasswordPolicy: t.Optional(
			t.Union([t.Literal('fail'), t.Literal('import-without-password')])
		),
		passkeyMismatchPolicy: t.Optional(
			t.Union([t.Literal('block'), t.Literal('skip-mismatched')])
		),
		verificationKeyRetentionHours: t.Optional(
			t.Number({ multipleOf: 1, minimum: 1, maximum: 168 })
		),
		markPasswordlessForLazyMigration: t.Optional(t.Boolean()),
		acknowledgedSteps: t.Optional(t.Array(t.String({ minLength: 1 })))
	},
	{ additionalProperties: false }
);

export const CreateMigrationJobBody = t.Object(
	{
		bundle: t.Record(t.String(), t.Unknown()),
		usersNdjson: t.String({ maxLength: 10_485_760 }),
		decisions: t.Optional(MigrationDecisionsBody)
	},
	{ additionalProperties: false }
);

export const AcknowledgeStepsBody = t.Object(
	{
		acknowledgedSteps: t.Array(t.String({ minLength: 1, maxLength: 200 }), {
			maxItems: 200
		})
	},
	{ additionalProperties: false }
);

export const ApplyMigrationJobBody = t.Object(
	{
		confirmPlanHash: t.String({ minLength: 64, maxLength: 64 }),
		resume: t.Optional(t.Boolean())
	},
	{ additionalProperties: false }
);

export const MigrationJobListQuery = t.Object({
	limit: t.Optional(t.Number({ multipleOf: 1, minimum: 1, maximum: 100 }))
});

export const LazyMigrationTypeSchema = t.Union([
	t.Literal('cognito'),
	t.Literal('oidc_password'),
	t.Literal('webhook')
]);

export const ConfigureLazyPasswordBody = t.Object(
	{
		type: LazyMigrationTypeSchema,
		enabled: t.Optional(t.Boolean()),
		timeoutMs: t.Optional(
			t.Number({ multipleOf: 1, minimum: 1000, maximum: 15000 })
		),
		targetCutoverAt: t.Optional(
			t.Union([t.String({ minLength: 1, maxLength: 64 }), t.Null()])
		),
		connectorSecret: t.Optional(t.String({ minLength: 1, maxLength: 1024 })),
		cognito: t.Optional(
			t.Object(
				{
					region: t.String({ minLength: 1, maxLength: 64 }),
					userPoolId: t.String({ minLength: 1, maxLength: 128 }),
					clientId: t.String({ minLength: 1, maxLength: 128 })
				},
				{ additionalProperties: false }
			)
		),
		oidcPassword: t.Optional(
			t.Object(
				{
					tokenEndpoint: t.String({ minLength: 1, maxLength: 512 }),
					clientId: t.String({ minLength: 1, maxLength: 256 }),
					grantType: t.Optional(
						t.Union([
							t.Literal('password'),
							t.Literal('http://auth0.com/oauth/grant-type/password-realm')
						])
					),
					realm: t.Optional(t.String({ minLength: 1, maxLength: 256 })),
					audience: t.Optional(t.String({ minLength: 1, maxLength: 512 })),
					scope: t.Optional(t.String({ minLength: 1, maxLength: 512 }))
				},
				{ additionalProperties: false }
			)
		),
		webhook: t.Optional(
			t.Object(
				{
					url: t.String({ minLength: 1, maxLength: 512 })
				},
				{ additionalProperties: false }
			)
		)
	},
	{ additionalProperties: false }
);

export const ToggleLazyPasswordBody = t.Object(
	{
		enabled: t.Boolean()
	},
	{ additionalProperties: false }
);

export const FinalizeLazyPasswordBody = t.Object(
	{
		sendResetEmails: t.Optional(t.Boolean()),
		maxEmails: t.Optional(t.Number({ multipleOf: 1, minimum: 1, maximum: 500 }))
	},
	{ additionalProperties: false }
);
