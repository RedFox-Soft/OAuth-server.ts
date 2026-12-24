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
