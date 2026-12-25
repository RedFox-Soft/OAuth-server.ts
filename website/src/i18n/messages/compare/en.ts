import { rich } from '../../types.ts';

/*
 * The comparison index. The card text (title, description, bottom line) is not here: in English it
 * comes from each comparison's frontmatter, and in another language from messages/compareCards/.
 */
export default {
	title: 'Auth0, Keycloak & Ory Hydra Alternatives',
	description:
		'How FoxAuth compares with Keycloak, Auth0, Zitadel, authentik and Ory Hydra on hosting, protocols, administration and licensing, dated and sourced.',
	eyebrow: 'Compare',
	heading:
		'Compare FoxAuth with Auth0, Keycloak, Ory Hydra, Zitadel and authentik.',
	lead: 'Each comparison lists the pages we read and the date we read them. Where a product\'s documentation did not answer a question, the row says "not documented". We do not guess.',
	shortVersion: {
		eyebrow: 'The short version',
		heading:
			'Three questions decide which server fits, and none of them is a feature count.',
		questions: [
			{
				question: 'Where does the data live?',
				answer:
					'In our experience this question settles most decisions. A managed service holds your users on its infrastructure and bills you for them; self-hosted FoxAuth holds them in a database you run and bills you for nothing. FoxAuth Cloud holds them on our infrastructure, and its free plan bills nothing. If a regulator, a contract or a procurement review requires identity data to stay in your own estate, the decision is already made and the rest of this page is detail.'
			},
			{
				question: 'What does the bill grow with?',
				answer:
					'Hosted identity is priced per monthly active user, which is cheap while you are small and is the reason most teams start looking for an alternative. Self-hosting moves that cost to infrastructure and to the engineering time that keeps a server healthy. At scale the self-hosting bill is usually smaller, but it is still a bill.'
			},
			{
				question: 'What does your team already run?',
				answer:
					'A team fluent in the JVM with a relational database probably has a shorter path to Keycloak than to anything else, whatever the protocol tables say. For a team writing TypeScript, Keycloak is the longer path. Operational familiarity outweighs a feature comparison more often than comparison tables suggest.'
			}
		],
		candour: rich(
			'Where FoxAuth is behind, the pages say so plainly: it has no SAML support and none planned; its first stable release, ',
			{ code: '1.0.0' },
			', came only in October 2026; and it lacks the production hardening that years of deployment bring. Where it is ahead, the rows say that too: the banking-grade profiles (DPoP, PAR, CIBA, mTLS, RAR and JARM) without a plan tier, and an AI agent administering the instance through the same audited path a human uses.'
		)
	},
	lastChecked: {
		before: 'Last checked ',
		after: (sources: number) => ` · ${sources} sources`
	},
	migration: {
		eyebrow: 'Migration',
		indexHeading: 'Already running another auth server?',
		indexBody:
			'Built-in read-only extractors cover Keycloak, Auth0, AWS Cognito, Clerk, Firebase Auth, CSV, and FoxAuth projects with dry-run planning, temporary verify_only JWKS keys, multi-format or lazy password migration, and GO/NO-GO checks. Moving from another system? We build custom extractors and assist with migrations on request.',
		keycloak: {
			heading: 'Migrating from Keycloak',
			body: 'FoxAuth ships a read-only Keycloak realm extractor for kc.sh exports. It imports clients, groups, users, Argon2id/bcrypt/PBKDF2 password hashes (transparently rehashed to native Argon2id on first sign-in), and public verify_only JWKS keys for zero-downtime cutover, with dry-run review and GO/NO-GO checks. Need help adapting a custom realm or SPI setup? Ask us for an assisted migration.'
		},
		auth0: {
			heading: 'Migrating from Auth0',
			body: 'FoxAuth ships a read-only Auth0 Management API extractor covering applications, APIs, roles, users, and public JWKS keys. Password hashes can come from a separate Auth0 export file or move seamlessly with pre-seeded lazy password migration via Auth0 password-realm on first sign-in. Need help with a complex tenant or custom rules? Reach out.'
		},
		generic: (competitor: string) => ({
			heading: `Migrating from ${competitor}`,
			body: `FoxAuth uses an open v1 migration package (bundle.json and streaming users.ndjson) and ships a flexible CSV user importer today. Need a dedicated read-only extractor for ${competitor} or another identity system? We build custom extractors and assist with migrations on request.`
		}),
		guideButton: 'Migration guide',
		requestButton: 'Request a migration'
	},
	page: {
		eyebrow: 'Compare',
		dueForReview: 'Due for review.',
		staleBefore: ' Last checked ',
		staleMiddle: (days: number) => `, ${days} days ago. `,
		staleAfter: (competitor: string) =>
			`Claims about ${competitor} may have gone out of date since. `,
		freshBefore: 'Last checked ',
		freshAfter: ' against the linked sources. ',
		changesNotice: (competitor: string) =>
			`${competitor} changes. Where its documentation did not say, this page says so instead of guessing. Found something out of date? Tell us at `,
		shortAnswerEyebrow: 'The short answer',
		chooseCompetitor: (competitor: string) => `Choose ${competitor} if…`,
		chooseFoxAuth: 'Choose FoxAuth if…',
		sideBySideEyebrow: 'Side by side',
		sideBySideHeading: 'Every row has a verdict and the reason for it',
		faqEyebrow: 'Questions',
		faqHeading: 'What people ask before they switch',
		sourcesEyebrow: 'Sources',
		sourcesHeading: 'What we read',
		tryIt: 'Try it yourself',
		allFeatures: 'All features'
	},
	table: {
		legendAria: 'Legend',
		status: {
			yes: 'Built in',
			flag: 'Behind a flag, preview or add-on',
			no: 'Not available',
			unknown: 'Not documented',
			na: 'Not applicable'
		},
		verdictEven: 'Even',
		verdictDifferent: 'Different goals',
		rowVerdicts: 'Row verdicts:',
		summaryEven: 'even',
		summaryDifferent: 'different goals',
		summaryNote:
			'A count is not a recommendation: weigh the rows that matter to you.',
		colDimension: 'Dimension',
		colVerdict: 'Verdict',
		whatTheirDocsSay: 'What their docs say'
	}
};
