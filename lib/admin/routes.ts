import { Elysia } from 'elysia';

import { AdminError, adminErrorBody, resolveAdmin } from './auth/rbac.js';
import { adminCsrfGuard } from './auth/csrf.js';
import { getFirstError } from '../shared/first_validation_error.js';
import { adminSetup } from './auth/setup.js';
import { adminLogin } from './auth/login.js';
import { meRoutes } from './me.js';
import { mePasskeyRoutes } from './me_passkeys.js';
import { groupRoutes } from './groups/routes.js';
import { invitationAcceptRoutes } from './groups/accept.js';
import { scopeRoutes } from './scope/routes.js';
import { clientRoutes } from './clients/routes.js';
import { resourceRoutes } from './resources/routes.js';
import { mcpClientRoutes } from './mcp-clients/routes.js';
import { adminUserRoutes } from './users/routes.js';
import { bucketRoutes } from './buckets/routes.js';
import { scheduledBucketGuard } from './buckets/scheduled_guard.js';
import { federationAdminRoutes } from './federation/routes.js';
import { connectedServiceAdminRoutes } from './connected-services/routes.js';
import { endUserRoutes } from './users-end/routes.js';
import { outsideServerRoutes } from './outside-servers/routes.js';
import { behindProxyRoutes } from './behind-proxy/routes.js';
import { proxyKeyRoutes } from './buckets/proxy_keys.js';
import { passwordGuessingRoutes } from './buckets/password_guessing.js';
import { administratorApplicationRoutes } from './administrator-applications/routes.js';
import { provisioningRoutes } from './provisioning/routes.js';
import { provisioningHoldRoutes } from './provisioning/holds.js';
import { bucketGroupRoutes } from './bucket-groups/routes.js';
import { settingsRoutes } from './settings/routes.js';
import { smtpSettingsRoutes } from './settings/smtp/routes.js';
import { planRoutes } from './plans/routes.js';
import { sentrySettingsRoutes } from './settings/sentry/routes.js';
import { telemetrySettingsRoutes } from './settings/telemetry/routes.js';
import { attackReportsSettingsRoutes } from './settings/attack_reports/routes.js';
import { attackerListSettingsRoutes } from './settings/attacker_list/routes.js';
import { networkFactsSettingsRoutes } from './settings/network_facts/routes.js';
import { addressLookupSettingsRoutes } from './settings/address_lookup/routes.js';
import { networkFactsRoutes } from './network_facts/routes.js';
import { clientAddressSettingsRoutes } from './settings/client_address/routes.js';
import { jwksRoutes } from './jwks/routes.js';
import { bucketKeyRoutes } from './bucket_keys/routes.js';
import { auditRoutes } from './audit/routes.js';
import { errorRoutes } from './errors/routes.js';
import { activityRoutes } from './activity/routes.js';
import { keyringRoutes } from './keyring/routes.js';
import { migrationAdminRoutes } from './migrations/routes.js';
import { securityRoutes } from './security/routes.js';

/*
 * A request body, query or path the schema refused, said in words and named by field.
 *
 * Built from the first violation rather than Elysia's own validation error, whose message serialises the
 * whole submission under `found` — passwords included, for create-admin, setup and create-user — and sent
 * it back in every environment. TypeBox's wording names the rule and never the value; Elysia's summary is
 * not used, because for a value of the wrong type it ends with the value.
 */
function validationRefusal(error: unknown): {
	error: 'invalid_request';
	message: string;
	field?: string;
} {
	const first = getFirstError(error);
	if (!first) {
		return {
			error: 'invalid_request',
			message: 'the request does not have the shape this operation accepts'
		};
	}
	const field = first.path.replace(/^\//, '');
	const rule =
		typeof first.schemaError === 'string' && first.schemaError
			? first.schemaError
			: first.message;
	return {
		error: 'invalid_request',
		message: field ? `${field}: ${rule}` : rule,
		...(field ? { field } : {})
	};
}

/*
 * Every route of the administrative control plane except the console's own HTML shell.
 *
 * Split out of `index.ts` so there is exactly one definition of "the admin API", mounted by two
 * consumers: `adminApp` adds the shell on top, and `lib/mcp/dispatch.ts` re-dispatches agent tool
 * calls into it. That single source is what makes the MCP surface's parity guard meaningful — the
 * drift check compares the tool catalogue against *this* route set, so a route added here is either
 * published to agents, named as a deliberate exclusion, or a test failure.
 *
 * The MCP layer must not mount `adminApp` instead: `renderAdminShell` pulls React and antd's CSS-in-JS,
 * measured at ~86s to import against ~350ms for these plugins.
 */
export const adminApiRoutes = new Elysia({ name: 'admin-api' })
	.onError(({ code, error, set }) => {
		if (error instanceof AdminError) {
			set.status = error.status;
			return adminErrorBody(error);
		}
		/*
		 * Keeps admin responses in the admin `{ error, message }` shape instead of letting
		 * request-validation errors fall through to the global OAuth (RFC 6749) error handler used by the
		 * protocol routes.
		 *
		 * The route groups each own the AdminError arm above, but none owns this one — so a composition
		 * of them without this instance answers a validation failure in Elysia's own shape. Measured by
		 * `test/mcp/dispatch_contract.spec.ts`, which is why the arm lives here rather than only on
		 * `adminApp`: both consumers need it.
		 */
		if (code === 'VALIDATION') {
			set.status = 422;
			return validationRefusal(error);
		}
	})
	.use(adminCsrfGuard)
	.use(adminSetup)
	.use(adminLogin)
	.use(resolveAdmin)
	/* Before every route group that writes into a bucket, which is what its hook reaches. */
	.use(scheduledBucketGuard)
	.use(meRoutes)
	.use(groupRoutes)
	.use(invitationAcceptRoutes)
	.use(scopeRoutes)
	.use(clientRoutes)
	.use(resourceRoutes)
	.use(mcpClientRoutes)
	.use(adminUserRoutes)
	.use(bucketRoutes)
	.use(federationAdminRoutes)
	.use(endUserRoutes)
	.use(provisioningRoutes)
	.use(provisioningHoldRoutes)
	.use(outsideServerRoutes)
	.use(bucketGroupRoutes)
	.use(settingsRoutes)
	.use(smtpSettingsRoutes)
	.use(planRoutes)
	.use(sentrySettingsRoutes)
	.use(jwksRoutes)
	.use(bucketKeyRoutes)
	.use(auditRoutes)
	.use(errorRoutes)
	.use(activityRoutes);

/*
 * Applications in the administrators' project (specs/109), as a statement of its own for the reason lib/index.ts
 * mounts SCIM that way: the chain above is at TypeScript's instantiation limit (TS2589 once this was added), and
 * `.use` mutates the instance, so the routes register as a chained mount would while the inferred type does not
 * grow. Nothing reads these routes off the type; the console and the agent reach them over HTTP or dispatch.
 */
adminApiRoutes.use(administratorApplicationRoutes);
// The usage reporting card (specs/113), mounted as a statement of its own for the same reason.
adminApiRoutes.use(telemetrySettingsRoutes);
// The attack reporting card (specs/114), for the same reason.
adminApiRoutes.use(attackReportsSettingsRoutes);
adminApiRoutes.use(attackerListSettingsRoutes);
adminApiRoutes.use(networkFactsSettingsRoutes);
adminApiRoutes.use(addressLookupSettingsRoutes);
adminApiRoutes.use(networkFactsRoutes);
// The caller address check (specs/115), for the same reason.
adminApiRoutes.use(clientAddressSettingsRoutes);
// Encryption at rest (specs/116), for the same reason.
adminApiRoutes.use(keyringRoutes);
// Connected services (specs/117), for the same reason.
adminApiRoutes.use(connectedServiceAdminRoutes);
// Apps behind a proxy (specs/122), for the same reason.
adminApiRoutes.use(behindProxyRoutes);
// A project's proxy keys (specs/124), for the same reason.
adminApiRoutes.use(proxyKeyRoutes);
adminApiRoutes.use(passwordGuessingRoutes);
// Personal passkeys for console administrators (specs/144), for the same reason.
adminApiRoutes.use(mePasskeyRoutes);
// Persistent migration jobs & console wizard API (specs/152), for the same reason.
adminApiRoutes.use(migrationAdminRoutes);
// FoxTrust defaults & Security Threat Dashboard reads (specs/154), for the same reason.
adminApiRoutes.use(securityRoutes);
