import { Type as t, type Static } from '@sinclair/typebox';
import epochTime from '../helpers/epoch_time.js';
import {
	BaseToken,
	BaseTokenPayload,
	SessionBoundPayload,
	type TokenInit
} from './base_token.js';

import consumable, { ConsumedPayload } from './mixins/consumable.js';
import constrained from './mixins/is_sender_constrained.js';
import { authPayloadModel } from './mixins/stores_auth.js';
import { ttl } from '../configs/liveTime.js';

export const RefreshTokenSchema = t.Object({
	...BaseTokenPayload.properties,
	...SessionBoundPayload.properties,
	...authPayloadModel.properties,
	iiat: t.Number(),
	gty: t.String(),
	rar: t.Optional(t.Array(t.Object({}, { additionalProperties: true }))),
	rotations: t.Optional(t.Number()),
	consumed: ConsumedPayload,
	'x5t#S256': t.Optional(t.String()),
	jkt: t.Optional(t.String())
});

export type RefreshTokenPayload = Static<typeof RefreshTokenSchema>;

export class RefreshToken extends consumable(
	constrained<RefreshTokenPayload>(BaseToken)
) {
	declare payload: Omit<RefreshTokenPayload, 'kind'> & { kind: string };
	static schema = RefreshTokenSchema;
	static isSessionBound = true;
	/* Transient handler hints read synchronously by ttl.RefreshToken without persisting to storage. */
	adminMcpExempt?: boolean;
	grantAbsoluteCap?: number;

	get expiration(): number {
		return (this.expiresIn ||= ttl.RefreshToken(this, this.client));
	}

	constructor(payload: TokenInit<RefreshTokenPayload>) {
		super(payload);
		if (!this.payload.iiat) {
			this.payload.iiat = this.payload.iat || epochTime();
		}
	}

	/*
	 * totalLifetime()
	 * number of seconds since the very first refresh token chain iat
	 */
	totalLifetime() {
		return epochTime() - this.payload.iiat;
	}
}
