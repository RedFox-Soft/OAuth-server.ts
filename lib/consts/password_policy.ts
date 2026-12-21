/*
 * Password length bounds shared by API schemas, interactive forms, and the admin console UI.
 * End users have an 8-character minimum; administrators have a 12-character minimum; every
 * password-setting and password-verifying surface caps input at 200 characters so oversized
 * strings never reach Argon2 hashing.
 */
export const END_USER_PASSWORD_MIN_LENGTH = 8;
export const ADMIN_PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 200;

export const END_USER_PASSWORD_TOO_SHORT = `Use at least ${END_USER_PASSWORD_MIN_LENGTH} characters.`;
