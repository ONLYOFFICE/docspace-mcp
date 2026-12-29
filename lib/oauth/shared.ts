/**
 * @module
 * @mergeModuleWith oauth
 */

import crypto from "node:crypto"
import * as z from "zod"

export function sha256(v: string): string {
  return crypto.createHash("sha256").update(v).digest("base64url")
}

/**
 * {@link https://www.rfc-editor.org/rfc/rfc5869 | RFC 5869 Reference}
 */
export function deriveSecretKey(secret: string, info: string): string {
  const k = crypto.hkdfSync("sha256", secret, "", info, 32)
  return Buffer.from(k).toString("base64url")
}

/**
 * {@link https://www.rfc-editor.org/rfc/rfc7515#section-4.1 | RFC 7515 Reference}
 */
export const JwsHeaderSchema = z.looseObject({
  "alg": z.string(),
  "jku": z.string().optional(),
  "jwk": z.string().optional(),
  "kid": z.string().optional(),
  "x5u": z.union([z.string(), z.array(z.string())]).optional(),
  "x5c": z.union([z.string(), z.array(z.string())]).optional(),
  "x5t": z.string().optional(),
  "x5t#S256": z.string().optional(),
  "typ": z.string().optional(),
  "cty": z.string().optional(),
  "crit": z.union([z.string(), z.array(z.string())]).optional(),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc7519#section-4 | RFC 7519 Reference}
 */
export const JwtClaimsSchema = z.looseObject({
  iss: z.string().optional(),
  sub: z.string().optional(),
  aud: z.union([z.string(), z.array(z.string())]).optional(),
  exp: z.number().optional(),
  nbf: z.number().optional(),
  iat: z.number().optional(),
  jti: z.string().optional(),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1 | RFC 6749 Reference}
 */
export const ClientPasswordSchema = z.object({
  client_id: z.string(),
  client_secret: z.string(),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1 | RFC 6749 Reference}
 */
export const ClientCredentialsSchema = z.object({
  client_id: z.string(),
  client_secret: z.string().optional(),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1 | RFC 6749 Reference}
 */
export const PartialClientCredentialsSchema = z.object({
  client_id: z.string().optional(),
  client_secret: z.string().optional(),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc8707#section-2 | RFC 8707 Reference}
 */
export const ResourceSchema = z.union([z.string(), z.array(z.string())])

/**
 * {@link https://www.rfc-editor.org/rfc/rfc7636#section-4.2 | RFC 7636 Reference}
 */
export const CodeChallengeSchema = z.string().regex(/^[\w-]{43}$/, "Must be 43 base64url characters without padding")

/**
 * {@link https://www.rfc-editor.org/rfc/rfc7636#section-4.1 | RFC 7636 Reference}
 */
export const CodeVerifierSchema = z.string().regex(/^[\w.~-]{43,128}$/)

/**
 * {@link https://www.rfc-editor.org/rfc/rfc6749#section-3.1 | RFC 6749 Reference}
 */
function omittable<T extends z.ZodType>(s: T) {
  return z.union([z.literal("").transform(() => undefined), s]).optional()
}

/**
 * {@link https://www.rfc-editor.org/rfc/rfc6749#section-4.1.1 | RFC 6749 Reference}
 */
export const AuthorizeRequestSchema = z.object({
  response_type: z.literal("code"),
  client_id: z.string(),
  redirect_uri: z.string().optional(),
  scope: z.string().optional(),
  state: z.string().optional(),
  resource: ResourceSchema.optional(),
  code_challenge: omittable(CodeChallengeSchema),
  code_challenge_method: z.string().optional(),
})

/**
 * The part of {@link AuthorizeRequestSchema} needed to return errors to the client.
 */
export const AuthorizeTargetSchema = AuthorizeRequestSchema.pick({
  client_id: true,
  redirect_uri: true,
  state: true,
})

export const ConsentRequestSchema = z.object({
  client_id: z.string(),
  redirect_uri: z.string(),
  state: z.string().optional(),
  code_challenge: omittable(CodeChallengeSchema),
  csrf: z.string(),
  decision: z.enum(["allow", "deny"]),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc7662#section-2.1 | RFC 7662 Reference}
 */
export const IntrospectRequestSchema = z.object({
  token: z.string(),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc7009#section-2.1 | RFC 7009 Reference}
 */
export const RevokeRequestSchema = z.object({
  token: z.string(),
  token_type_hint: z.union([z.literal("access_token"), z.literal("refresh_token")]).optional().catch(undefined),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc6749#section-4.1.3 | RFC 6749 Reference}
 */
export const AccessTokenRequestSchema = z.object({
  grant_type: z.literal("authorization_code"),
  code: z.string(),
  redirect_uri: omittable(z.string()),
  code_verifier: omittable(CodeVerifierSchema),
  resource: ResourceSchema.optional(),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc6749#section-6 | RFC 6749 Reference}
 */
export const RefreshTokenRequestSchema = z.object({
  grant_type: z.literal("refresh_token"),
  refresh_token: z.string(),
  scope: z.string().optional(),
  resource: ResourceSchema.optional(),
})

export const TokenRequestSchema = z.union([
  AccessTokenRequestSchema,
  RefreshTokenRequestSchema,
])

/**
 * {@link https://www.rfc-editor.org/rfc/rfc6749#section-5.2 | RFC 6749 Reference}
 */
export const ErrorResponseSchema = z.object({
  error: z.string(),
  error_description: z.string().optional(),
  error_uri: z.string().optional(),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc8414#section-3.2 | RFC 8414 Reference}
 */
export const ServerMetadataResponseSchema = z.object({
  issuer: z.string(),
  authorization_endpoint: z.string().optional(),
  token_endpoint: z.string().optional(),
  registration_endpoint: z.string().optional(),
  response_types_supported: z.array(z.string()),
  grant_types_supported: z.array(z.string()).optional(),
  token_endpoint_auth_methods_supported: z.array(z.string()).optional(),
  revocation_endpoint: z.string().optional(),
  revocation_endpoint_auth_methods_supported: z.array(z.string()).optional(),
  introspection_endpoint: z.string().optional(),
  introspection_endpoint_auth_methods_supported: z.array(z.string()).optional(),
  code_challenge_methods_supported: z.array(z.string()).optional(),
  authorization_response_iss_parameter_supported: z.boolean().optional(),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc9728#name-protected-resource-metadata-r | RFC 9728 Reference}
 */
export const ResourceMetadataResponseSchema = z.object({
  resource: z.string(),
  authorization_servers: z.array(z.string()).optional(),
  bearer_methods_supported: z.array(z.string()).optional(),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2 | RFC 6749 Reference}
 */
export const AuthorizeResponseSchema = z.object({
  code: z.string(),
  state: z.string().optional(),
  iss: z.string().optional(),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1 | RFC 6749 Reference}
 */
export const AuthorizeErrorResponseSchema = z.object({
  error: z.string(),
  state: z.string().optional(),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc7662#section-2.2 | RFC 7662 Reference}
 */
export const IntrospectResponseSchema = z.object({
  active: z.boolean(),
  scope: z.string().optional(),
  client_id: z.string().optional(),
  username: z.string().optional(),
  token_type: z.string().optional(),
  exp: z.number().optional(),
  iat: z.number().optional(),
  nbf: z.number().optional(),
  sub: z.string().optional(),
  aud: z.union([z.string(), z.array(z.string())]).optional(),
  iss: z.string().optional(),
  jti: z.string().optional(),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc7591#section-2 | RFC 7591 Reference}
 */
export const RegisterRequestSchema = z.looseObject({
  redirect_uris: z.array(z.string()).min(1),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc7591#section-3.2.1 | RFC 7591 Reference}
 */
export const RegisterResponseSchema = z.looseObject({
  client_id: z.string(),
})

/**
 * {@link https://www.rfc-editor.org/rfc/rfc6749#section-5.1 | RFC 6749 Reference}
 */
export const TokenResponseSchema = z.object({
  access_token: z.string(),
  token_type: z.string(),
  expires_in: z.number().optional(),
  refresh_token: z.string().optional(),
  scope: z.string().optional(),
})

export type ClientPassword = z.infer<typeof ClientPasswordSchema>

export type AuthorizeRequest = z.infer<typeof AuthorizeRequestSchema>

export type IntrospectRequest = z.infer<typeof IntrospectRequestSchema>

export type RevokeRequest = z.infer<typeof RevokeRequestSchema>

export type TokenRequest = z.infer<typeof TokenRequestSchema>

export type ErrorResponse = z.infer<typeof ErrorResponseSchema>

export type ServerMetadataResponse = z.infer<typeof ServerMetadataResponseSchema>

export type ResourceMetadataResponse = z.infer<typeof ResourceMetadataResponseSchema>

export type AuthorizeResponse = z.infer<typeof AuthorizeResponseSchema>

export type IntrospectResponse = z.infer<typeof IntrospectResponseSchema>

export type RegisterResponse = z.infer<typeof RegisterResponseSchema>

export type TokenResponse = z.infer<typeof TokenResponseSchema>
