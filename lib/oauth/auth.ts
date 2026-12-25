/**
 * @module
 * @mergeModuleWith oauth
 */

import jwt from "jsonwebtoken"
import * as z from "zod"
import * as r from "../util/result.ts"
import {JwsHeaderSchema, JwtClaimsSchema} from "./shared.ts"

export class InvalidAuthTokenError extends Error {
  constructor(...args: ConstructorParameters<typeof Error>) {
    super(...args)
    this.name = "InvalidAuthTokenError"
  }
}

export const AuthTokenPayloadSchema = z.object({
  exp: z.number().optional(),
  nbf: z.number(),
  iat: z.number(),
  // Tokens issued before the audience was added must still be decoded, so that
  // they can be revoked and are rejected as OAuth tokens.
  aud: z.string().optional(),
  hdr: JwsHeaderSchema,
  pld: JwtClaimsSchema,
  sgn: z.string(),
})

export type AuthTokenPayload = z.infer<typeof AuthTokenPayloadSchema>

export type AuthTokensConfig = {
  algorithm: AuthTokensAlgorithm
  ttl: number
  secretKey: string
  audience: string
}

export type AuthTokensAlgorithm = "HS256" | "HS384" | "HS512" | ""

export class AuthTokens {
  private algorithm: AuthTokensAlgorithm
  private ttl: number
  private secretKey: string
  private audience: string

  constructor(config: AuthTokensConfig) {
    if (!config.algorithm || !config.secretKey) {
      this.algorithm = ""
      this.secretKey = ""
    } else {
      this.algorithm = config.algorithm
      this.secretKey = config.secretKey
    }

    this.ttl = config.ttl
    this.audience = config.audience
  }

  verify(t: string): r.Result<[string, AuthTokenPayload], Error> {
    let alg: jwt.Algorithm | undefined

    if (this.algorithm) {
      alg = this.algorithm
    } else {
      alg = "none"
    }

    const vo: jwt.VerifyOptions = {
      algorithms: [alg],
      audience: this.audience,
      complete: true,
    }

    const jw = r.safeSync(jwt.verify, t, this.secretKey, vo)
    if (jw.err) {
      return r.error(new InvalidAuthTokenError("Verifying token", {cause: jw.err}))
    }

    if (typeof jw.v === "string") {
      return r.error(new Error("Invalid options"))
    }

    if (typeof jw.v.payload === "string") {
      return r.error(new InvalidAuthTokenError("Invalid payload"))
    }

    const tp = AuthTokenPayloadSchema.safeParse(jw.v.payload)
    if (!tp.success) {
      return r.error(new InvalidAuthTokenError("Parsing payload", {cause: tp.error}))
    }

    // Use objects directly from the payload to preserve field order.
    const tt = `${base64url(jw.v.payload.hdr)}.${base64url(jw.v.payload.pld)}.${jw.v.payload.sgn}`

    return r.ok([tt, tp.data])
  }

  decode(t: string): r.Result<[string, AuthTokenPayload], Error> {
    const co: jwt.DecodeOptions = {
      complete: true,
    }

    const jw = jwt.decode(t, co)
    if (!jw) {
      return r.error(new InvalidAuthTokenError("Invalid token"))
    }

    if (typeof jw === "string") {
      return r.error(new Error("Invalid options"))
    }

    if (typeof jw.payload === "string") {
      return r.error(new InvalidAuthTokenError("Invalid payload"))
    }

    const tp = AuthTokenPayloadSchema.safeParse(jw.payload)
    if (!tp.success) {
      return r.error(new InvalidAuthTokenError("Parsing payload", {cause: tp.error}))
    }

    // Use objects directly from the payload to preserve field order.
    const tt = `${base64url(jw.payload.hdr)}.${base64url(jw.payload.pld)}.${jw.payload.sgn}`

    return r.ok([tt, tp.data])
  }

  encode(t: string): r.Result<[string, AuthTokenPayload], Error> {
    const co: jwt.DecodeOptions = {
      complete: true,
    }

    const jw = jwt.decode(t, co)
    if (!jw) {
      return r.error(new InvalidAuthTokenError("Invalid token"))
    }

    if (typeof jw === "string") {
      return r.error(new Error("Invalid options"))
    }

    if (typeof jw.payload === "string") {
      return r.error(new InvalidAuthTokenError("Invalid payload"))
    }

    const iat = Math.floor(Date.now() / 1000)

    let exp: number | undefined

    if (this.ttl) {
      exp = iat + this.ttl / 1000
    } else {
      exp = 0
    }

    if (jw.payload.exp && (!exp || jw.payload.exp < exp)) {
      exp = jw.payload.exp
    }

    if (exp && exp < iat) {
      exp = iat
    }

    let nbf = iat

    if (jw.payload.nbf && jw.payload.nbf > nbf) {
      nbf = jw.payload.nbf
    }

    if (exp && nbf > exp) {
      nbf = iat
    }

    const tp: AuthTokenPayload = {
      exp,
      nbf,
      iat,
      aud: this.audience,
      hdr: jw.header,
      pld: jw.payload,
      sgn: jw.signature,
    }

    if (!tp.exp) {
      delete tp.exp
    }

    let alg: jwt.Algorithm | undefined

    if (this.algorithm) {
      alg = this.algorithm
    } else {
      alg = "none"
    }

    const so: jwt.SignOptions = {
      algorithm: alg,
    }

    const tt = r.safeSync(jwt.sign, tp, this.secretKey, so)
    if (tt.err) {
      return r.error(new Error("Signing token", {cause: tt.err}))
    }

    return r.ok([tt.v, tp])
  }
}

function base64url(v: unknown): string {
  return Buffer.from(JSON.stringify(v)).toString("base64url")
}
