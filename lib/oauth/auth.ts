/**
 * @module
 * @mergeModuleWith oauth
 */

import crypto from "node:crypto"
import jwt from "jsonwebtoken"
import * as z from "zod"
import * as r from "../util/result.ts"
import type {SealPurpose} from "./sealer.ts"
import {isSealed} from "./sealer.ts"
import {JwsHeaderSchema, JwtClaimsSchema} from "./shared.ts"

export class InvalidAuthTokenError extends Error {
  constructor(...args: ConstructorParameters<typeof Error>) {
    super(...args)
    this.name = "InvalidAuthTokenError"
  }
}

export class TokenClientMismatchError extends Error {
  constructor(...args: ConstructorParameters<typeof Error>) {
    super(...args)
    this.name = "TokenClientMismatchError"
  }
}

export const AuthTokenPayloadSchema = z.object({
  exp: z.number().optional(),
  nbf: z.number(),
  iat: z.number(),
  aud: z.string().optional(),
  tkn: z.string(),
})

// Tokens issued before the encryption was added are accepted only to be revoked.
const LegacyAuthTokenPayloadSchema = z.object({
  nbf: z.number(),
  iat: z.number(),
  hdr: JwsHeaderSchema,
  pld: JwtClaimsSchema,
  sgn: z.string(),
})

// The client ID is hashed because it can be up to a few kilobytes long, and the
// access token is sent in a header.
const SealedTokenSchema = z.object({
  tkn: z.string(),
  client_id_hash: z.string(),
})

type SealedToken = z.infer<typeof SealedTokenSchema>

export type AuthTokenPayload = z.infer<typeof AuthTokenPayloadSchema>

export type AuthTokensConfig = {
  algorithm: AuthTokensAlgorithm
  ttl: number
  secretKey: string
  audience: string
  sealer: AuthTokensSealer
}

export type AuthTokensSealer = {
  seal(purpose: SealPurpose, value: string): string
  open(purpose: SealPurpose, sealed: string): r.Result<string, Error>
}

export type AuthTokensAlgorithm = "HS256" | "HS384" | "HS512" | ""

export class AuthTokens {
  private algorithm: AuthTokensAlgorithm
  private ttl: number
  private secretKey: string
  private audience: string
  private sealer: AuthTokensSealer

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
    this.sealer = config.sealer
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

    const s = this.open("access", tp.data.tkn)
    if (s.err) {
      return s
    }

    return r.ok([s.v.tkn, tp.data])
  }

  /**
   * Tells whether the token looks like issued by this server, without verifying
   * it.
   */
  recognize(t: string): boolean {
    const p = jwt.decode(t)
    return AuthTokenPayloadSchema.safeParse(p).success || LegacyAuthTokenPayloadSchema.safeParse(p).success
  }

  /**
   * Returns the ONLYOFFICE Apps token to revoke. The access token may be
   * expired.
   */
  unwrap(t: string, clientId: string): r.Result<string, Error> {
    if (isSealed("refresh", t)) {
      return this.openFor("refresh", t, clientId)
    }

    const p = jwt.decode(t)

    const tp = AuthTokenPayloadSchema.safeParse(p)
    if (tp.success) {
      return this.openFor("access", tp.data.tkn, clientId)
    }

    const lp = LegacyAuthTokenPayloadSchema.safeParse(p)
    if (lp.success && p && typeof p === "object") {
      // Use objects directly from the payload to preserve field order.
      return r.ok(`${base64url(p.hdr)}.${base64url(p.pld)}.${p.sgn}`)
    }

    return r.error(new InvalidAuthTokenError("Invalid token"))
  }

  encodeRefresh(t: string, clientId: string): string {
    return this.seal("refresh", t, clientId)
  }

  /**
   * {@link https://www.rfc-editor.org/rfc/rfc6749#section-6 | RFC 6749 Reference}
   */
  decodeRefresh(t: string, clientId: string): r.Result<string, Error> {
    // Clients connected before the encryption was added hold refresh tokens of
    // ONLYOFFICE Apps. They get a sealed one in exchange.
    if (!isSealed("refresh", t)) {
      return r.ok(t)
    }

    return this.openFor("refresh", t, clientId)
  }

  private seal(purpose: SealPurpose, t: string, clientId: string): string {
    const s: SealedToken = {tkn: t, client_id_hash: hashClientId(clientId)}
    return this.sealer.seal(purpose, JSON.stringify(s))
  }

  private openFor(purpose: SealPurpose, t: string, clientId: string): r.Result<string, Error> {
    const s = this.open(purpose, t)
    if (s.err) {
      return s
    }

    if (s.v.client_id_hash !== hashClientId(clientId)) {
      return r.error(new TokenClientMismatchError("Client ID mismatch"))
    }

    return r.ok(s.v.tkn)
  }

  private open(purpose: SealPurpose, t: string): r.Result<SealedToken, Error> {
    const s = this.sealer.open(purpose, t)
    if (s.err) {
      return r.error(new InvalidAuthTokenError("Opening token", {cause: s.err}))
    }

    const j = r.safeSync(JSON.parse, s.v)
    if (j.err) {
      return r.error(new InvalidAuthTokenError("Parsing token", {cause: j.err}))
    }

    const p = SealedTokenSchema.safeParse(j.v)
    if (!p.success) {
      return r.error(new InvalidAuthTokenError("Parsing token", {cause: p.error}))
    }

    return r.ok(p.data)
  }

  encode(t: string, clientId: string): r.Result<[string, AuthTokenPayload], Error> {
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
      tkn: this.seal("access", t, clientId),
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

function hashClientId(clientId: string): string {
  return crypto.createHash("sha256").update(clientId).digest("base64url")
}

function base64url(v: unknown): string {
  return Buffer.from(JSON.stringify(v)).toString("base64url")
}
