/**
 * @module
 * @mergeModuleWith oauth
 */

import jwt from "jsonwebtoken"
import * as z from "zod"
import * as r from "../util/result.ts"

export class InvalidStateTokenError extends Error {
  constructor(...args: ConstructorParameters<typeof Error>) {
    super(...args)
    this.name = "InvalidStateTokenError"
  }
}

export const StateTokenPayloadSchema = z.object({
  exp: z.number().optional(),
  nbf: z.number(),
  iat: z.number(),
  consent: z.string(),
  client_id_hash: z.string(),
  registered: z.boolean(),
  redirect_uri: z.string(),
  state: z.string().optional(),
  code_challenge: z.string().optional(),
})

export type State = {
  consent: string
  client_id_hash: string
  registered: boolean
  redirect_uri: string
  state?: string | undefined
  code_challenge?: string | undefined
}

export type StateTokenPayload = z.infer<typeof StateTokenPayloadSchema>

export type StateTokensConfig = {
  algorithm: StateTokensAlgorithm
  ttl: number
  secretKey: string
}

export type StateTokensAlgorithm = "HS256" | "HS384" | "HS512" | ""

export class StateTokens {
  private algorithm: StateTokensAlgorithm
  private ttl: number
  private secretKey: string

  constructor(config: StateTokensConfig) {
    if (!config.algorithm || !config.secretKey) {
      this.algorithm = ""
      this.secretKey = ""
    } else {
      this.algorithm = config.algorithm
      this.secretKey = config.secretKey
    }

    this.ttl = config.ttl
  }

  verify(t: string): r.Result<State, Error> {
    let alg: jwt.Algorithm | undefined

    if (this.algorithm) {
      alg = this.algorithm
    } else {
      alg = "none"
    }

    const vo: jwt.VerifyOptions = {
      algorithms: [alg],
      complete: true,
    }

    const jw = r.safeSync(jwt.verify, t, this.secretKey, vo)
    if (jw.err) {
      return r.error(new InvalidStateTokenError("Verifying token", {cause: jw.err}))
    }

    if (typeof jw.v === "string") {
      return r.error(new Error("Invalid options"))
    }

    if (typeof jw.v.payload === "string") {
      return r.error(new InvalidStateTokenError("Invalid payload"))
    }

    const tp = StateTokenPayloadSchema.safeParse(jw.v.payload)
    if (!tp.success) {
      return r.error(new InvalidStateTokenError("Parsing payload", {cause: tp.error}))
    }

    const st: State = {
      consent: tp.data.consent,
      client_id_hash: tp.data.client_id_hash,
      registered: tp.data.registered,
      redirect_uri: tp.data.redirect_uri,
    }

    if (tp.data.state) {
      st.state = tp.data.state
    }

    if (tp.data.code_challenge) {
      st.code_challenge = tp.data.code_challenge
    }

    return r.ok(st)
  }

  encode(s: State): r.Result<string, Error> {
    const iat = Math.floor(Date.now() / 1000)

    let exp: number | undefined

    if (this.ttl) {
      exp = iat + this.ttl / 1000
    } else {
      exp = 0
    }

    const tp: StateTokenPayload = {
      exp,
      nbf: iat,
      iat,
      consent: s.consent,
      client_id_hash: s.client_id_hash,
      registered: s.registered,
      redirect_uri: s.redirect_uri,
    }

    if (s.state) {
      tp.state = s.state
    }

    if (s.code_challenge) {
      tp.code_challenge = s.code_challenge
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

    return r.ok(tt.v)
  }
}
