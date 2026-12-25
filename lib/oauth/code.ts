/**
 * @module
 * @mergeModuleWith oauth
 */

import crypto from "node:crypto"
import * as z from "zod"
import * as r from "../util/result.ts"
import type {SealPurpose} from "./sealer.ts"
import {hashClientId} from "./shared.ts"

export class InvalidCodeError extends Error {
  constructor(...args: ConstructorParameters<typeof Error>) {
    super(...args)
    this.name = "InvalidCodeError"
  }
}

const ttl = 5 * 60 * 1000

const CodePayloadSchema = z.object({
  exp: z.number(),
  code: z.string(),
  code_verifier: z.string(),
  client_id_hash: z.string(),
  redirect_uri: z.string(),
  code_challenge: z.string().optional(),
})

export type Code = Omit<z.infer<typeof CodePayloadSchema>, "exp">

export type UpstreamCode = Pick<Code, "code" | "code_verifier">

export type CodeExchange = {
  clientId: string
  clientAuthenticated: boolean
  redirectUri: string | undefined
  codeVerifier: string | undefined
}

export type CodesSealer = {
  seal(purpose: SealPurpose, value: string): string
  open(purpose: SealPurpose, sealed: string): r.Result<string, Error>
}

/**
 * Authorization codes given to clients. The code of ONLYOFFICE Apps and its PKCE
 * verifier are sealed inside together with the request they were issued for. A
 * single use is enforced by ONLYOFFICE Apps, which accepts the inner code only
 * once.
 */
export class Codes {
  private sealer: CodesSealer

  constructor(sealer: CodesSealer) {
    this.sealer = sealer
  }

  encode(c: Code): string {
    return this.sealer.seal("code", JSON.stringify({...c, exp: Date.now() + ttl}))
  }

  /**
   * Returns the ONLYOFFICE Apps code and its PKCE verifier.
   */
  exchange(t: string, e: CodeExchange): r.Result<UpstreamCode, Error> {
    const s = this.sealer.open("code", t)
    if (s.err) {
      return r.error(new InvalidCodeError("Opening code", {cause: s.err}))
    }

    const j = r.safeSync(JSON.parse, s.v)
    if (j.err) {
      return r.error(new InvalidCodeError("Parsing code", {cause: j.err}))
    }

    const p = CodePayloadSchema.safeParse(j.v)
    if (!p.success) {
      return r.error(new InvalidCodeError("Parsing code", {cause: p.error}))
    }

    const c = p.data

    const u: UpstreamCode = {
      code: c.code,
      code_verifier: c.code_verifier,
    }

    if (c.exp <= Date.now()) {
      return r.error(new InvalidCodeError("Code expired"))
    }

    if (c.client_id_hash !== hashClientId(e.clientId)) {
      return r.error(new InvalidCodeError("Client ID mismatch"))
    }

    // OAuth 2.1 clients do not send the redirect URI here and rely on PKCE.
    if (e.redirectUri === undefined && !c.code_challenge) {
      return r.error(new InvalidCodeError("No redirect URI"))
    }

    if (e.redirectUri !== undefined && e.redirectUri !== c.redirect_uri) {
      return r.error(new InvalidCodeError("Redirect URI mismatch"))
    }

    if (c.code_challenge) {
      if (!e.codeVerifier) {
        return r.error(new InvalidCodeError("No code verifier"))
      }
      const h = crypto.createHash("sha256").update(e.codeVerifier).digest("base64url")
      if (h !== c.code_challenge) {
        return r.error(new InvalidCodeError("Code verifier mismatch"))
      }
      return r.ok(u)
    }

    // The challenge may have been removed from the authorization request:
    // https://www.rfc-editor.org/rfc/rfc9700#section-4.8.2
    if (e.codeVerifier) {
      return r.error(new InvalidCodeError("Code verifier without code challenge"))
    }

    if (!e.clientAuthenticated) {
      return r.error(new InvalidCodeError("PKCE is required for clients without a secret"))
    }

    return r.ok(u)
  }
}
