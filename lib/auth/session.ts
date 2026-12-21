/**
 * @module
 * @mergeModuleWith auth
 */

import crypto from "node:crypto"
import type express from "express"
import {oauthKey} from "../oauth.ts"
import * as r from "../util/result.ts"
import {authKey} from "./auth.ts"

/**
 * Binds a session to the user who created it and holds the OAuth token the
 * session uses, which the user replaces over the lifetime of the session.
 */
export class SessionOwner {
  private id: string
  private token = ""

  constructor(req: express.Request) {
    this.id = identify(req)
    this.update(req)
  }

  accept(req: express.Request): boolean {
    if (identify(req) !== this.id) {
      return false
    }

    this.update(req)

    return true
  }

  oauthToken(): string {
    return this.token
  }

  private update(req: express.Request): void {
    const o = req[oauthKey]
    if (o) {
      this.token = o.token
    }
  }
}

function identify(req: express.Request): string {
  const o = req[oauthKey]
  if (o) {
    // Without a subject there is no way to tell users apart, so only the same
    // token is accepted.
    if (!o.sub) {
      return hash(["oauth-token", o.aud, o.token])
    }
    return hash(["oauth-subject", o.aud, o.sub])
  }

  const a = req[authKey]
  if (a) {
    // The internal transport takes the base URL from the Referer header, whose
    // path may differ between requests of the same user.
    const u = r.safeNew(URL, a.baseUrl)
    const b = u.err ? a.baseUrl : u.v.origin
    return hash(["credentials", b, a.auth, a.apiKey, a.pat, a.username, a.password])
  }

  return hash(["anonymous"])
}

function hash(v: string[]): string {
  return crypto.createHash("sha256").update(JSON.stringify(v)).digest("hex")
}
