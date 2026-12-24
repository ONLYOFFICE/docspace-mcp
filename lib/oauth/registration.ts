/**
 * @module
 * @mergeModuleWith oauth
 */

import * as z from "zod"
import * as r from "../util/result.ts"
import {checkRedirectUri, isLoopback} from "./resource.ts"
import type {SealPurpose} from "./sealer.ts"
import {isSealed} from "./sealer.ts"

export class InvalidClientIdError extends Error {
  constructor(...args: ConstructorParameters<typeof Error>) {
    super(...args)
    this.name = "InvalidClientIdError"
  }
}

// The client ID is repeated in URLs, also inside the state and the code, so it
// has to stay well below the usual URL limit of 8 KB.
const maxLength = 2000

const RegistrationSchema = z.object({
  redirect_uris: z.array(z.string()),
})

export type RegistrationsSealer = {
  seal(purpose: SealPurpose, value: string): string
  open(purpose: SealPurpose, sealed: string): r.Result<string, Error>
}

/**
 * Client IDs given to dynamically registered clients. The registered redirect
 * URIs are sealed inside, so the server does not have to store them.
 */
export class Registrations {
  private sealer: RegistrationsSealer

  constructor(sealer: RegistrationsSealer) {
    this.sealer = sealer
  }

  register(redirectUris: string[]): r.Result<string, Error> {
    for (const u of redirectUris) {
      const c = checkRedirectUri(u)
      if (c.err) {
        return r.error(new Error("Checking redirect URI", {cause: c.err}))
      }
    }

    const s = JSON.stringify({redirect_uris: redirectUris})
    if (Buffer.byteLength(s) > maxLength) {
      return r.error(new Error("Redirect URIs are too long"))
    }

    return r.ok(this.sealer.seal("client", s))
  }

  verify(clientId: string): r.Result<string[], Error> {
    const s = this.sealer.open("client", clientId)
    if (s.err) {
      return r.error(new InvalidClientIdError("Opening client ID", {cause: s.err}))
    }

    const j = r.safeSync(JSON.parse, s.v)
    if (j.err) {
      return r.error(new InvalidClientIdError("Parsing client ID", {cause: j.err}))
    }

    const p = RegistrationSchema.safeParse(j.v)
    if (!p.success) {
      return r.error(new InvalidClientIdError("Parsing client ID", {cause: p.error}))
    }

    return r.ok(p.data.redirect_uris)
  }
}

export function isRegistered(clientId: string): boolean {
  return isSealed("client", clientId)
}

/**
 * {@link https://www.rfc-editor.org/rfc/rfc9700#section-2.1 | RFC 9700 Reference}
 */
export function matchRedirectUri(requested: string, registered: string): boolean {
  if (requested === registered) {
    return true
  }

  const a = r.safeNew(URL, requested)
  const b = r.safeNew(URL, registered)
  if (a.err || b.err) {
    return false
  }

  // Native applications listen on a random port:
  // https://www.rfc-editor.org/rfc/rfc8252#section-7.3
  if (!isLoopback(a.v.hostname) || !isLoopback(b.v.hostname)) {
    return false
  }

  a.v.port = ""
  b.v.port = ""

  return a.v.href === b.v.href
}
