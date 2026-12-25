/**
 * @module
 * @mergeModuleWith oauth
 */

import crypto from "node:crypto"
import * as r from "../util/result.ts"
import {deriveSecretKey} from "./shared.ts"

export class InvalidSealError extends Error {
  constructor(...args: ConstructorParameters<typeof Error>) {
    super(...args)
    this.name = "InvalidSealError"
  }
}

export type SealPurpose = "access" | "refresh" | "code" | "client"

export type SealerConfig = {
  secretKey: string
  audience: string
}

const algorithm = "aes-256-gcm"
const ivLength = 12
const tagLength = 16

export class Sealer {
  private key: Buffer
  private audience: string

  constructor(config: SealerConfig) {
    if (!config.secretKey) {
      throw new Error("No secret key")
    }

    const k = deriveSecretKey(config.secretKey, "docspace-mcp oauth token encryption")

    this.key = Buffer.from(k, "base64url")
    this.audience = config.audience
  }

  seal(purpose: SealPurpose, value: string): string {
    const iv = crypto.randomBytes(ivLength)
    const c = crypto.createCipheriv(algorithm, this.key, iv, {authTagLength: tagLength})
    c.setAAD(this.additionalData(purpose))
    const b = Buffer.concat([iv, c.update(value, "utf8"), c.final(), c.getAuthTag()])
    return `${prefix(purpose)}${b.toString("base64url")}`
  }

  open(purpose: SealPurpose, sealed: string): r.Result<string, Error> {
    if (!isSealed(purpose, sealed)) {
      return r.error(new InvalidSealError("Invalid prefix"))
    }

    const b = Buffer.from(sealed.slice(prefix(purpose).length), "base64url")
    if (b.length < ivLength + tagLength) {
      return r.error(new InvalidSealError("Invalid length"))
    }

    const d = crypto.createDecipheriv(algorithm, this.key, b.subarray(0, ivLength), {authTagLength: tagLength})
    d.setAAD(this.additionalData(purpose))
    d.setAuthTag(b.subarray(-tagLength))

    const v = r.safeSync(() => Buffer.concat([d.update(b.subarray(ivLength, -tagLength)), d.final()]).toString("utf8"))
    if (v.err) {
      return r.error(new InvalidSealError("Decrypting", {cause: v.err}))
    }

    return r.ok(v.v)
  }

  private additionalData(purpose: SealPurpose): Buffer {
    return Buffer.from(JSON.stringify([purpose, this.audience]))
  }
}

export function isSealed(purpose: SealPurpose, v: string): boolean {
  return v.startsWith(prefix(purpose))
}

function prefix(purpose: SealPurpose): string {
  return `mcp-${purpose}.`
}
