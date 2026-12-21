/**
 * @module
 * @mergeModuleWith mcp
 */

import type express from "express"
import * as utilMcp from "../util/mcp.ts"
import * as result from "../util/result.ts"

export type Session = {
  id: string
  owner: SessionOwner
  transport: SessionTransport
  createdAt: Date
  expiresAt: Date
}

export type SessionOwner = {
  accept(req: express.Request): boolean
}

export type SessionTransport = {
  close(): Promise<void>
}

export type SessionsConfig = {
  ttl: number
}

export type SessionsCreateOptions = {
  id: string
  owner: SessionOwner
  transport: SessionTransport
}

export class Sessions {
  private ttl: number
  private m = new Map<string, Session>()

  constructor(config: SessionsConfig) {
    this.ttl = config.ttl
  }

  create(o: SessionsCreateOptions): result.Result<Session, Error> {
    const createdAt = new Date()

    let expiresAt: Date

    if (this.ttl === 0) {
      expiresAt = new Date(0)
    } else {
      expiresAt = new Date(createdAt.getTime() + this.ttl)
    }

    let s: Session = {
      id: o.id,
      owner: o.owner,
      transport: o.transport,
      createdAt,
      expiresAt,
    }

    this.m.set(s.id, s)

    s = {...s}

    return result.ok(s)
  }

  get(id: string): result.Result<Session, Error> {
    let s = this.m.get(id)
    if (!s) {
      return result.error(new Error(`Session ${utilMcp.maskSessionId(id)} not found`))
    }

    const a = new Date()

    const b = s.expiresAt

    if (b.getTime() !== 0 && a.getTime() >= b.getTime()) {
      return result.error(new Error(`Session ${utilMcp.maskSessionId(s.id)} has expired`))
    }

    s = {...s}

    return result.ok(s)
  }

  delete(id: string): Error | undefined {
    if (!this.m.delete(id)) {
      return new Error(`Session ${utilMcp.maskSessionId(id)} could not be deleted`)
    }
  }

  async close(id: string): Promise<Error | undefined> {
    const s = this.m.get(id)
    if (!s) {
      return new Error(`Session ${utilMcp.maskSessionId(id)} not found`)
    }

    const r = await result.safeAsync(s.transport.close.bind(s.transport))
    if (r.err) {
      return new Error(`Closing transport for session ${utilMcp.maskSessionId(s.id)}`, {cause: r.err})
    }
  }

  async expire(id: string): Promise<Error | undefined> {
    const s = this.m.get(id)
    if (!s) {
      return new Error(`Session ${utilMcp.maskSessionId(id)} not found`)
    }

    const a = new Date()
    if (Number.isNaN(a.getTime())) {
      return new Error("Current date is invalid")
    }

    const b = s.expiresAt
    if (Number.isNaN(b.getTime())) {
      return new Error("Expiration date is invalid")
    }

    if (a.getTime() < b.getTime()) {
      return
    }

    const err = await this.close(id)
    if (err) {
      return new Error(`Closing session ${utilMcp.maskSessionId(s.id)}`, {cause: err})
    }
  }

  async clear(): Promise<Error | undefined> {
    const errs: Error[] = []

    for (const id of this.m.keys()) {
      const err = await this.close(id)
      if (err) {
        errs.push(new Error(`Closing session ${utilMcp.maskSessionId(id)}`, {cause: err}))
      }
    }

    if (errs.length !== 0) {
      return new AggregateError(errs, "Closing sessions")
    }
  }

  async watch(sig: AbortSignal, interval: number): Promise<Error | undefined> {
    if (sig.aborted) {
      return new DOMException("Aborted", "AbortError")
    }

    if (interval === 0) {
      return
    }

    return await new Promise((res) => {
      const t = setInterval(tick.bind(this), interval)
      sig.addEventListener("abort", abort)

      function tick(this: Sessions): void {
        void (async() => {
          for (const id of this.m.keys()) {
            const err = await this.expire(id)
            if (err) {
              rej(new Error(`Expiring session ${utilMcp.maskSessionId(id)}`, {cause: err}))
            }
          }
        })()
      }

      function abort(): void {
        rej(new DOMException("Aborted", "AbortError"))
      }

      function rej(err: Error): void {
        clearInterval(t)
        sig.removeEventListener("abort", abort)
        res(err)
      }
    })
  }
}
