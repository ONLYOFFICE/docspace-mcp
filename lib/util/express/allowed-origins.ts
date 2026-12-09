/**
 * @module
 * @mergeModuleWith util/express
 */

import type express from "express"
import * as r from "../result.ts"

export type AllowedOriginsCallback = (req: express.Request, res: express.Response, err: Error) => void

// Mirrors originValidation from @modelcontextprotocol/express v2, which this
// project cannot use while it depends on @modelcontextprotocol/sdk v1.
export function allowedOrigins(hostnames: string[], cb: AllowedOriginsCallback): express.Handler {
  return (req, res, next) => {
    const o = req.headers.origin

    // Only browsers send Origin, and non-browser clients cannot be driven by
    // web pages on other sites.
    if (!o) {
      next()
      return
    }

    let err: Error | undefined

    const u = r.safeNew(URL, o)
    if (u.err) {
      err = new Error(`Parsing Origin header ${o}`, {cause: u.err})
    } else if (!u.v.hostname) {
      err = new Error(`Origin ${o} has no hostname`)
    } else if (
      !hostnames.includes(u.v.hostname) &&
      (
        u.v.protocol === "http:" ||
        u.v.protocol === "https:" ||
        !hostnames.includes(`${u.v.protocol}//*`)
      )
    ) {
      err = new Error(`Origin hostname ${u.v.hostname} is not allowed`)
    }

    if (err) {
      res.status(403)

      cb(req, res, err)

      if (!res.writableEnded) {
        res.end()
      }
    } else {
      next()
    }
  }
}

export function originHostnames(origins: string[]): string[] {
  const a: string[] = []

  for (const o of origins) {
    if (o === "*") {
      continue
    }

    const u = r.safeNew(URL, o)
    if (!u.err && u.v.hostname && !a.includes(u.v.hostname)) {
      a.push(u.v.hostname)
    }
  }

  return a
}
