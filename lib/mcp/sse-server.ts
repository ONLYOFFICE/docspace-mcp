/**
 * @module
 * @mergeModuleWith mcp
 */

import type * as sse from "@modelcontextprotocol/sdk/server/sse.js"
import type * as transport from "@modelcontextprotocol/sdk/shared/transport.js"
import express from "express"
import * as utilAbort from "../util/abort.ts"
import * as context from "../util/context.ts"
import * as errors from "../util/errors.ts"
import * as utilExpress from "../util/express.ts"
import * as result from "../util/result.ts"
import type {SessionOwner} from "./sessions.ts"

export type SseServerConfig = {
  allowedHostnames: string[]
  allowedOrigins: string[]
  corsOrigin: string[]
  corsMaxAge: number
  corsAllowedHeaders: string[]
  corsExposedHeaders: string[]
  rateLimitCapacity: number
  rateLimitWindow: number
  handlers: express.Handler[]
  protocols: SseServerProtocols
  transports: SseServerTransports
}

export type SseServerProtocol = {
  owner: SessionOwner
  connect(transport: transport.Transport): Promise<void>
}

export type SseServerProtocols = {
  create(req: express.Request): result.Result<SseServerProtocol, Error>
}

export type SseServerTransports = {
  create(endpoint: string, res: express.Response, owner: SessionOwner): sse.SSEServerTransport
  retrieve(id: string, req: express.Request): result.Result<sse.SSEServerTransport, Error>
}

export class SseServer {
  private allowedHostnames: string[]
  private allowedOrigins: string[]
  private corsOrigin: string[]
  private corsMaxAge: number
  private corsAllowedHeaders: string[]
  private corsExposedHeaders: string[]
  private rateLimitCapacity: number
  private rateLimitWindow: number
  private handlers: express.Handler[]
  private protocols: SseServerProtocols
  private transports: SseServerTransports

  constructor(config: SseServerConfig) {
    this.allowedHostnames = config.allowedHostnames
    this.allowedOrigins = config.allowedOrigins
    this.corsOrigin = config.corsOrigin
    this.corsMaxAge = config.corsMaxAge
    this.corsAllowedHeaders = config.corsAllowedHeaders
    this.corsExposedHeaders = config.corsExposedHeaders
    this.rateLimitCapacity = config.rateLimitCapacity
    this.rateLimitWindow = config.rateLimitWindow
    this.handlers = config.handlers
    this.protocols = config.protocols
    this.transports = config.transports
  }

  router(): express.Router {
    // todo: add recovery middleware
    // todo: add allowedMethods middleware
    // todo: add supportedMediaTypes middleware

    const allowedHostnames = (r: express.Router): void => {
      if (this.allowedHostnames.length !== 0) {
        r.use(utilExpress.allowedHostnames(this.allowedHostnames, (_, res, err) => {
          res.end(errors.format(err))
        }))
      }
    }

    const allowedOrigins = (r: express.Router): void => {
      if (this.allowedOrigins.length !== 0) {
        const a = [
          ...this.allowedOrigins,
          ...utilExpress.originHostnames(this.corsOrigin),
        ]

        r.use(utilExpress.allowedOrigins(a, (_, res, err) => {
          res.end(errors.format(err))
        }))
      }
    }

    const cors = (r: express.Router): void => {
      if (this.corsOrigin.length !== 0) {
        const co: utilExpress.CorsOptions = {
          origin: this.corsOrigin,
          maxAge: this.corsMaxAge,
          methods: ["GET", "POST"],
          allowedHeaders: [
            ...this.corsAllowedHeaders,
            "Content-Type",
            "Mcp-Protocol-Version",
            "Mcp-Session-Id",
          ],
          exposedHeaders: [
            ...this.corsExposedHeaders,
            "Mcp-Session-Id",
          ],
        }

        if (this.rateLimitCapacity && this.rateLimitWindow) {
          co.exposedHeaders.push(...utilExpress.rateLimitHeaders)
        }

        r.use(utilExpress.cors(co))
      }
    }

    const guard = (r: express.Router): void => {
      if (this.rateLimitCapacity && this.rateLimitWindow) {
        const er = new errors.
          MessageError("Too many requests, please try again later").
          toString()

        const ro: utilExpress.RateLimitOptions = {
          capacity: this.rateLimitCapacity,
          window: this.rateLimitWindow,
        }

        r.use(utilExpress.rateLimit(ro, (_, res) => {
          res.json(er)
        }))
      }
    }

    const r = express.Router()

    r.use("/sse", (() => {
      const r = express.Router()

      r.use(express.json())

      allowedHostnames(r)
      cors(r)
      allowedOrigins(r)

      r.use(this.handlers)

      guard(r)

      r.get("/", this.handleSse.bind(this))

      return r
    })())

    r.use("/messages", (() => {
      const r = express.Router()

      r.use(express.json())

      allowedHostnames(r)
      cors(r)
      allowedOrigins(r)

      r.use(this.handlers)

      guard(r)

      r.post("/", this.handleMessages.bind(this))

      return r
    })())

    return r
  }

  private async handleSse(req: express.Request, res: express.Response): Promise<void> {
    try {
      const s = this.protocols.create(req)
      if (s.err) {
        // It is most likely 400, rather than 500.
        const err = new errors.MessageError("Creating protocol", {cause: s.err})
        res.writeHead(400)
        res.end(err.toString())
        return
      }

      const t = this.transports.create("/messages", res, s.v.owner)

      const c = await result.safeAsync(s.v.connect.bind(s.v), t)
      if (c.err) {
        const err = new errors.MessageError("Attaching server", {cause: c.err})
        res.writeHead(500)
        res.end(err.toString())
        return
      }
    } catch (err_) {
      if (res.headersSent) {
        if (!res.writableEnded) {
          res.end()
        }
      } else {
        const err = new errors.MessageError("Internal Server Error", {cause: err_})
        res.writeHead(500)
        res.end(err.toString())
      }
    }
  }

  private async handleMessages(req: express.Request, res: express.Response): Promise<void> {
    try {
      const id = req.query.sessionId

      if (id === undefined || id === "") {
        const err = new errors.MessageError("Bad Request: sessionId query parameter is required")
        res.writeHead(400)
        res.end(err.toString())
        return
      }

      if (typeof id !== "string") {
        const err = new errors.MessageError("Bad Request: sessionId query parameter must be a single value")
        res.writeHead(400)
        res.end(err.toString())
        return
      }

      const r = this.transports.retrieve(id, req)
      if (r.err) {
        const err = new errors.MessageError("Retrieving transport", {cause: r.err})
        res.writeHead(404)
        res.end(err.toString())
        return
      }

      const h = await new Promise<result.Result<void, Error>>((resolve) => {
        // This request is answered before the message is handled, so its signal
        // would abort the handler. The protocol aborts it when the stream closes.
        const ctx: context.Context = {
          [utilAbort.signalKey]: undefined,
        }

        context.run(ctx, () => {
          void result.safeAsync(r.v.handlePostMessage.bind(r.v), req, res, req.body).then(resolve)
        })
      })
      if (h.err) {
        // The handlePostMessage will most likely populate the response itself;
        // however, if it does not, we will do it ourselves.
        if (res.headersSent) {
          if (!res.writableEnded) {
            res.end()
          }
        } else {
          const err = new errors.MessageError("Handling post message", {cause: h.err})
          res.writeHead(500)
          res.end(err.toString())
        }
        return
      }
    } catch (err_) {
      if (res.headersSent) {
        if (!res.writableEnded) {
          res.end()
        }
      } else {
        const err = new errors.MessageError("Internal Server Error", {cause: err_})
        res.writeHead(500)
        res.end(err.toString())
      }
    }
  }
}
