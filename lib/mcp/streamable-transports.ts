/**
 * @module
 * @mergeModuleWith mcp
 */

import * as streamableHttp from "@modelcontextprotocol/sdk/server/streamableHttp.js"
import type express from "express"
import * as utilMcp from "../util/mcp.ts"
import * as result from "../util/result.ts"
import type {Session, SessionOwner, SessionsCreateOptions} from "./sessions.ts"

export type StreamableTransportsConfig = {
  logger: StreamableTransportsLogger
  sessions: StreamableTransportsSessions
}

export type StreamableTransportsLogger = {
  info(msg: string, o?: object): void
  warn(msg: string, o?: object): void
  error(msg: string, o?: object): void
}

export type StreamableTransportsSessions = {
  create(o: SessionsCreateOptions): result.Result<Session, Error>
  get(id: string): result.Result<Session, Error>
  delete(id: string): Error | undefined
}

export class StreamableTransports {
  private logger: StreamableTransportsLogger
  private sessions: StreamableTransportsSessions

  constructor(config: StreamableTransportsConfig) {
    this.logger = config.logger
    this.sessions = config.sessions
  }

  create(owner: SessionOwner): streamableHttp.StreamableHTTPServerTransport {
    const t = new streamableHttp.StreamableHTTPServerTransport({
      sessionIdGenerator: () => {
        return crypto.randomUUID()
      },
      onsessioninitialized: (sessionId) => {
        const o: SessionsCreateOptions = {
          id: sessionId,
          owner,
          transport: t,
        }

        const s = this.sessions.create(o)
        if (s.err) {
          this.logger.error("Creating session", {sessionId: utilMcp.maskSessionId(sessionId), err: s.err})
          return
        }

        this.logger.info("Session created", {sessionId: utilMcp.maskSessionId(s.v.id)})
      },
    })

    t.onclose = () => {
      if (!t.sessionId) {
        this.logger.warn("Transport closed without a session ID")
        return
      }

      const err = this.sessions.delete(t.sessionId)
      if (err) {
        this.logger.error("Deleting session", {sessionId: utilMcp.maskSessionId(t.sessionId), err})
        return
      }

      this.logger.info("Session deleted", {sessionId: utilMcp.maskSessionId(t.sessionId)})
    }

    return t
  }

  retrieve(id: string, req: express.Request): result.Result<streamableHttp.StreamableHTTPServerTransport, Error> {
    const s = this.sessions.get(id)
    if (s.err) {
      return result.error(new Error("Getting session", {cause: s.err}))
    }

    if (!(s.v.transport instanceof streamableHttp.StreamableHTTPServerTransport)) {
      return result.error(new Error("Session transport is not a StreamableHTTPServerTransport"))
    }

    if (!s.v.owner.accept(req)) {
      this.logger.warn("Session requested by another user", {sessionId: utilMcp.maskSessionId(id)})
      return result.error(new Error(`Session ${utilMcp.maskSessionId(id)} not found`))
    }

    return result.ok(s.v.transport)
  }
}
