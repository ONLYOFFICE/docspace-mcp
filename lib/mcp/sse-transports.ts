/**
 * @module
 * @mergeModuleWith mcp
 */

import * as sse from "@modelcontextprotocol/sdk/server/sse.js"
import type * as express from "express"
import * as utilMcp from "../util/mcp.ts"
import * as result from "../util/result.ts"
import type {Session, SessionOwner, SessionsCreateOptions} from "./sessions.ts"

export type SseTransportsConfig = {
  logger: SseTransportsLogger
  sessions: SseTransportsSessions
}

export type SseTransportsLogger = {
  info(msg: string, o?: object): void
  warn(msg: string, o?: object): void
  error(msg: string, o?: object): void
}

export type SseTransportsSessions = {
  create(o: SessionsCreateOptions): result.Result<Session, Error>
  get(id: string): result.Result<Session, Error>
  delete(id: string): Error | undefined
}

export class SseTransports {
  private logger: SseTransportsLogger
  private sessions: SseTransportsSessions

  constructor(config: SseTransportsConfig) {
    this.logger = config.logger
    this.sessions = config.sessions
  }

  create(endpoint: string, res: express.Response, owner: SessionOwner): sse.SSEServerTransport {
    const t = new sse.SSEServerTransport(endpoint, res)

    // https://github.com/modelcontextprotocol/typescript-sdk/blob/1.17.0/src/server/sse.ts#L101
    const w = res.writeHead.bind(res)

    // @ts-expect-error The override does not match all writeHead overloads.
    res.writeHead = (statusCode, statusMessage, headers) => {
      if (statusCode === 200) {
        const o: SessionsCreateOptions = {
          id: t.sessionId,
          owner,
          transport: t,
        }

        const s = this.sessions.create(o)
        if (s.err) {
          this.logger.error("Creating session", {sessionId: utilMcp.maskSessionId(t.sessionId), err: s.err})
        } else {
          this.logger.info("Session created", {sessionId: utilMcp.maskSessionId(s.v.id)})
        }
      }

      const r = w(statusCode, statusMessage, headers)

      res.writeHead = w

      return r
    }

    t.onclose = () => {
      const err = this.sessions.delete(t.sessionId)
      if (err) {
        this.logger.error("Deleting session", {sessionId: utilMcp.maskSessionId(t.sessionId), err})
      } else {
        this.logger.info("Session deleted", {sessionId: utilMcp.maskSessionId(t.sessionId)})
      }
    }

    return t
  }

  retrieve(id: string, req: express.Request): result.Result<sse.SSEServerTransport, Error> {
    const s = this.sessions.get(id)
    if (s.err) {
      return result.error(new Error("Getting session", {cause: s.err}))
    }

    if (!(s.v.transport instanceof sse.SSEServerTransport)) {
      return result.error(new Error("Session transport is not a SSEServerTransport"))
    }

    if (!s.v.owner.accept(req)) {
      this.logger.warn("Session requested by another user", {sessionId: utilMcp.maskSessionId(id)})
      return result.error(new Error(`Session ${utilMcp.maskSessionId(id)} not found`))
    }

    return result.ok(s.v.transport)
  }
}
