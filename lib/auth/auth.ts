/**
 * @module
 * @mergeModuleWith auth
 */

import type express from "express"
import * as errors from "../util/errors.ts"
import type * as r from "../util/result.ts"
import type {Credential} from "./credential.ts"

declare module "express-serve-static-core" {
  interface Request {
    [authKey]?: Auth
  }
}

export const authKey = Symbol("auth")

export type ErrorResponse = {
  message: string
}

export type Auth = {
  baseUrl: string
  auth: string
  apiKey: string
  pat: string
  username: string
  password: string
}

export type AuthManagerConfig = {
  defaultBaseUrl: string
  defaultAuth: string
  defaultApiKey: string
  defaultPat: string
  defaultUsername: string
  defaultPassword: string
  oauthEnabled: boolean
  headerEnabled: boolean
  oauthAuthTokens: AuthManagerOauthAuthTokens
  oauthHandlerRequestHeaders: string[]
  oauthHandlerResponseHeaders: string[]
  oauthHandler: express.Handler
  credentialParserRequestHeaders: string[]
  credentialParser: AuthManagerCredentialParser
}

export type AuthManagerOauthAuthTokens = {
  recognize(t: string): boolean
}

export type AuthManagerCredentialParser = {
  parse(req: express.Request): r.Result<Credential, Error>
}

export class AuthManager {
  private defaultBaseUrl: string
  private defaultAuth: string
  private defaultApiKey: string
  private defaultPat: string
  private defaultUsername: string
  private defaultPassword: string
  private oauthEnabled: boolean
  private headerEnabled: boolean
  private oauthAuthTokens: AuthManagerOauthAuthTokens
  private oauthHandler: express.Handler
  private credentialParser: AuthManagerCredentialParser

  requestHeaders: string[]
  responseHeaders: string[]

  constructor(config: AuthManagerConfig) {
    this.defaultBaseUrl = config.defaultBaseUrl
    this.defaultAuth = config.defaultAuth
    this.defaultApiKey = config.defaultApiKey
    this.defaultPat = config.defaultPat
    this.defaultUsername = config.defaultUsername
    this.defaultPassword = config.defaultPassword
    this.oauthEnabled = config.oauthEnabled
    this.headerEnabled = config.headerEnabled
    this.oauthAuthTokens = config.oauthAuthTokens
    this.oauthHandler = config.oauthHandler
    this.credentialParser = config.credentialParser

    const requestHeaders: string[] = []
    const responseHeaders: string[] = []

    if (config.oauthEnabled) {
      requestHeaders.push(...config.oauthHandlerRequestHeaders)
      responseHeaders.push(...config.oauthHandlerResponseHeaders)
    }

    requestHeaders.push(...config.credentialParserRequestHeaders)

    if (config.oauthEnabled || config.headerEnabled) {
      requestHeaders.push("Authorization")
    }

    responseHeaders.push("Content-Type")

    this.requestHeaders = [...new Set(requestHeaders)].sort()
    this.responseHeaders = [...new Set(responseHeaders)].sort()
  }

  handler(): express.Handler {
    const end = (res: express.Response, code: number, err: Error): void => {
      const er: ErrorResponse = {
        message: errors.format(err),
      }
      res.status(code)
      res.json(er)
    }

    return (req, res, next) => {
      let h = req.headers.authorization
      if (!h) {
        h = ""
      }

      const c = this.credentialParser.parse(req)
      if (c.err) {
        const err = new Error("Parsing credential", {cause: c.err})
        end(res, 400, err)
        return
      }

      if (this.oauthEnabled && h) {
        const a = parseAuthHeader(h)
        if (a.scheme === "bearer") {
          if (this.oauthAuthTokens.recognize(a.params)) {
            if (
              c.v.baseUrl === "" &&
              c.v.apiKey === "" &&
              c.v.pat === "" &&
              c.v.username === "" &&
              c.v.password === ""
            ) {
              this.oauthHandler(req, res, next)
              return
            }

            const err = new Error("OAuth token with credentials")
            end(res, 400, err)
            return
          }
        }
      }

      if (this.headerEnabled && h) {
        if (
          c.v.baseUrl !== "" &&
          c.v.apiKey === "" &&
          c.v.pat === "" &&
          c.v.username === "" &&
          c.v.password === ""
        ) {
          req[authKey] = {
            baseUrl: c.v.baseUrl,
            auth: h,
            apiKey: "",
            pat: "",
            username: "",
            password: "",
          }
          next()
          return
        }

        const err = new Error("Authorization header with credentials")
        end(res, 400, err)
        return
      }

      if (c.v.baseUrl !== "") {
        if (
          c.v.apiKey !== "" ||
          c.v.pat !== "" ||
          c.v.username !== "" ||
          c.v.password !== ""
        ) {
          req[authKey] = {
            baseUrl: c.v.baseUrl,
            auth: "",
            apiKey: c.v.apiKey,
            pat: c.v.pat,
            username: c.v.username,
            password: c.v.password,
          }
          next()
          return
        }

        // No resource_metadata here: it would send the client to the OAuth
        // sign-in, but OAuth tokens are rejected together with a base URL.
        res.set("WWW-Authenticate", "Bearer")
        const err = new Error("Base URL without credentials")
        end(res, 401, err)
        return
      }

      if (this.oauthEnabled) {
        this.oauthHandler(req, res, next)
        return
      }

      if (this.defaultBaseUrl !== "") {
        req[authKey] = {
          baseUrl: this.defaultBaseUrl,
          auth: this.defaultAuth,
          apiKey: this.defaultApiKey,
          pat: this.defaultPat,
          username: this.defaultUsername,
          password: this.defaultPassword,
        }
        next()
        return
      }

      const err = new Error("Unauthorized")
      end(res, 401, err)
    }
  }
}

type AuthHeader = {
  scheme: string
  params: string
}

function parseAuthHeader(h: string): AuthHeader {
  const i = h.indexOf(" ")

  let s: string | undefined
  let p: string | undefined

  if (i === -1) {
    s = ""
    p = h
  } else {
    s = h.slice(0, i).toLowerCase()
    p = h.slice(i + 1)
  }

  const a: AuthHeader = {
    scheme: s.toLowerCase(),
    params: p,
  }

  return a
}
