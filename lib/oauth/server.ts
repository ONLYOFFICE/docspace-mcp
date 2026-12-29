/**
 * @module
 * @mergeModuleWith oauth
 */

import crypto from "node:crypto"
import express from "express"
import * as errors from "../util/errors.ts"
import * as utilExpress from "../util/express.ts"
import * as r from "../util/result.ts"
import type {AuthTokenPayload} from "./auth.ts"
import {InvalidAuthTokenError, TokenClientMismatchError} from "./auth.ts"
import type {ClientResponse, ClientRevokeRequest, ClientTokenRequest} from "./client.ts"
import type {Code, CodeExchange, UpstreamCode} from "./code.ts"
import type {ConsentPageOptions, RefusalPageOptions} from "./consent.ts"
import {consentPage, consentPageHeaders, isLocalRedirectUri, refusalPage} from "./consent.ts"
import {proxyError} from "./internal.ts"
import {InvalidClientIdError, isRegistered, matchRedirectUri} from "./registration.ts"
import {checkRedirectUri, checkResource, resourceIdentifier} from "./resource.ts"
import {isSealed} from "./sealer.ts"
import type {
  AuthorizeRequest,
  AuthorizeResponse,
  ClientPassword,
  ErrorResponse,
  IntrospectRequest,
  IntrospectResponse,
  RegisterResponse,
  ResourceMetadataResponse,
  ServerMetadataResponse,
  TokenResponse,
} from "./shared.ts"
import {
  AuthorizeErrorResponseSchema,
  AuthorizeRequestSchema,
  AuthorizeResponseSchema,
  AuthorizeTargetSchema,
  ClientCredentialsSchema,
  ClientPasswordSchema,
  ConsentRequestSchema,
  IntrospectRequestSchema,
  PartialClientCredentialsSchema,
  RegisterRequestSchema,
  RevokeRequestSchema,
  TokenRequestSchema,
  sha256,
} from "./shared.ts"
import type {State} from "./state.ts"
import {InvalidStateTokenError} from "./state.ts"

export type ServerConfig = {
  baseUrl: string
  clientId: string
  clientSecret: string
  allowedHostnames: string[]
  corsOrigin: string[]
  corsMaxAge: number
  serverMetadataRateLimitCapacity: number
  serverMetadataRateLimitWindow: number
  resourceMetadataRateLimitCapacity: number
  resourceMetadataRateLimitWindow: number
  authorizeRateLimitCapacity: number
  authorizeRateLimitWindow: number
  callbackRateLimitCapacity: number
  callbackRateLimitWindow: number
  introspectRateLimitCapacity: number
  introspectRateLimitWindow: number
  registerRateLimitCapacity: number
  registerRateLimitWindow: number
  revokeRateLimitCapacity: number
  revokeRateLimitWindow: number
  tokenRateLimitCapacity: number
  tokenRateLimitWindow: number
  stateTokenTtl: number
  logger: ServerLogger
  client: ServerClient
  authTokens: ServerAuthTokens
  stateTokens: ServerStateTokens
  codes: ServerCodes
  registrations: ServerRegistrations
}

export type ServerLogger = {
  warn(m: string, o?: object): void
}

export type ServerClient = {
  authorize(o: AuthorizeRequest): r.Result<URL, Error>
  introspect(o: IntrospectRequest): Promise<r.Result<[IntrospectResponse, ClientResponse], Error>>
  revoke(o: ClientRevokeRequest): Promise<r.Result<ClientResponse, Error>>
  token(o: ClientTokenRequest): Promise<r.Result<[TokenResponse, ClientResponse], Error>>
}

export type ServerAuthTokens = {
  verify(t: string): r.Result<[string, AuthTokenPayload], Error>
  unwrap(t: string, clientId: string): r.Result<string, Error>
  encode(t: string, clientId: string): r.Result<[string, AuthTokenPayload], Error>
  encodeRefresh(t: string, clientId: string): string
  decodeRefresh(t: string, clientId: string): r.Result<string, Error>
}

export type ServerCodes = {
  encode(c: Code): string
  exchange(t: string, e: CodeExchange): r.Result<UpstreamCode, Error>
}

export type ServerRegistrations = {
  register(redirectUris: string[]): r.Result<string, Error>
  verify(clientId: string): r.Result<string[], Error>
}

export type ServerStateTokens = {
  verify(t: string): r.Result<State, Error>
  encode(s: State): r.Result<string, Error>
}

const maxConsentCookies = 10

export class Server {
  private clientId: string
  private clientSecret: string
  private allowedHostnames: string[]
  private corsOrigin: string[]
  private corsMaxAge: number
  private serverMetadataRateLimitCapacity: number
  private serverMetadataRateLimitWindow: number
  private resourceMetadataRateLimitCapacity: number
  private resourceMetadataRateLimitWindow: number
  private authorizeRateLimitCapacity: number
  private authorizeRateLimitWindow: number
  private callbackRateLimitCapacity: number
  private callbackRateLimitWindow: number
  private introspectRateLimitCapacity: number
  private introspectRateLimitWindow: number
  private registerRateLimitCapacity: number
  private registerRateLimitWindow: number
  private revokeRateLimitCapacity: number
  private revokeRateLimitWindow: number
  private tokenRateLimitCapacity: number
  private tokenRateLimitWindow: number

  private logger: ServerLogger
  private client: ServerClient
  private authTokens: ServerAuthTokens
  private stateTokens: ServerStateTokens
  private codes: ServerCodes
  private registrations: ServerRegistrations

  private issuer: string
  private authorizeUrl: string
  private callbackUrl: string
  private consentUrl: string
  private introspectUrl: string
  private registerUrl: string
  private revokeUrl: string
  private tokenUrl: string

  private cookieOptions: express.CookieOptions
  private consentCookieOptions: express.CookieOptions
  private csrfCookie: string
  private consentCookie: string

  constructor(config: ServerConfig) {
    this.clientId = config.clientId
    this.clientSecret = config.clientSecret
    this.allowedHostnames = config.allowedHostnames
    this.corsOrigin = config.corsOrigin
    this.corsMaxAge = config.corsMaxAge
    this.serverMetadataRateLimitCapacity = config.serverMetadataRateLimitCapacity
    this.serverMetadataRateLimitWindow = config.serverMetadataRateLimitWindow
    this.resourceMetadataRateLimitCapacity = config.resourceMetadataRateLimitCapacity
    this.resourceMetadataRateLimitWindow = config.resourceMetadataRateLimitWindow
    this.authorizeRateLimitCapacity = config.authorizeRateLimitCapacity
    this.authorizeRateLimitWindow = config.authorizeRateLimitWindow
    this.callbackRateLimitCapacity = config.callbackRateLimitCapacity
    this.callbackRateLimitWindow = config.callbackRateLimitWindow
    this.introspectRateLimitCapacity = config.introspectRateLimitCapacity
    this.introspectRateLimitWindow = config.introspectRateLimitWindow
    this.registerRateLimitCapacity = config.registerRateLimitCapacity
    this.registerRateLimitWindow = config.registerRateLimitWindow
    this.revokeRateLimitCapacity = config.revokeRateLimitCapacity
    this.revokeRateLimitWindow = config.revokeRateLimitWindow
    this.tokenRateLimitCapacity = config.tokenRateLimitCapacity
    this.tokenRateLimitWindow = config.tokenRateLimitWindow

    this.logger = config.logger
    this.client = config.client
    this.authTokens = config.authTokens
    this.stateTokens = config.stateTokens
    this.codes = config.codes
    this.registrations = config.registrations

    const pb = resourceIdentifier(config.baseUrl)
    if (pb.err) {
      throw new Error("Creating resource identifier", {cause: pb.err})
    }

    const pa = r.safeNew(URL, "/oauth/authorize", config.baseUrl)
    if (pa.err) {
      throw new Error("Creating authorize URL", {cause: pa.err})
    }

    const pc = r.safeNew(URL, "/oauth/callback", config.baseUrl)
    if (pc.err) {
      throw new Error("Creating callback URL", {cause: pc.err})
    }

    const ps = r.safeNew(URL, "/oauth/consent", config.baseUrl)
    if (ps.err) {
      throw new Error("Creating consent URL", {cause: ps.err})
    }

    const pi = r.safeNew(URL, "/oauth/introspect", config.baseUrl)
    if (pi.err) {
      throw new Error("Creating introspect URL", {cause: pi.err})
    }

    const pg = r.safeNew(URL, "/oauth/register", config.baseUrl)
    if (pg.err) {
      throw new Error("Creating register URL", {cause: pg.err})
    }

    const pv = r.safeNew(URL, "/oauth/revoke", config.baseUrl)
    if (pv.err) {
      throw new Error("Creating register URL", {cause: pv.err})
    }

    const pt = r.safeNew(URL, "/oauth/token", config.baseUrl)
    if (pt.err) {
      throw new Error("Creating token URL", {cause: pt.err})
    }

    this.issuer = pb.v
    this.authorizeUrl = pa.v.href
    this.callbackUrl = pc.v.href
    this.consentUrl = ps.v.href
    this.introspectUrl = pi.v.href
    this.registerUrl = pg.v.href
    this.revokeUrl = pv.v.href
    this.tokenUrl = pt.v.href

    // Browsers accept the __Host- prefix and the Secure attribute only over
    // HTTPS, and the server may run over HTTP on a local machine.
    const secure = ps.v.protocol === "https:"

    let prefix = ""
    if (secure) {
      prefix = "__Host-"
    }

    this.cookieOptions = {
      httpOnly: true,
      path: "/",
      sameSite: "lax",
      secure,
    }
    this.consentCookieOptions = {...this.cookieOptions}
    if (config.stateTokenTtl) {
      this.consentCookieOptions.maxAge = config.stateTokenTtl
    }
    this.csrfCookie = `${prefix}docspace-mcp-csrf`
    this.consentCookie = `${prefix}docspace-mcp-consent`
  }

  router(): express.Router {
    // todo: add recovery middleware

    const allowedHostnames = (r: express.Router): void => {
      if (this.allowedHostnames.length !== 0) {
        r.use(utilExpress.allowedHostnames(this.allowedHostnames, (_, res, err) => {
          const er: ErrorResponse = {
            error: "invalid_request",
            error_description: errors.format(err),
          }

          res.json(er)
        }))
      }
    }

    const corsMetadata = (r: express.Router): void => {
      if (this.corsOrigin.length !== 0) {
        const co: utilExpress.CorsOptions = {
          origin: this.corsOrigin,
          maxAge: this.corsMaxAge,
          methods: ["GET"],
          allowedHeaders: [],
          exposedHeaders: [],
        }

        if (
          this.serverMetadataRateLimitCapacity &&
          this.serverMetadataRateLimitWindow ||
          this.resourceMetadataRateLimitCapacity &&
          this.resourceMetadataRateLimitWindow
        ) {
          co.exposedHeaders.push(...utilExpress.rateLimitHeaders)
        }

        r.use(utilExpress.cors(co))
      }
    }

    const corsOauth = (r: express.Router): void => {
      if (this.corsOrigin.length !== 0) {
        const co: utilExpress.CorsOptions = {
          origin: this.corsOrigin,
          maxAge: this.corsMaxAge,
          methods: ["GET", "POST"],
          allowedHeaders: [
            "Authorization",
            "Content-Type",
          ],
          exposedHeaders: [
            "WWW-Authenticate",
          ],
        }

        if (
          this.callbackRateLimitCapacity &&
          this.callbackRateLimitWindow ||
          this.introspectRateLimitCapacity &&
          this.introspectRateLimitWindow ||
          this.clientId &&
          this.registerRateLimitCapacity &&
          this.registerRateLimitWindow ||
          this.revokeRateLimitCapacity &&
          this.revokeRateLimitWindow ||
          this.tokenRateLimitCapacity &&
          this.tokenRateLimitWindow
        ) {
          co.exposedHeaders.push(...utilExpress.rateLimitHeaders)
        }

        r.use(utilExpress.cors(co))
      }
    }

    const ao: AuthOptions = {
      clientId: this.clientId,
      clientSecret: this.clientSecret,
      logger: this.logger,
      registrations: this.registrations,
    }

    const a = auth(ao)

    const r = express.Router()

    r.use("/.well-known/oauth-authorization-server", (() => {
      const r = express.Router()

      allowedHostnames(r)
      corsMetadata(r)

      const go: GuardOptions = {
        methods: ["GET"],
        types: [],
        capacity: this.serverMetadataRateLimitCapacity,
        window: this.serverMetadataRateLimitWindow,
      }

      guard(r, go)

      r.get("/", this.handleServerMetadata.bind(this))

      return r
    })())

    r.use("/.well-known/oauth-protected-resource", (() => {
      const r = express.Router()

      allowedHostnames(r)
      corsMetadata(r)

      const go: GuardOptions = {
        methods: ["GET"],
        types: [],
        capacity: this.resourceMetadataRateLimitCapacity,
        window: this.resourceMetadataRateLimitWindow,
      }

      guard(r, go)

      r.get("/", this.handleResourceMetadata.bind(this))

      return r
    })())

    r.use("/oauth", (() => {
      const r = express.Router()

      r.use(express.json())
      r.use(express.urlencoded({extended: true}))

      allowedHostnames(r)

      // The consent page must not be readable by other sites.
      r.use("/authorize", (() => {
        const r = express.Router()

        const go: GuardOptions = {
          methods: ["GET"],
          types: [],
          capacity: this.authorizeRateLimitCapacity,
          window: this.authorizeRateLimitWindow,
        }

        guard(r, go)

        r.use(this.handleAuthorize.bind(this))

        return r
      })())

      r.use("/consent", (() => {
        const r = express.Router()

        const go: GuardOptions = {
          methods: ["POST"],
          types: ["application/x-www-form-urlencoded"],
          capacity: this.authorizeRateLimitCapacity,
          window: this.authorizeRateLimitWindow,
        }

        guard(r, go)

        r.use(this.handleConsent.bind(this))

        return r
      })())

      corsOauth(r)

      r.use("/callback", (() => {
        const r = express.Router()

        const go: GuardOptions = {
          methods: ["GET"],
          types: [],
          capacity: this.callbackRateLimitCapacity,
          window: this.callbackRateLimitWindow,
        }

        guard(r, go)

        r.use(this.handleCallback.bind(this))

        return r
      })())

      r.use("/introspect", (() => {
        const r = express.Router()

        const go: GuardOptions = {
          methods: ["POST"],
          types: ["application/x-www-form-urlencoded"],
          capacity: this.introspectRateLimitCapacity,
          window: this.introspectRateLimitWindow,
        }

        guard(r, go)

        r.use(a)
        r.use(this.handleIntrospect.bind(this))

        return r
      })())

      if (this.clientId) {
        r.use("/register", (() => {
          const r = express.Router()

          const go: GuardOptions = {
            methods: ["POST"],
            types: ["application/json"],
            capacity: this.registerRateLimitCapacity,
            window: this.registerRateLimitWindow,
          }

          guard(r, go)

          r.use(this.handleRegister.bind(this))

          return r
        })())
      }

      r.use("/revoke", (() => {
        const r = express.Router()

        const go: GuardOptions = {
          methods: ["POST"],
          types: ["application/x-www-form-urlencoded"],
          capacity: this.revokeRateLimitCapacity,
          window: this.revokeRateLimitWindow,
        }

        guard(r, go)

        r.use(a)
        r.use(this.handleRevoke.bind(this))

        return r
      })())

      r.use("/token", (() => {
        const r = express.Router()

        const go: GuardOptions = {
          methods: ["POST"],
          types: ["application/x-www-form-urlencoded"],
          capacity: this.tokenRateLimitCapacity,
          window: this.tokenRateLimitWindow,
        }

        guard(r, go)

        r.use(a)
        r.use(this.handleToken.bind(this))

        return r
      })())

      return r
    })())

    return r
  }

  /**
   * {@link https://www.rfc-editor.org/rfc/rfc8414#section-3 | RFC 8414 Reference}
   */
  private handleServerMetadata(_: express.Request, res: express.Response): void {
    let re: string | undefined
    let am: string[] | undefined

    if (this.clientId) {
      re = this.registerUrl
      am = ["none"]
    } else {
      re = ""
      am = []
    }

    const ob: ServerMetadataResponse = {
      issuer: this.issuer,
      authorization_endpoint: this.authorizeUrl,
      token_endpoint: this.tokenUrl,
      registration_endpoint: re,
      response_types_supported: [
        "code",
      ],
      grant_types_supported: [
        "authorization_code",
        "refresh_token",
      ],
      token_endpoint_auth_methods_supported: [
        "client_secret_basic",
        "client_secret_post",
        ...am,
      ],
      revocation_endpoint: this.revokeUrl,
      revocation_endpoint_auth_methods_supported: [
        "client_secret_basic",
        "client_secret_post",
        ...am,
      ],
      introspection_endpoint: this.introspectUrl,
      introspection_endpoint_auth_methods_supported: [
        "client_secret_basic",
        "client_secret_post",
        ...am,
      ],
      code_challenge_methods_supported: [
        "S256",
      ],
      authorization_response_iss_parameter_supported: true,
    }

    if (ob.registration_endpoint === "") {
      delete ob.registration_endpoint
    }

    res.status(200)
    res.json(ob)
  }

  /**
   * {@link https://www.rfc-editor.org/rfc/rfc9728#name-obtaining-protected-resourc | RFC 9728 Reference}
   */
  private handleResourceMetadata(_: express.Request, res: express.Response): void {
    const ob: ResourceMetadataResponse = {
      resource: this.issuer,
      authorization_servers: [
        this.issuer,
      ],
      bearer_methods_supported: [
        "header",
      ],
    }
    res.status(200)
    res.json(ob)
  }

  /**
   * {@link https://www.rfc-editor.org/rfc/rfc6749#section-3.1 | RFC 6749 Reference}
   */
  private handleAuthorize(req: express.Request, res: express.Response): void {
    const it = AuthorizeTargetSchema.safeParse(req.query)
    if (!it.success) {
      const err = new Error("Parsing query", {cause: it.error})
      const er: ErrorResponse = {
        error: "invalid_request",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return
    }

    if (!it.data.redirect_uri) {
      const err = new Error("No redirect URI")
      const er: ErrorResponse = {
        error: "invalid_request",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return
    }

    const cu = checkRedirectUri(it.data.redirect_uri)
    if (cu.err) {
      const err = new Error("Checking redirect URI", {cause: cu.err})
      const er: ErrorResponse = {
        error: "invalid_request",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return
    }

    if (!this.acceptClient(res, it.data.client_id, it.data.redirect_uri)) {
      return
    }

    if (this.clientId && it.data.client_id === this.clientId) {
      this.logger.warn(sharedClientIdWarning, describeRequest(req, it.data.redirect_uri))
    }

    const ar: AcceptedRequest = {
      client_id: it.data.client_id,
      redirect_uri: it.data.redirect_uri,
      state: it.data.state,
    }

    const rt = req.query.response_type
    if (typeof rt === "string" && rt !== "" && rt !== "code") {
      this.rejectAccepted(res, ar, "unsupported_response_type", new Error("Response type must be code"))
      return
    }

    const iq = AuthorizeRequestSchema.safeParse(req.query)
    if (!iq.success) {
      this.rejectAccepted(res, ar, "invalid_request", new Error("Parsing query", {cause: iq.error}))
      return
    }

    const rc = this.checkResource(iq.data.resource, {
      ...describeRequest(req, ar.redirect_uri),
      client: this.clientKind(ar.client_id),
    })
    if (rc.err) {
      this.rejectAccepted(res, ar, "invalid_target", rc.err)
      return
    }

    // Without the method, the challenge is plain, which does not protect the
    // code: https://www.rfc-editor.org/rfc/rfc7636#section-4.3
    if (iq.data.code_challenge && iq.data.code_challenge_method !== "S256") {
      this.rejectAccepted(res, ar, "invalid_request", new Error("Code challenge method must be S256"))
      return
    }

    // Registered clients have no secret, so their code could not be exchanged
    // after the sign-in.
    if (!iq.data.code_challenge && isRegistered(iq.data.client_id)) {
      this.rejectAccepted(res, ar, "invalid_request", new Error("PKCE is required for registered clients, code challenge is missing"))
      return
    }

    // Checked here as well so that the user does not approve a request that cannot
    // be completed.
    const se = this.encodeState(iq.data, ar.redirect_uri, sha256(""))
    if (se.err) {
      this.rejectAccepted(res, ar, stateErrorCode(se.err), se.err)
      return
    }

    // The token is reused so that pages opened in several tabs stay valid.
    let csrf = readCookie(req, this.csrfCookie)
    if (!csrf) {
      csrf = randomToken()
      res.cookie(this.csrfCookie, csrf, this.cookieOptions)
    }

    const po: ConsentPageOptions = {
      action: this.consentUrl,
      clientId: iq.data.client_id,
      redirectUri: ar.redirect_uri,
      state: iq.data.state ?? "",
      codeChallenge: iq.data.code_challenge ?? "",
      csrf,
    }

    res.set(consentPageHeaders)
    res.send(consentPage(po))
  }

  /**
   * {@link https://modelcontextprotocol.io/specification/draft/basic/security_best_practices#confused-deputy-problem | MCP Reference}
   */
  private handleConsent(req: express.Request, res: express.Response): void {
    const ib = ConsentRequestSchema.safeParse(req.body)
    if (!ib.success) {
      const err = new Error("Parsing body", {cause: ib.error})
      const er: ErrorResponse = {
        error: "invalid_request",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return
    }

    const cu = checkRedirectUri(ib.data.redirect_uri)
    if (cu.err) {
      const err = new Error("Checking redirect URI", {cause: cu.err})
      const er: ErrorResponse = {
        error: "invalid_request",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return
    }

    if (!this.acceptClient(res, ib.data.client_id, ib.data.redirect_uri)) {
      return
    }

    const csrf = readCookie(req, this.csrfCookie)

    // Only registered clients are notified, so for others there is no reason to
    // ask again when the token does not match.
    if (ib.data.decision === "deny" && (!csrf || !isRegistered(ib.data.client_id))) {
      res.set(consentPageHeaders)
      res.send(refusalPage({denied: true}))
      return
    }

    if (!csrf) {
      const err = new Error("Consent form does not belong to this browser, start connecting again")
      const er: ErrorResponse = {
        error: "invalid_request",
        error_description: errors.format(err),
      }
      res.status(403)
      res.json(er)
      return
    }

    // Pages opened at the same time on a first visit get different tokens, and
    // the browser keeps only the last one. The mismatch may also come from
    // another site, so the user has to decide again.
    if (csrf !== ib.data.csrf) {
      const po: ConsentPageOptions = {
        action: this.consentUrl,
        clientId: ib.data.client_id,
        redirectUri: ib.data.redirect_uri,
        state: ib.data.state ?? "",
        codeChallenge: ib.data.code_challenge ?? "",
        csrf,
        retry: true,
      }
      res.status(403)
      res.set(consentPageHeaders)
      res.send(consentPage(po))
      return
    }

    // Only after the token check, otherwise other sites could use this server to
    // redirect users.
    if (ib.data.decision === "deny") {
      this.refuse(res, {...ib.data, registered: isRegistered(ib.data.client_id)}, "access_denied")
      return
    }

    const v = randomToken()

    const h = sha256(v)

    const se = this.encodeState(ib.data, ib.data.redirect_uri, h)
    if (se.err) {
      this.rejectAccepted(res, ib.data, stateErrorCode(se.err), se.err)
      return
    }

    let ci = ib.data.client_id
    if (isRegistered(ci)) {
      ci = this.clientId
    }

    const ao: AuthorizeRequest = {
      response_type: "code",
      client_id: ci,
      redirect_uri: this.callbackUrl,
      state: se.v,
      // Binds the ONLYOFFICE Apps code to this browser. Otherwise, an attacker could
      // use a leaked code of another user in their own sign-in.
      code_challenge: h,
      code_challenge_method: "S256",
    }

    const ca = this.client.authorize(ao)
    if (ca.err) {
      const err = new Error("Creating authorization URL", {cause: ca.err})
      const [code, er] = proxyError(ca.err, err)
      res.status(code)
      res.json(er)
      return
    }

    // Abandoned sign-ins leave their cookies behind, and too many of them exceed
    // the header size limit. Browsers send older cookies first.
    const cs = readConsentCookieNames(req, this.consentCookie)
    for (const n of cs.slice(0, -(maxConsentCookies - 1))) {
      res.clearCookie(n, this.cookieOptions)
    }

    // Each sign-in has its own cookie so that parallel ones do not overwrite
    // each other.
    res.cookie(`${this.consentCookie}-${h}`, v, this.consentCookieOptions)
    res.redirect(303, ca.v.href)
  }

  /**
   * {@link https://www.rfc-editor.org/rfc/rfc6749#section-3.1.2 | RFC 6749 Reference}
   */
  private handleCallback(req: express.Request, res: express.Response): void {
    let code = ""
    let error = ""
    let state: string | undefined

    const ie = AuthorizeErrorResponseSchema.safeParse(req.query)
    if (ie.success) {
      error = ie.data.error || "server_error"
      state = ie.data.state
    } else {
      const iq = AuthorizeResponseSchema.safeParse(req.query)
      if (!iq.success) {
        const err = new Error("Parsing query", {cause: iq.error})
        const er: ErrorResponse = {
          error: "invalid_request",
          error_description: errors.format(err),
        }
        res.status(400)
        res.json(er)
        return
      }
      code = iq.data.code
      state = iq.data.state
    }

    if (!state) {
      const err = new Error("No state")
      const er: ErrorResponse = {
        error: "invalid_request",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return
    }

    const sd = this.stateTokens.verify(state)
    if (sd.err) {
      const err = new Error("Verifying token", {cause: sd.err})

      let code: number | undefined
      let error: string | undefined

      if (errors.as(sd.err, InvalidStateTokenError)) {
        code = 400
        error = "invalid_request"
      } else {
        code = 500
        error = "server_error"
      }

      const er: ErrorResponse = {
        error,
        error_description: errors.format(err),
      }

      res.status(code)
      res.json(er)
      return
    }

    // The state may be unsigned.
    const cu = checkRedirectUri(sd.v.redirect_uri)
    if (cu.err) {
      const err = new Error("Checking redirect URI", {cause: cu.err})
      const er: ErrorResponse = {
        error: "invalid_request",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return
    }

    // Without this check, an attacker could approve the request themselves and
    // send the resulting ONLYOFFICE Apps link to a victim.
    const cn = `${this.consentCookie}-${sd.v.consent}`
    const v = readCookie(req, cn)
    if (!v || sha256(v) !== sd.v.consent) {
      const err = new Error("Authorization was not approved in this browser, start connecting again")
      const er: ErrorResponse = {
        error: "invalid_request",
        error_description: errors.format(err),
      }
      res.status(403)
      res.json(er)
      return
    }

    res.clearCookie(cn, this.cookieOptions)

    if (error) {
      this.refuse(res, sd.v, error)
      return
    }

    const co: Code = {
      code,
      code_verifier: v,
      client_id_hash: sd.v.client_id_hash,
      redirect_uri: sd.v.redirect_uri,
    }

    if (sd.v.code_challenge) {
      co.code_challenge = sd.v.code_challenge
    }

    const oq: AuthorizeResponse = {
      code: this.codes.encode(co),
      iss: this.issuer,
    }

    if (sd.v.state) {
      oq.state = sd.v.state
    }

    const ou = new URL(sd.v.redirect_uri)

    addQuery(ou, oq)

    res.redirect(ou.href)
  }

  /**
   * {@link https://www.rfc-editor.org/rfc/rfc7662#section-2 | RFC 7662 Reference}
   */
  private async handleIntrospect(req: express.Request, res: express.Response): Promise<void> {
    if (!req[authKey]) {
      const err = new Error("No auth")
      const er: ErrorResponse = {
        error: "server_error",
        error_description: errors.format(err),
      }
      res.status(500)
      res.json(er)
      return
    }

    const ib = IntrospectRequestSchema.safeParse(req.body)
    if (!ib.success) {
      const err = new Error("Parsing body", {cause: ib.error})
      const er: ErrorResponse = {
        error: "invalid_request",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return
    }

    const tu = this.authTokens.verify(ib.data.token)
    if (tu.err) {
      if (errors.as(tu.err, InvalidAuthTokenError)) {
        const ob: IntrospectResponse = {
          active: false,
        }
        res.status(200)
        res.json(ob)
        return
      }

      const err = new Error("Verifying token", {cause: tu.err})
      const er: ErrorResponse = {
        error: "server_error",
        error_description: errors.format(err),
      }
      res.status(500)
      res.json(er)
      return
    }

    const [tt, tp] = tu.v

    const io: IntrospectRequest = {
      token: tt,
    }

    const ci = await this.client.introspect(io)
    if (ci.err) {
      const err = new Error("Introspecting token", {cause: ci.err})
      const [code, er] = proxyError(ci.err, err)
      res.status(code)
      res.json(er)
      return
    }

    const [id] = ci.v

    const ob: IntrospectResponse = {
      active: id.active,
    }

    if (ob.active) {
      if (id.exp && tp.exp) {
        ob.exp = Math.min(id.exp, tp.exp)
      } else if (id.exp) {
        ob.exp = id.exp
      } else if (tp.exp) {
        ob.exp = tp.exp
      }
    }

    res.status(200)
    res.json(ob)
  }

  /**
   * {@link https://www.rfc-editor.org/rfc/rfc7591#section-3 | RFC 7591 Reference}
   */
  private handleRegister(req: express.Request, res: express.Response): void {
    const ib = RegisterRequestSchema.safeParse(req.body)
    if (!ib.success) {
      const err = new Error("Parsing body", {cause: ib.error})
      const er: ErrorResponse = {
        error: "invalid_client_metadata",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return
    }

    const id = this.registrations.register(ib.data.redirect_uris)
    if (id.err) {
      const err = new Error("Registering client", {cause: id.err})
      const er: ErrorResponse = {
        error: "invalid_redirect_uri",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return
    }

    // Per RFC 7591, client_id is the only required field in the registration
    // response. However, some clients expect the server to echo back the
    // registration request data. To ensure compatibility, we return the request
    // body, except for the client credentials, along with the assigned client_id.

    const ob: RegisterResponse = {
      ...ib.data,
      client_id: id.v,
      // No secret is issued, and clients follow the method from the response.
      token_endpoint_auth_method: "none",
    }

    delete ob.client_secret
    delete ob.client_secret_expires_at

    res.status(201)
    res.json(ob)
  }

  /**
   * {@link https://www.rfc-editor.org/rfc/rfc7009#section-2 | RFC 7009 Reference}
   */
  private async handleRevoke(req: express.Request, res: express.Response): Promise<void> {
    if (!req[authKey]) {
      const err = new Error("No auth")
      const er: ErrorResponse = {
        error: "server_error",
        error_description: errors.format(err),
      }
      res.status(500)
      res.json(er)
      return
    }

    const ib = RevokeRequestSchema.safeParse(req.body)
    if (!ib.success) {
      const err = new Error("Parsing body", {cause: ib.error})
      const er: ErrorResponse = {
        error: "invalid_request",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return
    }

    let tt: string | undefined

    const tu = this.authTokens.unwrap(ib.data.token, req[authKey].presentedId)
    if (tu.err && errors.as(tu.err, TokenClientMismatchError)) {
      invalidGrant(res, new Error("Unwrapping token", {cause: tu.err}))
      return
    }

    if (tu.err) {
      tt = ib.data.token
    } else {
      tt = tu.v
    }

    const ro: ClientRevokeRequest = {
      client_id: req[authKey].clientId,
      client_secret: req[authKey].clientSecret,
      token: tt,
    }

    if (ib.data.token_type_hint) {
      ro.token_type_hint = ib.data.token_type_hint
    }

    const cr = await this.client.revoke(ro)
    if (cr.err) {
      const err = new Error("Revoking token", {cause: cr.err})
      const [code, er] = proxyError(cr.err, err)
      res.status(code)
      res.json(er)
      return
    }

    res.status(200)
    res.end()
  }

  /**
   * {@link https://www.rfc-editor.org/rfc/rfc6749#section-3.2 | RFC 6749 Reference}
   */
  private async handleToken(req: express.Request, res: express.Response): Promise<void> {
    if (!req[authKey]) {
      const err = new Error("No auth")
      const er: ErrorResponse = {
        error: "server_error",
        error_description: errors.format(err),
      }
      res.status(500)
      res.json(er)
      return
    }

    const ib = TokenRequestSchema.safeParse(req.body)
    if (!ib.success) {
      const err = new Error("Parsing body", {cause: ib.error})
      const er: ErrorResponse = {
        error: "invalid_request",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return
    }

    const rc = this.checkResource(ib.data.resource, {
      ...describeRequest(req, ib.data.grant_type === "authorization_code" ? ib.data.redirect_uri : undefined),
      client: this.clientKind(req[authKey].presentedId),
    })
    if (rc.err) {
      const er: ErrorResponse = {
        error: "invalid_target",
        error_description: errors.format(rc.err),
      }
      res.status(400)
      res.json(er)
      return
    }

    let to: ClientTokenRequest | undefined

    switch (ib.data.grant_type) {
    case "authorization_code": {
      const ce: CodeExchange = {
        clientId: req[authKey].presentedId,
        clientAuthenticated: req[authKey].authenticated,
        redirectUri: ib.data.redirect_uri,
        codeVerifier: ib.data.code_verifier,
      }

      const c = this.codes.exchange(ib.data.code, ce)
      if (c.err) {
        invalidGrant(res, new Error("Exchanging code", {cause: c.err}))
        return
      }

      to = {
        client_id: req[authKey].clientId,
        client_secret: req[authKey].clientSecret,
        grant_type: ib.data.grant_type,
        code: c.v.code,
        redirect_uri: this.callbackUrl,
        code_verifier: c.v.code_verifier,
      }
      break
    }

    case "refresh_token": {
      const rt = this.authTokens.decodeRefresh(ib.data.refresh_token, req[authKey].presentedId)
      if (rt.err) {
        invalidGrant(res, new Error("Decoding refresh token", {cause: rt.err}))
        return
      }

      to = {
        client_id: req[authKey].clientId,
        client_secret: req[authKey].clientSecret,
        grant_type: ib.data.grant_type,
        refresh_token: rt.v,
      }
      break
    }
    }

    const ct = await this.client.token(to)
    if (ct.err) {
      const err = new Error("Requesting token", {cause: ct.err})
      const [code, er] = proxyError(ct.err, err)
      res.status(code)
      res.json(er)
      return
    }

    // Invalid tokens are not logged, because anyone can send them.
    if (ib.data.grant_type === "refresh_token" && !isSealed("refresh", ib.data.refresh_token)) {
      this.logger.warn("OAuth refresh token issued before the encryption", {
        ...describeRequest(req),
        client: this.clientKind(req[authKey].presentedId),
      })
    }

    const [td] = ct.v

    const tw = this.authTokens.encode(td.access_token, req[authKey].presentedId)
    if (tw.err) {
      const err = new Error("Encoding token", {cause: tw.err})
      const er: ErrorResponse = {
        error: "server_error",
        error_description: errors.format(err),
      }
      res.status(500)
      res.json(er)
      return
    }

    const [tt, tp] = tw.v

    const ob: TokenResponse = {
      access_token: tt,
      token_type: td.token_type,
    }

    if (td.refresh_token) {
      ob.refresh_token = this.authTokens.encodeRefresh(td.refresh_token, req[authKey].presentedId)
    }

    if (td.expires_in && tp.exp) {
      ob.expires_in = Math.min(td.expires_in, tp.exp - tp.iat)
    } else if (td.expires_in) {
      ob.expires_in = td.expires_in
    } else if (tp.exp) {
      ob.expires_in = tp.exp - tp.iat
    }

    res.status(200)
    res.json(ob)
  }

  /**
   * The client must have passed {@link acceptClient}.
   *
   * {@link https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1 | RFC 6749 Reference}
   */
  private rejectAccepted(res: express.Response, o: AcceptedRequest, error: string, err: Error): void {
    if (error === "server_error") {
      res.status(500)
    } else {
      res.status(400)
    }

    if (isRegistered(o.client_id)) {
      this.refuse(res, {...o, registered: true}, error, errorDescription(err))
      return
    }

    const er: ErrorResponse = {
      error,
      error_description: errors.format(err),
    }
    res.json(er)
  }

  /**
   * Anyone can register a redirect URI, so only an application on this computer
   * gets the error automatically. For other addresses the user decides:
   * {@link https://www.rfc-editor.org/rfc/rfc9700#section-4.11.2 | RFC 9700 Reference}
   */
  private refuse(res: express.Response, o: RefusedRequest, error: string, description = ""): void {
    const po: RefusalPageOptions = {
      denied: error === "access_denied",
      reason: description,
    }

    if (o.registered) {
      const u = new URL(o.redirect_uri)

      const q: Record<string, string> = {error, iss: this.issuer}
      if (description) {
        q.error_description = description
      }
      if (o.state) {
        q.state = o.state
      }

      addQuery(u, q)

      if (isLocalRedirectUri(u)) {
        res.redirect(303, u.href)
        return
      }

      po.redirectUri = o.redirect_uri
      po.returnUrl = u.href
    }

    res.set(consentPageHeaders)
    res.send(refusalPage(po))
  }

  /**
   * The client must have passed {@link acceptClient}.
   */
  private encodeState(o: StateRequest, redirectUri: string, consent: string): r.Result<string, Error> {
    const st: State = {
      consent,
      // The client ID contains all registered redirect URIs and is too long.
      client_id_hash: sha256(o.client_id),
      registered: isRegistered(o.client_id),
      redirect_uri: redirectUri,
    }

    if (o.state) {
      st.state = o.state
    }

    if (o.code_challenge) {
      st.code_challenge = o.code_challenge
    }

    const t = this.stateTokens.encode(st)
    if (t.err) {
      return r.error(new Error("Encoding token", {cause: t.err}))
    }

    if (t.v.length > maxStateLength) {
      return r.error(new StateTooLongError("Redirect URI and state are too long"))
    }

    return r.ok(t.v)
  }

  /**
   * The redirect URIs of the shared client ID and of the OAuth applications of
   * users are unknown, so only the consent page protects them.
   */
  private acceptClient(res: express.Response, clientId: string, redirectUri: string): boolean {
    if (!isRegistered(clientId)) {
      return true
    }

    let v: r.Result<string[], Error> = r.error(new InvalidClientIdError("Client registration is disabled"))
    if (this.clientId) {
      v = this.registrations.verify(clientId)
    }

    if (v.err) {
      const err = new Error("Verifying client ID, remove the server from the application and add it again", {cause: v.err})
      const er: ErrorResponse = {
        error: "invalid_client",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return false
    }

    if (!v.v.some((u) => matchRedirectUri(redirectUri, u))) {
      const err = new Error("Redirect URI is not registered for this client")
      const er: ErrorResponse = {
        error: "invalid_request",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return false
    }

    return true
  }

  /**
   * {@link https://www.rfc-editor.org/rfc/rfc8707#section-2 | RFC 8707 Reference}
   */
  private checkResource(resource: string | string[] | undefined, details: RequestDetails): r.Result<void, Error> {
    const a = [resource ?? []].flat().filter((v) => v !== "")

    if (a.length === 0) {
      this.logger.warn("OAuth request without resource", details)
      return r.ok()
    }

    for (const v of a) {
      const c = checkResource(this.issuer, v)
      if (c.err) {
        return r.error(new Error("Checking resource", {cause: c.err}))
      }
    }

    return r.ok()
  }

  private clientKind(clientId: string): ClientKind {
    if (isRegistered(clientId)) {
      return "registered"
    }
    if (this.clientId && clientId === this.clientId) {
      return "shared"
    }
    return "own"
  }
}

// Anyone can send these values, so they must not inflate the log.
const maxDetailLength = 200

type ClientKind = "own" | "registered" | "shared"

type RequestDetails = {
  endpoint: string
  client?: ClientKind
  redirect?: string
  userAgent?: string
}

function describeRequest(req: express.Request, redirectUri?: string): RequestDetails {
  const d: RequestDetails = {
    endpoint: req.baseUrl,
  }

  // The path and the query may contain data of the client.
  const u = r.safeNew(URL, redirectUri ?? "")
  if (!u.err) {
    d.redirect = `${u.v.protocol}//${u.v.host}`.slice(0, maxDetailLength)
  }

  const a = req.headers["user-agent"]
  if (a) {
    d.userAgent = a.slice(0, maxDetailLength)
  }

  return d
}

// ONLYOFFICE Apps responds with an error 500 after the sign-in when the state is
// longer than about 2200 characters.
const maxStateLength = 2048

class StateTooLongError extends Error {
  constructor(...args: ConstructorParameters<typeof Error>) {
    super(...args)
    this.name = "StateTooLongError"
  }
}

type StateRequest = {
  client_id: string
  state?: string | undefined
  code_challenge?: string | undefined
}

type AcceptedRequest = {
  client_id: string
  redirect_uri: string
  state?: string | undefined
}

type RefusedRequest = {
  registered: boolean
  redirect_uri: string
  state?: string | undefined
}

function stateErrorCode(err: Error): string {
  if (errors.as(err, StateTooLongError)) {
    return "invalid_request"
  }
  return "server_error"
}

// Line breaks, quotes and backslashes are not allowed in the description:
// https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1
function errorDescription(err: Error): string {
  let s = ""
  let depth = 0

  // A deeper line is the cause of the previous one, others are separate errors.
  for (const l of errors.format(err).split("\n")) {
    const t = l.trimStart()
    const d = l.length - t.length
    if (s) {
      s += d > depth ? ": " : "; "
    }
    s += t
    depth = d
  }

  return s.replace(/[^ !#-[\]-~]/g, "'")
}

// URL.searchParams encodes the whole query again, so a client that compares or
// signs its own query would not recognize it.
function addQuery(u: URL, params: Record<string, string>): void {
  const q = new URLSearchParams(params).toString()
  if (!u.search) {
    u.search = q
    return
  }

  // Both URLSearchParams and URL.search drop one leading "?", which may belong to
  // the client.
  const own = u.search.slice(1).split("&").filter((s) => {
    const [k] = new URLSearchParams(`?${s}`).keys()
    return k === undefined || !Object.hasOwn(params, k)
  })

  u.search = `?${[...own, q].join("&")}`
}

function invalidGrant(res: express.Response, err: Error): void {
  const er: ErrorResponse = {
    error: "invalid_grant",
    error_description: errors.format(err),
  }
  res.status(400)
  res.json(er)
}

function randomToken(): string {
  return crypto.randomBytes(32).toString("base64url")
}

function readCookie(req: express.Request, name: string): string | undefined {
  for (const c of (req.headers.cookie ?? "").split(";")) {
    const [k, v] = c.trim().split("=", 2)
    if (k === name && v) {
      return v
    }
  }
}

function readConsentCookieNames(req: express.Request, prefix: string): string[] {
  const names: string[] = []
  for (const c of (req.headers.cookie ?? "").split(";")) {
    const [k] = c.trim().split("=", 1)
    if (k.startsWith(`${prefix}-`) && /^[\w-]{43}$/.test(k.slice(prefix.length + 1))) {
      names.push(k)
    }
  }
  return names
}

type GuardOptions = {
  methods: string[]
  types: string[]
  capacity: number
  window: number
}

function guard(r: express.Router, o: GuardOptions): void {
  if (o.methods.length !== 0) {
    const er: ErrorResponse = {
      error: "invalid_request",
      error_description: "Method Not Allowed",
    }

    r.use(utilExpress.allowedMethods(o.methods, (_, res) => {
      res.json(er)
    }))
  }

  if (o.types.length !== 0) {
    const er: ErrorResponse = {
      error: "invalid_request",
      error_description: "Unsupported Media Type",
    }

    r.use(utilExpress.supportedMediaTypes(o.types, (_, res) => {
      res.json(er)
    }))
  }

  if (o.capacity && o.window) {
    const er: ErrorResponse = {
      error: "too_many_requests",
      error_description: "Too Many Requests",
    }

    const ro: utilExpress.RateLimitOptions = {
      capacity: o.capacity,
      window: o.window,
    }

    r.use(utilExpress.rateLimit(ro, (_, res) => {
      res.json(er)
    }))
  }
}

declare module "express-serve-static-core" {
  interface Request {
    [authKey]?: Auth
  }
}

const authKey = Symbol("auth")

type Auth = {
  presentedId: string
  clientId: string
  clientSecret: string
  authenticated: boolean
}

const sharedClientIdWarning = "OAuth request with the shared client ID"

type AuthOptions = {
  clientId: string
  clientSecret: string
  logger: ServerLogger
  registrations: ServerRegistrations
}

function auth(o: AuthOptions): express.Handler {
  return (req, res, next) => {
    if (req.headers.authorization) {
      const h = parseBasic(req.headers.authorization)
      if (h.err) {
        const err = new Error("Parsing header", {cause: h.err})
        const er: ErrorResponse = {
          error: "invalid_client",
          error_description: errors.format(err),
        }
        res.set("WWW-Authenticate", 'Basic realm="OAuth"')
        res.status(401)
        res.json(er)
        return
      }

      const b = PartialClientCredentialsSchema.safeParse(req.body)
      if (!b.success) {
        const err = new Error("Parsing body", {cause: b.error})
        const er: ErrorResponse = {
          error: "invalid_request",
          error_description: errors.format(err),
        }
        res.status(400)
        res.json(er)
        return
      }

      if (b.data.client_id || b.data.client_secret) {
        const err = new Error("Multiple authentication methods")
        const er: ErrorResponse = {
          error: "invalid_request",
          error_description: errors.format(err),
        }
        res.status(400)
        res.json(er)
        return
      }

      req[authKey] = {
        presentedId: h.v.client_id,
        clientId: h.v.client_id,
        clientSecret: h.v.client_secret,
        authenticated: true,
      }
      next()
      return
    }

    if (o.clientId) {
      const b = ClientCredentialsSchema.safeParse(req.body)
      if (!b.success) {
        const err = new Error("Parsing body", {cause: b.error})
        const er: ErrorResponse = {
          error: "invalid_request",
          error_description: errors.format(err),
        }
        res.status(400)
        res.json(er)
        return
      }

      if (!b.data.client_secret) {
        let err: Error | undefined

        if (isRegistered(b.data.client_id)) {
          const v = o.registrations.verify(b.data.client_id)
          if (v.err) {
            err = new Error("Verifying client ID", {cause: v.err})
          }
        } else if (b.data.client_id === o.clientId) {
          const u: unknown = req.body.redirect_uri
          o.logger.warn(sharedClientIdWarning, describeRequest(req, typeof u === "string" ? u : undefined))
        } else {
          err = new Error("Client ID mismatch")
        }

        if (err) {
          const er: ErrorResponse = {
            error: "invalid_client",
            error_description: errors.format(err),
          }
          res.set("WWW-Authenticate", 'Basic realm="OAuth"')
          res.status(401)
          res.json(er)
          return
        }

        req[authKey] = {
          presentedId: b.data.client_id,
          clientId: o.clientId,
          clientSecret: o.clientSecret,
          authenticated: false,
        }
        next()
        return
      }

      req[authKey] = {
        presentedId: b.data.client_id,
        clientId: b.data.client_id,
        clientSecret: b.data.client_secret,
        authenticated: true,
      }
      next()
      return
    }

    const b = ClientPasswordSchema.safeParse(req.body)
    if (!b.success) {
      const err = new Error("Parsing body", {cause: b.error})
      const er: ErrorResponse = {
        error: "invalid_request",
        error_description: errors.format(err),
      }
      res.status(400)
      res.json(er)
      return
    }

    req[authKey] = {
      presentedId: b.data.client_id,
      clientId: b.data.client_id,
      clientSecret: b.data.client_secret,
      authenticated: b.data.client_secret !== "",
    }
    next()
  }
}

function parseBasic(h: string): r.Result<ClientPassword, Error> {
  let i = h.indexOf(" ")

  if (i === -1) {
    return r.error(new Error("Malformed header"))
  }

  let v = h.slice(0, i)

  if (!v) {
    return r.error(new Error("No scheme"))
  }

  if (v.toLowerCase() !== "basic") {
    return r.error(new Error("Invalid scheme"))
  }

  v = h.slice(i + 1)

  if (!v) {
    return r.error(new Error("No password"))
  }

  v = Buffer.from(v, "base64").toString()

  i = v.indexOf(":")

  if (i === -1) {
    return r.error(new Error("Malformed password"))
  }

  const x = v.slice(0, i)

  if (!x) {
    return r.error(new Error("No client_id"))
  }

  const y = v.slice(i + 1)

  if (!y) {
    return r.error(new Error("No client_secret"))
  }

  const c: ClientPassword = {
    client_id: x,
    client_secret: y,
  }

  return r.ok(c)
}
