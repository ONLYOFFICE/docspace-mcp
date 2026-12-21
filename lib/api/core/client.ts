/**
 * @module
 * @mergeModuleWith api/core
 */

import * as z from "zod"
import type {Result} from "../../util/result.ts"
import {error, ok, safeAsync, safeNew, safeSync} from "../../util/result.ts"
import {AiService} from "./ai-service.ts"
import {AuthService} from "./auth-service.ts"
import {FilesService} from "./files-service.ts"
import {PeopleService} from "./people-service.ts"
import {
  AiErrorResponseSchema,
  ErrorApiResponseSchema,
  SuccessApiResponseSchema,
  UploadChunkErrorResponseSchema,
  UploadChunkSuccessResponseSchema,
  UploadSessionObjectSchema,
} from "./schemas.ts"

const headerAuth = "Authorization"
const headerApiKey = "Authorization"
const headerAuthToken = "Authorization"
const headerBasicAuth = "Authorization"
const schemaApiKey = "Bearer"
const schemaBasicAuth = "Basic"
const schemaBearerAuth = "Bearer"
const cookieAuthToken = "asc_auth_key"

export type ClientConfig = {
  userAgent: string
  baseUrl: string
  fetch: typeof globalThis.fetch
}

export class Client {
  userAgent: string
  baseUrl: string
  baseFetch: typeof globalThis.fetch

  ai: AiService
  auth: AuthService
  files: FilesService
  people: PeopleService

  constructor(config: ClientConfig) {
    this.userAgent = config.userAgent
    this.baseUrl = config.baseUrl
    this.baseFetch = config.fetch

    this.ai = new AiService(this)
    this.auth = new AuthService(this)
    this.files = new FilesService(this)
    this.people = new PeopleService(this)
  }

  withAuth(h: string): Client {
    const c = this.copy()

    const f = c.baseFetch

    c.baseFetch = async function baseFetch(input, init) {
      if (!(input instanceof Request)) {
        throw new Error("Unsupported input type.")
      }

      input = input.clone()

      const err = safeSync(input.headers.set.bind(input.headers), headerAuth, h)
      if (err.err) {
        throw new Error("Setting authorization header.", {cause: err.err})
      }

      return await f(input, init)
    }

    return c
  }

  withApiKey(k: string): Client {
    const c = this.copy()

    const f = c.baseFetch

    c.baseFetch = async function baseFetch(input, init) {
      if (!(input instanceof Request)) {
        throw new Error("Unsupported input type.")
      }

      input = input.clone()

      const err = injectAuthKey(input, k)
      if (err) {
        throw new Error("Injecting authentication key.", {cause: err})
      }

      return await f(input, init)
    }

    return c
  }

  withAuthToken(t: string): Client {
    const c = this.copy()

    const f = c.baseFetch

    c.baseFetch = async function baseFetch(input, init) {
      if (!(input instanceof Request)) {
        throw new Error("Unsupported input type.")
      }

      input = input.clone()

      const err = injectAuthToken(input, t)
      if (err) {
        throw new Error("Injecting authentication token.", {cause: err})
      }

      return await f(input, init)
    }

    return c
  }

  withBasicAuth(u: string, p: string): Client {
    const c = this.copy()

    const f = c.baseFetch

    c.baseFetch = async function baseFetch(input, init) {
      if (!(input instanceof Request)) {
        throw new Error("Unsupported input type.")
      }

      input = input.clone()

      const err = injectBasicAuth(input, u, p)
      if (err) {
        throw new Error("Injecting basic authentication.", {cause: err})
      }

      return await f(input, init)
    }

    return c
  }

  withBearerAuth(t: () => string): Client {
    const c = this.copy()

    const f = c.baseFetch

    c.baseFetch = async function baseFetch(input, init) {
      if (!(input instanceof Request)) {
        throw new Error("Unsupported input type.")
      }

      input = input.clone()

      const err = injectBearerAuth(input, t())
      if (err) {
        throw new Error("Injecting bearer authentication.", {cause: err})
      }

      return await f(input, init)
    }

    return c
  }

  copy(): Client {
    const config: ClientConfig = {
      userAgent: this.userAgent,
      baseUrl: this.baseUrl,
      fetch: this.baseFetch,
    }
    return new Client(config)
  }

  createUrl(path: string, query?: object): Result<string, Error> {
    if (!this.baseUrl.endsWith("/")) {
      return error(new Error(`Base URL must end with a trailing slash, but ${this.baseUrl} does not.`))
    }

    const u = safeNew(URL, path, this.baseUrl)
    if (u.err) {
      return error(new Error("Creating URL.", {cause: u.err}))
    }

    if (query) {
      const q = new URLSearchParams()

      for (const [k, v] of Object.entries(query)) {
        if (v === undefined) {
          continue
        }

        if (Array.isArray(v)) {
          for (const e of v) {
            q.append(k, e.toString())
          }
          continue
        }

        q.append(k, v.toString())
      }

      const s = q.toString()
      if (s) {
        u.v.search = s
      }
    }

    return ok(u.v.toString())
  }

  createRequest(method: string, url: string, body?: unknown): Result<Request, Error> {
    const c: RequestInit = {
      method,
    }

    if (body !== undefined) {
      const b = safeSync(JSON.stringify, body)
      if (b.err) {
        return error(new Error("Stringifying body.", {cause: b.err}))
      }

      c.body = b.v
    }

    const r = safeNew(Request, url, c)
    if (r.err) {
      return error(new Error("Creating request.", {cause: r.err}))
    }

    const h = safeSync(r.v.headers.set.bind(r.v.headers), "Accept", "application/json")
    if (h.err) {
      return error(new Error("Setting header.", {cause: h.err}))
    }

    if (body !== undefined) {
      const h = safeSync(r.v.headers.set.bind(r.v.headers), "Content-Type", "application/json")
      if (h.err) {
        return error(new Error("Setting header.", {cause: h.err}))
      }
    }

    if (this.userAgent) {
      const h = safeSync(r.v.headers.set.bind(r.v.headers), "User-Agent", this.userAgent)
      if (h.err) {
        return error(new Error("Setting header.", {cause: h.err}))
      }
    }

    return ok(r.v)
  }

  createFormRequest(url: string, body: FormData): Result<Request, Error> {
    const c: RequestInit = {
      body,
      method: "POST",
    }

    const r = safeNew(Request, url, c)
    if (r.err) {
      return error(new Error("Creating request.", {cause: r.err}))
    }

    const h = safeSync(r.v.headers.set.bind(r.v.headers), "Accept", "application/json")
    if (h.err) {
      return error(new Error("Setting header.", {cause: h.err}))
    }

    if (this.userAgent) {
      const h = safeSync(r.v.headers.set.bind(r.v.headers), "User-Agent", this.userAgent)
      if (h.err) {
        return error(new Error("Setting header.", {cause: h.err}))
      }
    }

    return ok(r.v)
  }

  async fetch(req: Request): Promise<Result<[unknown, Response], Error>> {
    const f = await this.bareFetch(req)
    if (f.err) {
      return error(new Error("Making bare fetch.", {cause: f.err}))
    }

    const p = await parseSharedResponse(req, f.v)
    if (p.err) {
      return error(new Error("Parsing response.", {cause: p.err}))
    }

    return ok(p.v)
  }

  /**
   * Fetches a request whose response body is JSON without the response
   * envelope, as the routes of the AI service under api/2.0/ai/ return it.
   */
  async rawFetch(req: Request): Promise<Result<[unknown, Response], Error>> {
    const f = await this.bareFetch(req)
    if (f.err) {
      return error(new Error("Making bare fetch.", {cause: f.err}))
    }

    const p = await parseRawResponse(req, f.v)
    if (p.err) {
      return error(new Error("Parsing response.", {cause: p.err}))
    }

    return ok(p.v)
  }

  /**
   * Fetches a request whose response has no data, such as 204 No Content.
   */
  async emptyFetch(req: Request): Promise<Result<Response, Error>> {
    const f = await this.bareFetch(req)
    if (f.err) {
      return error(new Error("Making bare fetch.", {cause: f.err}))
    }

    return ok(new Response(req, f.v))
  }

  /**
   * Fetches a request whose response body is the content of a file. The
   * content may itself look like an error response, such as a JSON file with
   * an error field, so only the status code tells an error.
   */
  async fileFetch(req: Request): Promise<Result<Response, Error>> {
    const f = await safeAsync(this.baseFetch, req.clone())
    if (f.err) {
      return error(new Error("Fetching request.", {cause: f.err}))
    }

    const r = new Response(req, f.v)

    if (f.v.status >= 200 && f.v.status <= 299) {
      return ok(r)
    }

    // The file handler answers an error with a short plain text message, but
    // a proxy in front of it may answer with an HTML page.
    let m = f.v.statusText

    const t = await safeAsync(f.v.text.bind(f.v))
    if (!t.err) {
      const s = t.v.trim()
      if (s !== "" && !s.startsWith("<")) {
        m = s.slice(0, 500)
      }
    }

    const e = new ResponseError(r, `${req.method} ${req.url}: ${f.v.status} ${m}`)

    return error(new Error("Checking response.", {cause: e}))
  }

  async bareFetch(req: Request): Promise<Result<globalThis.Response, Error>> {
    const f = await safeAsync(this.baseFetch, req.clone())
    if (f.err) {
      return error(new Error("Fetching request.", {cause: f.err}))
    }

    const c = await checkSharedResponse(req, f.v)
    if (c) {
      return error(new Error("Checking response.", {cause: c}))
    }

    return ok(f.v)
  }
}

function injectAuthKey(input: Request, k: string): Error | undefined {
  const h = safeSync(input.headers.set.bind(input.headers), headerApiKey, `${schemaApiKey} ${k}`)
  if (h.err) {
    return new Error("Setting header.", {cause: h.err})
  }
}

function injectAuthToken(input: Request, t: string): Error | undefined {
  let h = safeSync(input.headers.set.bind(input.headers), headerAuthToken, t)
  if (h.err) {
    return new Error("Setting header.", {cause: h.err})
  }

  const p = `${cookieAuthToken}=${t}`

  let c = input.headers.get("Cookie")

  if (c === null) {
    c = p
  } else {
    c = `${c}; ${p}`
  }

  h = safeSync(input.headers.set.bind(input.headers), "Cookie", c)
  if (h.err) {
    return new Error("Setting header.", {cause: h.err})
  }
}

function injectBasicAuth(input: Request, u: string, p: string): Error | undefined {
  const v = Buffer.from(`${u}:${p}`, "utf8").toString("base64")

  const h = safeSync(input.headers.set.bind(input.headers), headerBasicAuth, `${schemaBasicAuth} ${v}`)
  if (h.err) {
    return new Error("Setting header.", {cause: h.err})
  }
}

function injectBearerAuth(input: Request, t: string): Error | undefined {
  const h = safeSync(input.headers.set.bind(input.headers), headerAuthToken, `${schemaBearerAuth} ${t}`)
  if (h.err) {
    return new Error("Setting header.", {cause: h.err})
  }
}

export class Response {
  request: Request
  response: globalThis.Response

  constructor(request: Request, response: globalThis.Response) {
    this.request = request
    this.response = response
  }
}

export class ResponseError extends Error {
  response: Response

  constructor(response: Response, message: string) {
    super(message)
    this.name = "ResponseError"
    this.response = response
  }
}

const SuccessResponseSchema = z.
  union([
    SuccessApiResponseSchema,
    UploadChunkSuccessResponseSchema,
  ]).
  transform((o) => {
    const t: {
      data: unknown
    } = {
      data: undefined,
    }

    switch (true) {
    case "response" in o: {
      const u = UploadSessionObjectSchema.safeParse(o.response)
      if (u.success) {
        t.data = u.data.data
      } else {
        t.data = o.response
      }
      break
    }

    case "data" in o:
      t.data = o.data
      break

    // no default
    }

    return t
  })

const ErrorResponseSchema = z.
  union([
    ErrorApiResponseSchema,
    UploadChunkErrorResponseSchema,
    AiErrorResponseSchema,
  ]).
  transform((o) => {
    const t: {
      message: string
      statusCode?: number
    } = {
      message: "",
    }

    if ("statusCode" in o) {
      t.statusCode = o.statusCode
    }

    switch (true) {
    case "error" in o && typeof o.error === "string":
      t.message = o.error
      if ("providerMessage" in o && o.providerMessage) {
        t.message += `: ${o.providerMessage}`
      }
      break

    case "error" in o && typeof o.error === "object":
      t.message = o.error.message
      break

    case "message" in o:
      t.message = o.message
      break

    // no default
    }

    return t
  })

export async function checkSharedResponse(req: Request, res: globalThis.Response): Promise<Error | undefined> {
  // ONLYOFFICE Apps does not always respect HTTP status codes. Even when it returns
  // HTTP 2xx, it may still include an error in the response body. Therefore,
  // try to first parse the response body for errors before checking the status
  // codes.

  const err = await (async(): Promise<Error> => {
    const c = safeSync(res.clone.bind(res))
    if (c.err) {
      return new Error("Cloning response.", {cause: c.err})
    }

    const b = await safeAsync(c.v.json.bind(c.v))
    if (b.err) {
      return new Error("Parsing response body.", {cause: b.err})
    }

    const s = ErrorResponseSchema.safeParse(b.v)
    if (!s.success) {
      return new Error("Parsing error response.", {cause: s.error})
    }

    const r = new Response(req, res)

    let st = String(res.status)

    // An HTTP 2xx status does not describe an error in the body, so take the
    // status from the response envelope, or say that the portal refused the
    // request, as the chunked uploader does when it rejects a file.
    if (res.status >= 200 && res.status <= 299) {
      const sc = s.data.statusCode
      if (sc !== undefined && sc >= 400) {
        st = String(sc)
      } else {
        st = "refused by the portal:"
      }
    }

    const m = `${req.method} ${req.url}: ${st} ${s.data.message}`
    const e = new ResponseError(r, m)

    return e
  })()

  if (err instanceof ResponseError) {
    return err
  }

  if (res.status >= 200 && res.status <= 299) {
    return
  }

  const r = new Response(req, res)
  const m = `${req.method} ${req.url}: ${res.status} ${res.statusText}`
  const e = new ResponseError(r, m)

  return e
}

export async function parseSharedResponse(req: Request, res: globalThis.Response): Promise<Result<[unknown, Response], Error>> {
  const c = safeSync(res.clone.bind(res))
  if (c.err) {
    return error(new Error("Cloning response.", {cause: c.err}))
  }

  const b = await safeAsync(c.v.json.bind(c.v))
  if (b.err) {
    return error(new Error("Parsing response body.", {cause: b.err}))
  }

  const s = SuccessResponseSchema.safeParse(b.v)
  if (!s.success) {
    return error(new Error("Parsing success response.", {cause: s.error}))
  }

  const r = new Response(req, res)
  return ok([s.data.data, r])
}

export async function parseRawResponse(req: Request, res: globalThis.Response): Promise<Result<[unknown, Response], Error>> {
  const c = safeSync(res.clone.bind(res))
  if (c.err) {
    return error(new Error("Cloning response.", {cause: c.err}))
  }

  const b = await safeAsync(c.v.json.bind(c.v))
  if (b.err) {
    return error(new Error("Parsing response body.", {cause: b.err}))
  }

  const r = new Response(req, res)
  return ok([b.v, r])
}
