/**
 * @module test
 */

import assert from "node:assert/strict"
import crypto from "node:crypto"
import http from "node:http"
import type net from "node:net"
import test from "node:test"
import timers from "node:timers/promises"
import jwt from "jsonwebtoken"
import logfmt from "logfmt"
import * as meta from "../lib/meta.ts"
import type {SealPurpose} from "../lib/oauth.ts"
import {Codes, Sealer, matchRedirectUri, sha256} from "../lib/oauth.ts"
import * as r from "../lib/util/result.ts"
import type {AsyncRequestListener, SetupBinOptions} from "./util.ts"
import {
  Deferred,
  inDelta,
  isUuid,
  onRequest,
  parseFetchLocation,
  randomAddress,
  readFetchJson,
  readFetchText,
  readHttpForm,
  readHttpJson,
  sendJson,
  setupBin,
  setupHttp,
} from "./util.ts"

// todo: client.ts
// upstream can respond with invalid JSON

// todo: errors
// some error_descriptions have broken tabulation
// some error_descriptions are not informative

// todo: req.method, req.url

async function setup(t: test.TestContext, e: object, onStdout?: (s: string) => void): Promise<net.AddressInfo> {
  const a = await randomAddress()
  assert.ok(a.err === undefined)

  const o: SetupBinOptions = {
    host: a.v.address,
    port: a.v.port,
    env: {
      DOCSPACE_TRANSPORT: "http",
      DOCSPACE_HOST: a.v.address,
      DOCSPACE_PORT: `${a.v.port}`,
      DOCSPACE_OAUTH_BASE_URL: "http://localhost/",
      DOCSPACE_SERVER_ALLOWED_HOSTNAMES: `[${a.v.address}]`,
      DOCSPACE_SERVER_BASE_URL: `http://[${a.v.address}]:${a.v.port}/`,
      DOCSPACE_REQUEST_QUERY: "0", // todo: questionable
      DOCSPACE_REQUEST_AUTHORIZATION_HEADER: "",
      DOCSPACE_REQUEST_HEADER_PREFIX: "",
      DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY: "zzz",
      DOCSPACE_OAUTH_STATE_TOKEN_SECRET_KEY: "yyy",
      ...e,
    },
  }

  if (onStdout) {
    o.onStdout = onStdout
  }

  await setupBin(t, o)

  return a.v
}

function withAuth(fetch: typeof globalThis.fetch): typeof globalThis.fetch {
  return async(input, init) => {
    if (!(input instanceof URL)) {
      throw new Error("Input is not URL")
    }

    if (!init) {
      throw new Error("Init is missing")
    }

    if (init.headers) {
      if (Array.isArray(init.headers) || init.headers instanceof Headers) {
        throw new Error("Headers are not object")
      }

      init.headers = {...init.headers}
    } else {
      init.headers = {}
    }

    let s = ""

    for (const c of "basic") {
      if (Math.random() < 0.5) {
        s += c.toLowerCase()
      } else {
        s += c.toUpperCase()
      }
    }

    const p = Buffer.from("xxx:yyy").toString("base64")

    init.headers.Authorization = `${s} ${p}`

    return await fetch(input, init)
  }
}

async function sendAccessToken(_: Parameters<http.RequestListener>[0], res: Parameters<http.RequestListener>[1]): Promise<string> {
  const o: jwt.SignOptions = {
    algorithm: "none",
  }

  const t = r.safeSync(jwt.sign, {}, "", o)
  assert.ok(t.err === undefined)

  const b: object = {
    access_token: t.v,
    token_type: "test",
  }

  const s = await sendJson(res, 200, b)
  assert.ok(s.err === undefined)

  return t.v
}

async function requestAccessToken(a: net.AddressInfo): Promise<string> {
  const u = r.safeNew(URL, "/oauth/token", `http://[${a.address}]:${a.port}/`)
  assert.ok(u.err === undefined)

  const f = new URLSearchParams()

  f.set("grant_type", "authorization_code")
  f.set("code", await requestCode(a))
  f.set("redirect_uri", "http://localhost:8030")

  const i: RequestInit = {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: f.toString(),
  }

  const fetch = withAuth(globalThis.fetch)

  const res = await r.safeAsync(fetch, u.v, i)
  assert.ok(res.err === undefined)

  assert.ok(res.v.status === 200)

  const b = await readFetchJson(res.v)
  assert.ok(b.err === undefined)

  assert.ok(b.v && typeof b.v === "object")
  assert.ok("access_token" in b.v && typeof b.v.access_token === "string")

  return b.v.access_token
}

function endpoint(a: net.AddressInfo, path: string): URL {
  return new URL(path, `http://[${a.address}]:${a.port}/`)
}

function readCookies(res: Response): string {
  return res.headers.getSetCookie().map((c) => c.split(";", 1)[0]).join("; ")
}

function readFields(html: string): Record<string, string> {
  const f: Record<string, string> = {}
  for (const m of html.matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)">/g)) {
    f[m[1]] = m[2].replaceAll(/&#(\d+);/g, (_, c: string) => String.fromCharCode(Number(c)))
  }
  return f
}

type ConsentForm = {
  cookie: string
  fields: Record<string, string>
}

async function requestConsentForm(a: net.AddressInfo, q: URLSearchParams, cookie = ""): Promise<ConsentForm> {
  const u = endpoint(a, "/oauth/authorize")

  u.searchParams.set("response_type", "code")
  u.searchParams.set("client_id", "xxx")
  u.searchParams.set("redirect_uri", "http://localhost:8030")

  for (const [k, v] of q.entries()) {
    u.searchParams.set(k, v)
  }

  const res = await fetch(u, {headers: {Cookie: cookie}, redirect: "manual"})
  assert.equal(res.status, 200)

  return {
    cookie: readCookies(res) || cookie,
    fields: readFields(await res.text()),
  }
}

async function submitConsent(a: net.AddressInfo, f: ConsentForm, decision: string): Promise<Response> {
  const i: RequestInit = {
    method: "POST",
    headers: {
      Cookie: f.cookie,
    },
    body: new URLSearchParams({...f.fields, decision}),
    redirect: "manual",
  }

  return await fetch(endpoint(a, "/oauth/consent"), i)
}

type Approval = {
  state: string
  challenge: string
  cookie: string
}

async function approve(a: net.AddressInfo, q: URLSearchParams): Promise<Approval> {
  const res = await submitConsent(a, await requestConsentForm(a, q), "allow")
  assert.equal(res.status, 303)

  const l = parseFetchLocation(res)
  assert.ok(l.err === undefined)

  const s = l.v.searchParams.get("state")
  assert.ok(s)

  const h = l.v.searchParams.get("code_challenge")
  assert.ok(h)

  return {
    state: s,
    challenge: h,
    cookie: readCookies(res),
  }
}

async function requestState(a: net.AddressInfo, q: URLSearchParams): Promise<string> {
  return (await approve(a, q)).state
}

async function requestCallback(a: net.AddressInfo, state: string, cookie: string, code = "vvv"): Promise<Response> {
  const u = endpoint(a, "/oauth/callback")

  u.searchParams.set("code", code)
  u.searchParams.set("state", state)

  return await fetch(u, {headers: {Cookie: cookie}, redirect: "manual"})
}

async function requestRegister(a: net.AddressInfo, body: object): Promise<Response> {
  const i: RequestInit = {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  }

  return await fetch(endpoint(a, "/oauth/register"), i)
}

async function requestClientId(a: net.AddressInfo, redirects: string[]): Promise<string> {
  const res = await requestRegister(a, {redirect_uris: redirects})
  assert.equal(res.status, 201)

  const b = await res.json() as {client_id: string}
  return b.client_id
}

async function requestError(a: net.AddressInfo, state: string, cookie: string, error: string): Promise<Response> {
  const u = endpoint(a, "/oauth/callback")

  u.searchParams.set("error", error)
  u.searchParams.set("state", state)

  return await fetch(u, {headers: {Cookie: cookie}, redirect: "manual"})
}

type CodeOptions = {
  query?: Record<string, string>
  code?: string
}

async function requestCode(a: net.AddressInfo, o: CodeOptions = {}): Promise<string> {
  const p = await approve(a, new URLSearchParams(o.query))
  const res = await requestCallback(a, p.state, p.cookie, o.code)
  assert.equal(res.status, 302)

  const l = parseFetchLocation(res)
  assert.ok(l.err === undefined)

  const c = l.v.searchParams.get("code")
  assert.ok(c)

  return c
}

const foreignResources: string[] = [
  "https://attacker.example/mcp",
  "//attacker.example/mcp",
  "/other",
  "/mcp/other",
  "/mcp#",
  "/mcp#fragment",
  "invalid",
]

const ownResources: string[] = [
  "",
  "/",
  "/mcp",
  "/mcp/",
  "/MCP",
  "/mcp?toolsets=files",
  "/sse",
]

function resolveResource(a: net.AddressInfo, v: string): string {
  if (v === "" || v.startsWith("/") && !v.startsWith("//")) {
    return `http://[${a.address}]:${a.port}${v}`
  }
  return v
}

async function requestAuthorize(a: net.AddressInfo, redirect: string, resources: string[]): Promise<Response> {
  const u = new URL("/oauth/authorize", `http://[${a.address}]:${a.port}/`)

  u.searchParams.set("response_type", "code")
  u.searchParams.set("client_id", "xxx")
  u.searchParams.set("redirect_uri", redirect)

  for (const v of resources) {
    u.searchParams.append("resource", v)
  }

  return await fetch(u, {redirect: "manual"})
}

async function requestToken(a: net.AddressInfo, grant: Record<string, string>, resources: string[]): Promise<Response> {
  const f = new URLSearchParams(grant)

  for (const v of resources) {
    f.append("resource", v)
  }

  const i: RequestInit = {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: f.toString(),
  }

  return await withAuth(globalThis.fetch)(new URL("/oauth/token", `http://[${a.address}]:${a.port}/`), i)
}

async function checkError(res: Response, error: string, status = 400): Promise<void> {
  assert.equal(res.status, status)
  assert.equal(res.headers.get("Location"), null)

  const b = await readFetchJson(res)
  assert.ok(b.err === undefined)
  assert.partialDeepStrictEqual(b.v, {error})
}

async function checkErrorPage(res: Response, error: string): Promise<string> {
  assert.equal(res.status, 400)
  assert.equal(res.headers.get("Location"), null)
  assert.ok(res.headers.get("Content-Security-Policy"))

  const b = await res.text()
  assert.ok(b.includes("Sign-in failed"))

  const h = /<a href="([^"]*)">/.exec(b)
  assert.ok(h)
  assert.ok(h[1].includes(`error=${error}&#38;`), h[1])

  return b
}

function checkJwtAlg(t: string, alg: jwt.Algorithm, k: string): void {
  if (alg === "none") {
    const o: jwt.DecodeOptions = {
      complete: true,
    }

    const decode = jwt.decode as (t: string, o: jwt.DecodeOptions) => jwt.Jwt | null

    const j = decode(t, o)
    assert.ok(j)

    const h: object = {
      alg,
      typ: "JWT",
    }

    assert.deepEqual(j.header, h)

    assert.ok(j.signature.length === 0)
  } else {
    const o: jwt.VerifyOptions = {
      algorithms: [alg],
      complete: true,
      ignoreExpiration: true,
      ignoreNotBefore: true,
    }

    const verify = jwt.verify as (t: string, k: string, o: jwt.VerifyOptions) => jwt.Jwt

    const j = r.safeSync(verify, t, k, o)
    assert.ok(j.err === undefined)

    const h: object = {
      alg,
      typ: "JWT",
    }

    assert.deepEqual(j.v.header, h)

    assert.ok(j.v.signature.length !== 0)
  }
}

function sealer(a: net.AddressInfo): Sealer {
  return new Sealer({secretKey: "zzz", audience: `http://[${a.address}]:${a.port}`})
}

function sealedToken(tkn: string, clientId: string): object {
  return {tkn, client_id_hash: crypto.createHash("sha256").update(clientId).digest("base64url")}
}

function sealRefresh(s: Sealer, tkn: string, clientId: string): string {
  return s.seal("refresh", JSON.stringify(sealedToken(tkn, clientId)))
}

function openSealed(a: net.AddressInfo, p: SealPurpose, t: string): string {
  const v = sealer(a).open(p, t)
  assert.ok(v.err === undefined)
  return v.v
}

function deriveKey(s: string, i: string): string {
  return Buffer.from(crypto.hkdfSync("sha256", s, "", i, 32)).toString("base64url")
}

function checkJwtTtl(t: string, ttl: number): void {
  const o: jwt.DecodeOptions = {
    complete: true,
  }

  const decode = jwt.decode as (t: string, o: jwt.DecodeOptions) => jwt.Jwt | null

  const j = decode(t, o)
  assert.ok(j)

  assert.ok(typeof j.payload === "object")

  const now = Date.now()

  if (ttl) {
    assert.ok(j.payload.exp && inDelta(j.payload.exp * 1000, now + ttl, 3000))
  } else {
    assert.ok(!("exp" in j.payload))
  }

  assert.ok(j.payload.nbf && inDelta(j.payload.nbf * 1000, now, 3000))
  assert.ok(j.payload.iat && inDelta(j.payload.iat * 1000, now, 3000))
}

function checkJwtPayload(t: string, p: object): void {
  const o: jwt.DecodeOptions = {
    complete: true,
  }

  const decode = jwt.decode as (t: string, o: jwt.DecodeOptions) => jwt.Jwt | null

  const j = decode(t, o)
  assert.ok(j)

  assert.partialDeepStrictEqual(j.payload, p)
}

type TestAllowedHostnamesOptions = {
  env: object
  method: string
  path: string
}

function testAllowedHostnames(o: TestAllowedHostnamesOptions): void {
  const request = async(a: net.AddressInfo, h: string): Promise<http.IncomingMessage> => {
    const headers: Record<string, string> = {
      Host: h,
    }

    if (o.method === "POST") {
      headers["Content-Type"] = "application/x-www-form-urlencoded"
      headers["Content-Length"] = "0"
    }

    const ro: http.RequestOptions = {
      headers,
      host: a.address,
      method: o.method,
      path: o.path,
      port: a.port,
      setHost: false,
    }

    const p = new Promise<r.Result<http.IncomingMessage, Error>>((resolve) => {
      const req = http.request(ro, (res) => {
        resolve(r.ok(res))
      })

      req.on("error", (err) => {
        resolve(r.error(err))
      })

      req.end()
    })

    const w = await p
    assert.ok(w.err === undefined)

    return w.v
  }

  const ta: string[] = [
    "localhost",
    "127.0.0.1",
    "[::1]",
  ]

  void test.suite("allowed hostnames", () => {
    void test.suite("allows request with default allowed hostnames", () => {
      for (const tt of ta) {
        void test(tt, async(t) => {
          const e: object = {
            ...o.env,
            DOCSPACE_SERVER_ALLOWED_HOSTNAMES: undefined,
          }

          const a = await setup(t, e)

          const res = await request(a, tt)

          assert.ok(res.statusCode !== 403)
        })
      }
    })

    void test.suite("allows request when Host matches custom allowed hostname", () => {
      for (const tt of ta) {
        void test(tt, async(t) => {
          const e: object = {
            ...o.env,
            DOCSPACE_SERVER_ALLOWED_HOSTNAMES: tt,
          }

          const a = await setup(t, e)

          const res = await request(a, tt)

          assert.ok(res.statusCode !== 403)
        })
      }
    })

    void test.suite("allows request when Host matches one of multiple allowed hostnames", () => {
      for (const tt of ta) {
        void test(tt, async(t) => {
          const e: object = {
            ...o.env,
            DOCSPACE_SERVER_ALLOWED_HOSTNAMES: ta.join(","),
          }

          const a = await setup(t, e)

          const res = await request(a, tt)

          assert.ok(res.statusCode !== 403)
        })
      }
    })

    void test.suite("allows request when Host includes port with allowed hostname", () => {
      for (const tt of ta) {
        void test(tt, async(t) => {
          const e: object = {
            ...o.env,
            DOCSPACE_SERVER_ALLOWED_HOSTNAMES: tt,
          }

          const a = await setup(t, e)

          const res = await request(a, `${tt}:8080`)

          assert.ok(res.statusCode !== 403)
        })
      }
    })

    void test("allows any request when allowed hostnames list is empty", async(t) => {
      const e: object = {
        ...o.env,
        DOCSPACE_SERVER_ALLOWED_HOSTNAMES: "",
      }

      const a = await setup(t, e)

      const res = await request(a, "evil.com")

      assert.ok(res.statusCode !== 403)
    })

    void test("blocks request when Host header is missing", async(t) => {
      const e: object = {
        ...o.env,
        DOCSPACE_SERVER_ALLOWED_HOSTNAMES: "localhost",
      }

      const a = await setup(t, e)

      const res = await request(a, "")

      assert.ok(res.statusCode === 403)

      const ab = await readHttpJson(res)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "invalid_request",
        error_description: "Host header is missing",
      }

      assert.deepEqual(ab.v, eb)
    })

    void test("blocks request with malformed Host header", async(t) => {
      const e: object = {
        ...o.env,
        DOCSPACE_SERVER_ALLOWED_HOSTNAMES: "localhost",
      }

      const a = await setup(t, e)

      const res = await request(a, "invalid host")

      assert.ok(res.statusCode === 403)

      const ab = await readHttpJson(res)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "invalid_request",
        error_description: "Parsing Host header\n" +
          "\tInvalid URL",
      }

      assert.deepEqual(ab.v, eb)
    })

    void test("blocks request when Host not in allowed list", async(t) => {
      const e: object = {
        ...o.env,
        DOCSPACE_SERVER_ALLOWED_HOSTNAMES: "localhost",
      }

      const a = await setup(t, e)

      const res = await request(a, "evil.com")

      assert.ok(res.statusCode === 403)

      const ab = await readHttpJson(res)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "invalid_request",
        error_description: "Hostname evil.com is not allowed",
      }

      assert.deepEqual(ab.v, eb)
    })
  })
}

type TestCorsOptions = {
  env: object
  method: string
  path: string
}

function testCors(o: TestCorsOptions): void {
  const check = (res: Response, ha: [string, string[]][]): void => {
    assert.ok(res.status === 204)

    for (const [k, v] of ha) {
      const h = res.headers.get(k)
      assert.ok(h)

      const a = h.split(",")

      for (let i = 0; i < a.length; i += 1) {
        a[i] = a[i].trim()
      }

      for (const e of v) {
        assert.ok(a.includes(e))
      }
    }
  }

  void test.suite("cors", () => {
    const wh: [string, string[]][] = [
      ["Access-Control-Allow-Origin", ["*"]],
      ["Access-Control-Max-Age", ["86400"]],
      ["Content-Length", ["0"]],
    ]

    if (o.path.startsWith("/.well-known")) {
      wh.push(["Access-Control-Allow-Methods", ["GET"]])
      wh.push(["Vary", ["Access-Control-Request-Headers"]])
    } else if (o.path.startsWith("/oauth")) {
      wh.push(["Access-Control-Allow-Headers", ["Authorization", "Content-Type"]])
      wh.push(["Access-Control-Allow-Methods", ["GET", "POST"]])
      wh.push(["Access-Control-Expose-Headers", ["WWW-Authenticate"]])
    }

    void test("allows any origin by default", async(t) => {
      const a = await setup(t, o.env)

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const i: RequestInit = {
        method: "OPTIONS",
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      check(res.v, wh)
    })

    void test("allows any origin when explicitly set to wildcard", async(t) => {
      const e: object = {
        ...o.env,
        DOCSPACE_SERVER_CORS_OAUTH_ORIGIN: "*",
      }

      const a = await setup(t, e)

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const i: RequestInit = {
        method: "OPTIONS",
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      check(res.v, wh)
    })

    void test("allows any origin when wildcard is in origin list", async(t) => {
      const e: object = {
        ...o.env,
        DOCSPACE_SERVER_CORS_OAUTH_ORIGIN: "*,http://localhost",
      }

      const a = await setup(t, e)

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      let i: RequestInit = {
        method: "OPTIONS",
      }

      let res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      check(res.v, wh)

      i = {
        method: "OPTIONS",
        headers: {
          Origin: "http://localhost",
        },
      }

      res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      check(res.v, wh)
    })

    const rh: [string, string[]][] = [
      ["Access-Control-Max-Age", ["86400"]],
      ["Content-Length", ["0"]],
    ]

    if (o.path.startsWith("/.well-known")) {
      rh.push(["Access-Control-Allow-Methods", ["GET"]])
      rh.push(["Vary", ["Origin", "Access-Control-Request-Headers"]])
    } else if (o.path.startsWith("/oauth")) {
      rh.push(["Access-Control-Allow-Headers", ["Authorization", "Content-Type"]])
      rh.push(["Access-Control-Allow-Methods", ["GET", "POST"]])
      rh.push(["Access-Control-Expose-Headers", ["WWW-Authenticate"]])
      rh.push(["Vary", ["Origin"]])
    }

    void test("allows single configured origin", async(t) => {
      const e: object = {
        ...o.env,
        DOCSPACE_SERVER_CORS_OAUTH_ORIGIN: "http://localhost",
      }

      const a = await setup(t, e)

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      let i: RequestInit = {
        method: "OPTIONS",
      }

      let res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      check(res.v, rh)

      i = {
        method: "OPTIONS",
        headers: {
          Origin: "http://localhost",
        },
      }

      res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      check(res.v, rh)

      assert.ok(res.v.headers.get("Access-Control-Allow-Origin") === "http://localhost")
    })

    void test("allows multiple configured origins", async(t) => {
      const e: object = {
        ...o.env,
        DOCSPACE_SERVER_CORS_OAUTH_ORIGIN: "http://localhost:8001,http://localhost:8002",
      }

      const a = await setup(t, e)

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      let i: RequestInit = {
        method: "OPTIONS",
      }

      let res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      check(res.v, rh)

      i = {
        method: "OPTIONS",
        headers: {
          Origin: "http://localhost:8001",
        },
      }

      res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      check(res.v, rh)

      assert.ok(res.v.headers.get("Access-Control-Allow-Origin") === "http://localhost:8001")

      i = {
        method: "OPTIONS",
        headers: {
          Origin: "http://localhost:8002",
        },
      }

      res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      check(res.v, rh)

      assert.ok(res.v.headers.get("Access-Control-Allow-Origin") === "http://localhost:8002")
    })

    const ca: [string, string[]][] = [
      ["Access-Control-Allow-Origin", ["*"]],
      ["Access-Control-Max-Age", ["3600"]],
      ["Content-Length", ["0"]],
    ]

    if (o.path.startsWith("/.well-known")) {
      ca.push(["Access-Control-Allow-Methods", ["GET"]])
      ca.push(["Vary", ["Access-Control-Request-Headers"]])
    } else if (o.path.startsWith("/oauth")) {
      ca.push(["Access-Control-Allow-Headers", ["Authorization", "Content-Type"]])
      ca.push(["Access-Control-Allow-Methods", ["GET", "POST"]])
      ca.push(["Access-Control-Expose-Headers", ["WWW-Authenticate"]])
    }

    void test("respects custom max age setting", async(t) => {
      const e: object = {
        ...o.env,
        DOCSPACE_SERVER_CORS_OAUTH_MAX_AGE: "3600000",
      }

      const a = await setup(t, e)

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const i: RequestInit = {
        method: "OPTIONS",
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      check(res.v, ca)
    })

    void test("returns error for OPTIONS preflight when cors is disabled", async(t) => {
      const e: object = {
        ...o.env,
        DOCSPACE_SERVER_CORS_OAUTH_ORIGIN: "",
      }

      const a = await setup(t, e)

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const i: RequestInit = {
        method: "OPTIONS",
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      assert.ok(res.v.status !== 204)

      assert.ok(res.v.headers.get("Allow") === o.method)
    })
  })
}

type TestMethodNotAllowedOptions = {
  env: object
  path: string
  allowed: string
}

function testMethodNotAllowed(o: TestMethodNotAllowedOptions): void {
  void test.suite("method not allowed", () => {
    const ta: string[] = [
      "DELETE",
      "GET",
      "PATCH",
      "POST",
      "PUT",
    ]

    for (const tt of ta) {
      if (tt !== o.allowed) {
        void test(`method ${tt} not allowed`, async(t) => {
          const a = await setup(t, o.env)

          const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
          assert.ok(u.err === undefined)

          const i: RequestInit = {
            method: tt,
          }

          const res = await r.safeAsync(fetch, u.v, i)
          assert.ok(res.err === undefined)

          assert.ok(res.v.status === 405)

          const ab = await readFetchJson(res.v)
          assert.ok(ab.err === undefined)

          const eb: object = {
            error: "invalid_request",
            error_description: "Method Not Allowed",
          }

          assert.deepEqual(ab.v, eb)
        })
      }
    }
  })
}

type TestUnsupportedMediaTypeOptions = {
  env: object
  method: string
  path: string
}

function testUnsupportedMediaType(o: TestUnsupportedMediaTypeOptions): void {
  const check = async(res: Response): Promise<void> => {
    assert.ok(res.status === 415)

    const ab = await readFetchJson(res)
    assert.ok(ab.err === undefined)

    const eb: object = {
      error: "invalid_request",
      error_description: "Unsupported Media Type",
    }

    assert.deepEqual(ab.v, eb)
  }

  void test.suite("unsupported media type", () => {
    void test("rejects request with unsupported Content-Type header", async(t) => {
      const a = await setup(t, o.env)

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const i: RequestInit = {
        method: o.method,
        headers: {
          "Content-Type": "application/text",
        },
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      await check(res.v)
    })

    void test("rejects request without Content-Type header", async(t) => {
      const a = await setup(t, o.env)

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const i: RequestInit = {
        method: o.method,
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      await check(res.v)
    })
  })
}

type TestRateLimitOptions = {
  corsDisabled?: boolean
  env: object
  method: string
  path: string
  contentType: string
  defaultCapacity: number
  defaultWindow: number
  capacityEnv: string
  windowEnv: string
}

function testRateLimit(o: TestRateLimitOptions): void {
  const {corsDisabled} = o

  const request = async(a: net.AddressInfo): Promise<Response> => {
    const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
    assert.ok(u.err === undefined)

    const i: RequestInit = {
      method: o.method,
    }

    if (o.contentType) {
      i.headers = {
        "Content-Type": o.contentType,
      }
    }

    const res = await r.safeAsync(fetch, u.v, i)
    assert.ok(res.err === undefined)

    return res.v
  }

  type checkOptions = {
    limit: string | null
    policy: string | null
    remaining: string | null
    reset: string | null
    after: string | null
  }

  const check = (h: Headers, o: checkOptions): void => {
    const eh = h.get("Access-Control-Expose-Headers")

    if (corsDisabled) {
      assert.equal(eh, null)
    } else {
      assert.ok(eh)

      const aa = eh.split(",")

      const ea: string[] = [
        "RateLimit-Limit",
        "RateLimit-Policy",
        "RateLimit-Remaining",
        "RateLimit-Reset",
        "Retry-After",
      ]

      for (const h of ea) {
        assert.ok(aa.includes(h))
      }
    }

    assert.ok(h.get("RateLimit-Limit") === o.limit)
    assert.ok(h.get("RateLimit-Policy") === o.policy)
    assert.ok(h.get("RateLimit-Remaining") === o.remaining)
    assert.ok(h.get("RateLimit-Reset") === o.reset)
    assert.ok(h.get("Retry-After") === o.after)
  }

  void test.suite("rate limit", () => {
    void test("applies default rate limit headers", async(t) => {
      const a = await setup(t, o.env)

      const res = await request(a)

      const co: checkOptions = {
        limit: `${o.defaultCapacity}`,
        policy: `${o.defaultCapacity};w=${o.defaultWindow / 1000}`,
        remaining: `${o.defaultCapacity - 1}`,
        reset: `${o.defaultWindow / 1000}`,
        after: null,
      }

      check(res.headers, co)
    })

    void test("applies custom rate limit headers", async(t) => {
      const e: object = {
        ...o.env,
        [o.capacityEnv]: "100",
        [o.windowEnv]: "30000",
      }

      const a = await setup(t, e)

      const res = await request(a)

      const co: checkOptions = {
        limit: "100",
        policy: "100;w=30",
        remaining: "99",
        reset: "30",
        after: null,
      }

      check(res.headers, co)
    })

    void test("omits rate limit headers when disabled", async(t) => {
      const e: object = {
        ...o.env,
        [o.capacityEnv]: "0",
        [o.windowEnv]: "0",
      }

      const a = await setup(t, e)

      const res = await request(a)

      const co: checkOptions = {
        limit: null,
        policy: null,
        remaining: null,
        reset: null,
        after: null,
      }

      check(res.headers, co)
    })

    void test("blocks request after exceeding rate limit", async(t) => {
      const e: object = {
        ...o.env,
        [o.capacityEnv]: "1",
        [o.windowEnv]: "60000",
      }

      const a = await setup(t, e)

      let res = await request(a)

      let co: checkOptions = {
        limit: "1",
        policy: "1;w=60",
        remaining: "0",
        reset: "60",
        after: null,
      }

      check(res.headers, co)

      res = await request(a)

      co = {
        limit: "1",
        policy: "1;w=60",
        remaining: "0",
        reset: "60",
        after: "60",
      }

      assert.ok(res.status === 429)

      check(res.headers, co)

      const ab = await readFetchJson(res)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "too_many_requests",
        error_description: "Too Many Requests",
      }

      assert.deepEqual(ab.v, eb)
    })
  })
}

type TestClientAuthErrorHandlingOptions = {
  path: string
}

function testClientAuthErrorHandling(o: TestClientAuthErrorHandlingOptions): void {
  void test.suite("client authentication error handling", () => {
    void test("returns error when Authorization header is malformed", async(t) => {
      const a = await setup(t, {})

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const i: RequestInit = {
        method: "POST",
        headers: {
          "Authorization": "v",
          "Content-Type": "application/x-www-form-urlencoded",
        },
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      assert.ok(res.v.status === 401)

      assert.ok(res.v.headers.get("WWW-Authenticate") === 'Basic realm="OAuth"')

      const ab = await readFetchJson(res.v)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "invalid_client",
        error_description: "Parsing header\n" +
          "\tMalformed header",
      }

      assert.deepEqual(ab.v, eb)
    })

    void test("returns error when Authorization header has invalid scheme", async(t) => {
      const a = await setup(t, {})

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const i: RequestInit = {
        method: "POST",
        headers: {
          "Authorization": "v v",
          "Content-Type": "application/x-www-form-urlencoded",
        },
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      assert.ok(res.v.status === 401)

      assert.ok(res.v.headers.get("WWW-Authenticate") === 'Basic realm="OAuth"')

      const ab = await readFetchJson(res.v)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "invalid_client",
        error_description: "Parsing header\n" +
          "\tInvalid scheme",
      }

      assert.deepEqual(ab.v, eb)
    })

    void test("returns error when Authorization header has malformed password", async(t) => {
      const a = await setup(t, {})

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const i: RequestInit = {
        method: "POST",
        headers: {
          "Authorization": "Basic v",
          "Content-Type": "application/x-www-form-urlencoded",
        },
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      assert.ok(res.v.status === 401)

      assert.ok(res.v.headers.get("WWW-Authenticate") === 'Basic realm="OAuth"')

      const ab = await readFetchJson(res.v)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "invalid_client",
        error_description: "Parsing header\n" +
          "\tMalformed password",
      }

      assert.deepEqual(ab.v, eb)
    })

    void test("returns error when Authorization header is missing client_id", async(t) => {
      const a = await setup(t, {})

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const p = Buffer.from(":").toString("base64")

      const i: RequestInit = {
        method: "POST",
        headers: {
          "Authorization": `Basic ${p}`,
          "Content-Type": "application/x-www-form-urlencoded",
        },
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      assert.ok(res.v.status === 401)

      assert.ok(res.v.headers.get("WWW-Authenticate") === 'Basic realm="OAuth"')

      const ab = await readFetchJson(res.v)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "invalid_client",
        error_description: "Parsing header\n" +
          "\tNo client_id",
      }

      assert.deepEqual(ab.v, eb)
    })

    void test("returns error when Authorization header is missing client_secret", async(t) => {
      const a = await setup(t, {})

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const p = Buffer.from("xxx:").toString("base64")

      const i: RequestInit = {
        method: "POST",
        headers: {
          "Authorization": `Basic ${p}`,
          "Content-Type": "application/x-www-form-urlencoded",
        },
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      assert.ok(res.v.status === 401)

      assert.ok(res.v.headers.get("WWW-Authenticate") === 'Basic realm="OAuth"')

      const ab = await readFetchJson(res.v)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "invalid_client",
        error_description: "Parsing header\n" +
          "\tNo client_secret",
      }

      assert.deepEqual(ab.v, eb)
    })

    void test("returns error when both Authorization header and client_id in body provided", async(t) => {
      const a = await setup(t, {})

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const p = Buffer.from("xxx:yyy").toString("base64")

      const f = new URLSearchParams()

      f.set("client_id", "xxx")

      const i: RequestInit = {
        method: "POST",
        headers: {
          "Authorization": `Basic ${p}`,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: f.toString(),
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      assert.ok(res.v.status === 400)

      const ab = await readFetchJson(res.v)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "invalid_request",
        error_description: "Multiple authentication methods",
      }

      assert.deepEqual(ab.v, eb)
    })

    void test("returns error when both Authorization header and client_secret in body provided", async(t) => {
      const a = await setup(t, {})

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const p = Buffer.from("xxx:yyy").toString("base64")

      const f = new URLSearchParams()

      f.set("client_secret", "yyy")

      const i: RequestInit = {
        method: "POST",
        headers: {
          "Authorization": `Basic ${p}`,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: f.toString(),
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      assert.ok(res.v.status === 400)

      const ab = await readFetchJson(res.v)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "invalid_request",
        error_description: "Multiple authentication methods",
      }

      assert.deepEqual(ab.v, eb)
    })

    void test("returns error when both Authorization header and client credentials in body provided", async(t) => {
      const a = await setup(t, {})

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const p = Buffer.from("xxx:yyy").toString("base64")

      const f = new URLSearchParams()

      f.set("client_id", "xxx")
      f.set("client_secret", "yyy")

      const i: RequestInit = {
        method: "POST",
        headers: {
          "Authorization": `Basic ${p}`,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: f.toString(),
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      assert.ok(res.v.status === 400)

      const ab = await readFetchJson(res.v)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "invalid_request",
        error_description: "Multiple authentication methods",
      }

      assert.deepEqual(ab.v, eb)
    })

    void test("returns error when client_id is missing from body with environment credentials configured", async(t) => {
      const e: object = {
        DOCSPACE_OAUTH_CLIENT_ID: "xxx",
        DOCSPACE_OAUTH_CLIENT_SECRET: "yyy",
      }

      const a = await setup(t, e)

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const i: RequestInit = {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
        },
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      assert.ok(res.v.status === 400)

      const ab = await readFetchJson(res.v)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "invalid_request",
        error_description: "Parsing body\n" +
          "\t\tclient_id: invalid_type Invalid input: expected string, received undefined",
      }

      assert.deepEqual(ab.v, eb)
    })

    void test("returns error when client_id in body mismatches environment credentials", async(t) => {
      const e: object = {
        DOCSPACE_OAUTH_CLIENT_ID: "xxx",
        DOCSPACE_OAUTH_CLIENT_SECRET: "yyy",
      }

      const a = await setup(t, e)

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const f = new URLSearchParams()

      f.set("client_id", "zzz")

      const i: RequestInit = {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: f.toString(),
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      assert.ok(res.v.status === 401)

      assert.ok(res.v.headers.get("WWW-Authenticate") === 'Basic realm="OAuth"')

      const ab = await readFetchJson(res.v)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "invalid_client",
        error_description: "Client ID mismatch",
      }

      assert.deepEqual(ab.v, eb)
    })

    void test("returns error when client credentials are missing from body", async(t) => {
      const a = await setup(t, {})

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const i: RequestInit = {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
        },
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      assert.ok(res.v.status === 400)

      const ab = await readFetchJson(res.v)
      assert.ok(ab.err === undefined)

      const eb: object = {
        error: "invalid_request",
        error_description: "Parsing body\n" +
          "\t\tclient_id: invalid_type Invalid input: expected string, received undefined\n" +
          "\t\tclient_secret: invalid_type Invalid input: expected string, received undefined",
      }

      assert.deepEqual(ab.v, eb)
    })
  })
}

type TestClientAuthOptions = {
  env: object
  skipCredentials: boolean
  path: string
  body: Record<string, string>
}

function testClientAuth(o: TestClientAuthOptions): void {
  const listener = (): AsyncRequestListener => {
    return async(req, res) => {
      if (!o.skipCredentials) {
        const ab = await readHttpForm(req)
        assert.ok(ab.err === undefined)

        const eb: object = {
          client_id: "xxx",
          client_secret: "yyy",
        }

        assert.partialDeepStrictEqual(ab.v, eb)
      }

      res.end()
    }
  }

  void test.suite("client authentication", () => {
    void test("authenticates client via Authorization header", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const hl = test.mock.fn(listener())

      const hp = onRequest(t, hs, hl)

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const p = Buffer.from("xxx:yyy").toString("base64")

        const f = new URLSearchParams()

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Authorization": `BaSiC ${p}`,
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)
      }

      await Promise.race([hp, tf()])

      assert.ok(hl.mock.callCount() === 1)
    })

    void test("authenticates client via client_id in body when configured in environment", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const hl = test.mock.fn(listener())

      const hp = onRequest(t, hs, hl)

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_OAUTH_CLIENT_ID: "xxx",
          DOCSPACE_OAUTH_CLIENT_SECRET: "yyy",
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        f.set("client_id", "xxx")

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)
      }

      await Promise.race([hp, tf()])

      assert.ok(hl.mock.callCount() === 1)
    })

    void test("authenticates client via client_id and client_secret in body when configured in environment", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const hl = test.mock.fn(listener())

      const hp = onRequest(t, hs, hl)

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_OAUTH_CLIENT_ID: "xxx",
          DOCSPACE_OAUTH_CLIENT_SECRET: "yyy",
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        f.set("client_id", "xxx")
        f.set("client_secret", "yyy")

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)
      }

      await Promise.race([hp, tf()])

      assert.ok(hl.mock.callCount() === 1)
    })

    void test("authenticates client via client_id and client_secret in body", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const hl = test.mock.fn(listener())

      const hp = onRequest(t, hs, hl)

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        f.set("client_id", "xxx")
        f.set("client_secret", "yyy")

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)
      }

      await Promise.race([hp, tf()])

      assert.ok(hl.mock.callCount() === 1)
    })
  })
}

type TestUserAgentOptions = {
  env: object
  path: string
  body: Record<string, string>
}

function testUserAgent(o: TestUserAgentOptions): void {
  void test.suite("user agent", () => {
    void test("uses default User-Agent", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const hl = test.mock.fn<AsyncRequestListener>((req, res) => {
        assert.ok(req.headers["user-agent"] === `${meta.name} v${meta.version}`)

        res.end()
      })

      const hp = onRequest(t, hs, hl)

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)
      }

      await Promise.race([hp, tf()])

      assert.ok(hl.mock.callCount() === 1)
    })

    void test("uses custom User-Agent", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const hl = test.mock.fn<AsyncRequestListener>((req, res) => {
        assert.ok(req.headers["user-agent"] === "test")

        res.end()
      })

      const hp = onRequest(t, hs, hl)

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_USER_AGENT: "test",
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)
      }

      await Promise.race([hp, tf()])

      assert.ok(hl.mock.callCount() === 1)
    })
  })
}

type TestAbortPropagationOptions = {
  env: object
  path: string
  body: Record<string, string>
}

function testAbortPropagation(o: TestAbortPropagationOptions): void {
  void test.suite("abort propagation", () => {
    void test("aborts upstream request when client disconnects", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const rd = new Deferred()
      rd.withTimeout(3000, "Timeout waiting for upstream to receive request")

      const cd = new Deferred()
      cd.withTimeout(3000, "Timeout waiting for upstream to detect close")

      t.after(() => {
        rd.clear()
        cd.clear()
      })

      const hl: AsyncRequestListener = async(req) => {
        rd.resolve()
        req.on("close", cd.resolve.bind(cd))
        await cd.promise
      }

      const hp = onRequest(t, hs, hl)

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const ac = new AbortController()

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
          signal: ac.signal,
        }

        const fetch = withAuth(globalThis.fetch)

        const p = r.safeAsync(fetch, u.v, i)

        await rd.promise

        ac.abort()

        await cd.promise

        const res = await p
        assert.ok(res.err !== undefined)
      }

      await Promise.race([hp, tf()])
    })
  })
}

type TestProxyHeaderForwardingOptions = {
  env: object
  path: string
  body: Record<string, string>
}

function testProxyHeaderForwarding(o: TestProxyHeaderForwardingOptions): void {
  void test.suite("proxy header forwarding", () => {
    void test("sets X-Forwarded-For and X-Real-IP from client IP", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const hl = test.mock.fn<AsyncRequestListener>((req, res) => {
        assert.ok(req.headers["x-forwarded-for"] === "::1")
        assert.ok(req.headers["x-real-ip"] === "::1")

        res.end()
      })

      const hp = onRequest(t, hs, hl)

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)
      }

      await Promise.race([hp, tf()])

      assert.ok(hl.mock.callCount() === 1)
    })

    void test("extends X-Forwarded-For preserving X-Real-IP", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const hl = test.mock.fn<AsyncRequestListener>((req, res) => {
        assert.ok(req.headers["x-forwarded-for"] === "203.0.113.195, 2001:db8:85a3:8d3:1319:8a2e:370:7348, ::1")
        assert.ok(req.headers["x-real-ip"] === "203.0.113.190")

        res.end()
      })

      const hp = onRequest(t, hs, hl)

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Forwarded-For": "203.0.113.195, 2001:db8:85a3:8d3:1319:8a2e:370:7348",
            "X-Real-IP": "203.0.113.190",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)
      }

      await Promise.race([hp, tf()])

      assert.ok(hl.mock.callCount() === 1)
    })
  })
}

type TestProxyErrorHandlingOptions = {
  env: object
  path: string
  body: Record<string, string>
}

function testProxyErrorHandling(o: TestProxyErrorHandlingOptions): void {
  void test.suite("proxy error handling", () => {
    void test("passes through upstream error response", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const hp = onRequest(t, hs, async(_, res) => {
        const b: object = {
          error: "some_error",
          error_description: "some_description",
          error_uri: "some_uri",
        }

        const s = await sendJson(res, 418, b)
        assert.ok(s.err === undefined)
      })

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 418)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "some_error",
          error_description: "some_description",
          error_uri: "some_uri",
        }

        assert.deepEqual(ab.v, eb)
      }

      await Promise.race([hp, tf()])
    })

    void test("transforms upstream custom error to protocol error", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const hp = onRequest(t, hs, async(_, res) => {
        const b: object = {
          reason: "some_reason",
        }

        const s = await sendJson(res, 418, b)
        assert.ok(s.err === undefined)
      })

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 418)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "server_error",
          error_description: "some_reason",
        }

        assert.deepEqual(ab.v, eb)
      }

      await Promise.race([hp, tf()])
    })

    void test("returns error when upstream responds without Content-Type header", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const hp = onRequest(t, hs, (_, res) => {
        res.statusCode = 418
        res.end()
      })

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 418)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "server_error",
          error_description: "Content-Type is missing",
        }

        assert.deepEqual(ab.v, eb)
      }

      await Promise.race([hp, tf()])
    })

    void test("returns error when upstream responds with invalid Content-Type header", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const hp = onRequest(t, hs, (_, res) => {
        res.statusCode = 418
        res.setHeader("Content-Type", "text/plain")
        res.end()
      })

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 418)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "server_error",
          error_description: "Content-Type is invalid",
        }

        assert.deepEqual(ab.v, eb)
      }

      await Promise.race([hp, tf()])
    })
  })
}

type TestRequestIdReflectionOptions = {
  method: string
  path: string
}

function testRequestIdReflection(o: TestRequestIdReflectionOptions): void {
  void test.suite("request id reflection", () => {
    void test("reflects X-Request-ID back to client when provided", async(t) => {
      const a = await setup(t, {})

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const id = "12345678-1234-1234-1234-123456789abc"

      const i: RequestInit = {
        method: o.method,
        headers: {
          "X-Request-ID": id,
        },
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      assert.ok(res.v.headers.get("X-Request-ID") === id)
    })

    void test("generates X-Request-ID and reflects it in response when not provided", async(t) => {
      const a = await setup(t, {})

      const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
      assert.ok(u.err === undefined)

      const i: RequestInit = {
        method: o.method,
      }

      const res = await r.safeAsync(fetch, u.v, i)
      assert.ok(res.err === undefined)

      const id = res.v.headers.get("X-Request-ID")
      assert.ok(id && isUuid(id))
    })
  })
}

type TestRequestIdForwardingOptions = {
  env: object
  path: string
  body: Record<string, string>
}

function testRequestIdForwarding(o: TestRequestIdForwardingOptions): void {
  void test.suite("request id forwarding", () => {
    void test("forwards X-Request-ID from client request to upstream", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const id = "12345678-1234-1234-1234-123456789abc"

      const hl = test.mock.fn<AsyncRequestListener>(async(req, res) => {
        assert.ok(req.headers["x-request-id"] === id)

        const s = await sendJson(res, 200, {})
        assert.ok(s.err === undefined)
      })

      const hp = onRequest(t, hs, hl)

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Request-ID": id,
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)
      }

      await Promise.race([hp, tf()])

      assert.ok(hl.mock.callCount() === 1)
    })

    void test("generates X-Request-ID and forwards it to upstream when not provided", async(t) => {
      const [hs, ha] = await setupHttp(t)

      const hl = test.mock.fn<AsyncRequestListener>(async(req, res) => {
        const id = req.headers["x-request-id"]
        assert.ok(typeof id === "string" && isUuid(id))

        const s = await sendJson(res, 200, {})
        assert.ok(s.err === undefined)
      })

      const hp = onRequest(t, hs, hl)

      const tf = async(): Promise<void> => {
        const e: object = {
          ...o.env,
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, o.path, `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        for (const [k, v] of Object.entries(o.body)) {
          f.set(k, v)
        }

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)
      }

      await Promise.race([hp, tf()])

      assert.ok(hl.mock.callCount() === 1)
    })
  })
}

void test.suite("oauth server", async() => {
  let ot = ""
  let wt = ""

  // The wrapped token is accepted only by servers with the base URL of its issuer.
  const wu = "http://mcp.example/"

  await (async() => {
    const f = async(t: test.TestContext): Promise<void> => {
      const [hs, ha] = await setupHttp(t)

      const hp = onRequest(t, hs, async(_, res) => {
        ot = await sendAccessToken(_, res)
      })

      const tf = async(): Promise<void> => {
        const e: object = {
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          DOCSPACE_SERVER_BASE_URL: wu,
        }

        const a = await setup(t, e)

        wt = await requestAccessToken(a)
      }

      await Promise.race([hp, tf()])
    }

    const errs: Error[] = []

    const a: test.TestContextHookFn[] = []

    const t = {
      after(cb) {
        if (cb) {
          a.push(cb)
        }
      },
    } as test.TestContext

    const w = await r.safeAsync(f, t)
    if (w.err) {
      errs.push(new Error("Calling test", {cause: w.err}))
    }

    for (const cb of a) {
      const w = await r.safeAsync(cb, t, () => {})
      if (w.err) {
        errs.push(new Error("Calling hook", {cause: w.err}))
      }
    }

    if (errs.length !== 0) {
      throw new AggregateError(errs, "Executing test")
    }
  })()

  void test.suite("/.well-known/oauth-authorization-server", () => {
    type Options =
      TestAllowedHostnamesOptions &
      TestCorsOptions &
      TestMethodNotAllowedOptions &
      TestRateLimitOptions &
      TestRequestIdReflectionOptions

    const o: Options = {
      env: {},
      method: "GET",
      path: "/.well-known/oauth-authorization-server",
      allowed: "GET",
      contentType: "",
      defaultCapacity: 200,
      defaultWindow: 60000,
      capacityEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_SERVER_METADATA_CAPACITY",
      windowEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_SERVER_METADATA_WINDOW",
    }

    testAllowedHostnames(o)
    testCors(o)
    testMethodNotAllowed(o)
    testRateLimit(o)
    testRequestIdReflection(o)

    void test.suite("server metadata", () => {
      void test("returns server metadata without dynamic client registration", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/.well-known/oauth-authorization-server", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const res = await r.safeAsync(fetch, u.v)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 200)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          issuer: `http://[${a.address}]:${a.port}`,
          authorization_endpoint: `http://[${a.address}]:${a.port}/oauth/authorize`,
          token_endpoint: `http://[${a.address}]:${a.port}/oauth/token`,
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
          ],
          revocation_endpoint: `http://[${a.address}]:${a.port}/oauth/revoke`,
          revocation_endpoint_auth_methods_supported: [
            "client_secret_basic",
            "client_secret_post",
          ],
          introspection_endpoint: `http://[${a.address}]:${a.port}/oauth/introspect`,
          introspection_endpoint_auth_methods_supported: [
            "client_secret_basic",
            "client_secret_post",
          ],
          code_challenge_methods_supported: [
            "S256",
          ],
          authorization_response_iss_parameter_supported: true,
        }

        assert.deepEqual(ab.v, eb)
      })

      void test("returns server metadata with dynamic client registration", async(t) => {
        const e: object = {
          DOCSPACE_OAUTH_CLIENT_ID: "xxx",
          DOCSPACE_OAUTH_CLIENT_SECRET: "yyy",
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, "/.well-known/oauth-authorization-server", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const res = await r.safeAsync(fetch, u.v)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 200)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          issuer: `http://[${a.address}]:${a.port}`,
          authorization_endpoint: `http://[${a.address}]:${a.port}/oauth/authorize`,
          token_endpoint: `http://[${a.address}]:${a.port}/oauth/token`,
          registration_endpoint: `http://[${a.address}]:${a.port}/oauth/register`,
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
            "none",
          ],
          revocation_endpoint: `http://[${a.address}]:${a.port}/oauth/revoke`,
          revocation_endpoint_auth_methods_supported: [
            "client_secret_basic",
            "client_secret_post",
            "none",
          ],
          introspection_endpoint: `http://[${a.address}]:${a.port}/oauth/introspect`,
          introspection_endpoint_auth_methods_supported: [
            "client_secret_basic",
            "client_secret_post",
            "none",
          ],
          code_challenge_methods_supported: [
            "S256",
          ],
          authorization_response_iss_parameter_supported: true,
        }

        assert.deepEqual(ab.v, eb)
      })
    })

    void test.suite("endpoint availability", () => {
      void test("returns 404 for a nested path", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/.well-known/oauth-authorization-server/mcp", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const res = await r.safeAsync(fetch, u.v)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 404)
      })
    })
  })

  void test.suite("/.well-known/oauth-protected-resource", () => {
    type Options =
      TestAllowedHostnamesOptions &
      TestCorsOptions &
      TestMethodNotAllowedOptions &
      TestRateLimitOptions &
      TestRequestIdReflectionOptions

    const o: Options = {
      env: {},
      method: "GET",
      path: "/.well-known/oauth-protected-resource",
      allowed: "GET",
      contentType: "",
      defaultCapacity: 200,
      defaultWindow: 60000,
      capacityEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_RESOURCE_METADATA_CAPACITY",
      windowEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_RESOURCE_METADATA_WINDOW",
    }

    testAllowedHostnames(o)
    testCors(o)
    testMethodNotAllowed(o)
    testRateLimit(o)
    testRequestIdReflection(o)

    void test.suite("resource metadata", () => {
      void test("returns resource metadata", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/.well-known/oauth-protected-resource", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const res = await r.safeAsync(fetch, u.v)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 200)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          resource: `http://[${a.address}]:${a.port}`,
          authorization_servers: [
            `http://[${a.address}]:${a.port}`,
          ],
          bearer_methods_supported: [
            "header",
          ],
        }

        assert.deepEqual(ab.v, eb)
      })
    })

    void test.suite("endpoint availability", () => {
      void test("returns 404 for a nested path", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/.well-known/oauth-protected-resource/mcp", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const res = await r.safeAsync(fetch, u.v)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 404)
      })
    })
  })

  void test.suite("/oauth/authorize", () => {
    type Options =
      TestAllowedHostnamesOptions &
      TestMethodNotAllowedOptions &
      TestRateLimitOptions &
      TestRequestIdReflectionOptions

    const o: Options = {
      env: {},
      method: "GET",
      path: "/oauth/authorize",
      corsDisabled: true,
      allowed: "GET",
      contentType: "",
      defaultCapacity: 200,
      defaultWindow: 60000,
      capacityEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_AUTHORIZE_CAPACITY",
      windowEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_AUTHORIZE_WINDOW",
    }

    testAllowedHostnames(o)
    testMethodNotAllowed(o)
    testRateLimit(o)
    testRequestIdReflection(o)

    void test.suite("error handling", () => {
      void test("returns error when query parameters are missing", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/oauth/authorize", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const res = await r.safeAsync(fetch, u.v)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 400)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "invalid_request",
          error_description: "Parsing query\n" +
            "\t\tclient_id: invalid_type Invalid input: expected string, received undefined",
        }

        assert.deepEqual(ab.v, eb)
      })

      void test("returns error when response_type is invalid", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/oauth/authorize", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const q = new URLSearchParams()

        q.set("response_type", "invalid")
        q.set("client_id", "xxx")
        q.set("redirect_uri", "http://localhost:8030")

        u.v.search = q.toString()

        const res = await r.safeAsync(fetch, u.v)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 400)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "unsupported_response_type",
          error_description: "Response type must be code",
        }

        assert.deepEqual(ab.v, eb)
      })

      void test("returns error when redirect_uri is missing", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/oauth/authorize", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const q = new URLSearchParams()

        q.set("response_type", "code")
        q.set("client_id", "xxx")

        u.v.search = q.toString()

        const res = await r.safeAsync(fetch, u.v)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 400)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "invalid_request",
          error_description: "No redirect URI",
        }

        assert.deepEqual(ab.v, eb)
      })
    })

    void test.suite("consent page", () => {
      void test("shows the page instead of redirecting to upstream", async(t) => {
        const a = await setup(t, {})

        const res = await requestAuthorize(a, "https://client.example/callback?a=1", [])
        assert.equal(res.status, 200)
        assert.equal(res.headers.get("Location"), null)
        assert.equal(res.headers.get("Content-Type"), "text/html; charset=utf-8")
        assert.ok(!readCookies(res).includes("docspace-mcp-consent"))

        const b = await res.text()
        assert.ok(b.includes('<p class="name">client.example</p>'))
        assert.ok(b.includes('<p class="uri">https://client.example/callback?a=1</p>'))
        assert.ok(b.includes(`action="${endpoint(a, "/oauth/consent").href}"`))
        assert.ok(!b.includes("An application on this computer"))
      })

      void test("marks applications on this computer", async(t) => {
        const a = await setup(t, {})

        const res = await requestAuthorize(a, "http://127.0.0.1:8030/callback", [])
        const b = await res.text()
        assert.ok(b.includes('<p class="name">127.0.0.1:8030</p>'))
        assert.ok(b.includes("An application on this computer"))
      })

      void test("does not mark other schemes as applications on this computer", async(t) => {
        const a = await setup(t, {})

        const ta = [
          "cursor://anysphere.cursor-mcp/oauth/callback",
          "cursor://localhost/callback",
          "microsoft-edge:https://attacker.example/callback",
        ]

        for (const v of ta) {
          const res = await requestAuthorize(a, v, [])
          const b = await res.text()
          assert.ok(b.includes(`<p class="name">${v}</p>`), v)
          assert.ok(!b.includes('<p class="uri">'), v)
          assert.ok(b.includes("trust this address"), v)
          assert.ok(!b.includes("on this computer"), v)
        }
      })

      void test("shows the real host of a misleading redirect URI", async(t) => {
        const a = await setup(t, {})
        const res = await requestAuthorize(a, "https://claude.ai@attacker.example/callback", [])
        assert.ok((await res.text()).includes('<p class="name">attacker.example</p>'))
      })

      void test("escapes request parameters", async(t) => {
        const a = await setup(t, {})

        const x = '"><script>alert(1)</script>'

        const q = new URLSearchParams()

        q.set("client_id", x)
        q.set("redirect_uri", `cursor:${x}`)
        q.set("state", x)

        const u = endpoint(a, "/oauth/authorize")
        u.search = `response_type=code&${q.toString()}`

        const res = await fetch(u)
        const b = await res.text()
        assert.ok(!b.includes("<script"))

        const f = readFields(b)
        assert.equal(f.client_id, x)
        assert.equal(f.redirect_uri, `cursor:${x}`)
        assert.equal(f.state, x)
      })

      void test("forbids framing, scripts, caching and cross-origin access", async(t) => {
        const a = await setup(t, {})
        const res = await requestAuthorize(a, "http://localhost:8030", [])

        const p = res.headers.get("Content-Security-Policy")
        assert.ok(p)
        assert.ok(p.includes("default-src 'none'"))
        assert.ok(p.includes("frame-ancestors 'none'"))
        assert.ok(!p.includes("form-action"))

        const m = /<style>([^<]*)<\/style>/.exec(await res.text())
        assert.ok(m)
        assert.ok(p.includes(`'sha256-${crypto.createHash("sha256").update(m[1]).digest("base64")}'`))

        assert.equal(res.headers.get("X-Frame-Options"), "DENY")
        assert.equal(res.headers.get("Cache-Control"), "no-store")
        assert.equal(res.headers.get("Access-Control-Allow-Origin"), null)
      })
    })

    void test.suite("resource", () => {
      void test("rejects foreign resources", async(t) => {
        const a = await setup(t, {})

        for (const v of foreignResources) {
          const res = await requestAuthorize(a, "http://localhost:8030", [resolveResource(a, v)])
          await checkError(res, "invalid_target")
        }
      })

      void test("rejects a foreign resource next to an own one", async(t) => {
        const a = await setup(t, {})
        const v = [resolveResource(a, "/mcp"), "https://attacker.example/mcp"]
        const res = await requestAuthorize(a, "http://localhost:8030", v)
        await checkError(res, "invalid_target")
      })

      void test("accepts own resources without forwarding them to upstream", async(t) => {
        const a = await setup(t, {})

        for (const v of ownResources) {
          const res = await requestAuthorize(a, "http://localhost:8030", [resolveResource(a, v)])
          assert.equal(res.status, 200, v)
          assert.ok(!("resource" in readFields(await res.text())))
        }
      })

      void test("accepts a resource with uppercase scheme and host", async(t) => {
        const e: object = {
          DOCSPACE_SERVER_BASE_URL: "https://mcp.example.com/",
        }

        const a = await setup(t, e)
        const res = await requestAuthorize(a, "http://localhost:8030", ["HTTPS://MCP.Example.com/mcp"])
        assert.equal(res.status, 200)
      })
    })

    void test.suite("redirect_uri", () => {
      void test("rejects unsafe redirect URIs", async(t) => {
        const a = await setup(t, {})

        const ta: string[] = [
          "invalid",
          "javascript:alert(1)",
          "data:text/html,xxx",
          "vbscript:msgbox(1)",
          "file:///callback",
          "blob:https://client.example/callback",
          "ftp://client.example/callback",
          "ws://client.example/callback",
          "wss://client.example/callback",
          "http://attacker.example/callback",
          "http://127.0.0.1.attacker.example/callback",
          "http://localhost.attacker.example/callback",
          "https://client.example/callback#",
          "https://client.example/callback#fragment",
          "http://localhost:8030/#/callback",
        ]

        for (const v of ta) {
          const res = await requestAuthorize(a, v, [])
          await checkError(res, "invalid_request")
        }
      })

      void test("accepts HTTPS, loopback and private-use scheme redirect URIs", async(t) => {
        const a = await setup(t, {})

        const ta: string[] = [
          "https://client.example/callback",
          "http://localhost:8030/callback",
          "http://127.0.0.1:8030/callback",
          "http://[::1]:8030/callback",
          "cursor://anysphere.cursor-mcp/oauth/callback",
        ]

        for (const v of ta) {
          const res = await requestAuthorize(a, v, [])
          assert.equal(res.status, 200, v)
        }
      })
    })

    void test.suite("state token signature algorithm", () => {
      void test("signs state token with HS256 algorithm by default", async(t) => {
        const e: object = {
          DOCSPACE_OAUTH_STATE_TOKEN_SECRET_KEY: "yyy",
        }

        const a = await setup(t, e)

        const q = new URLSearchParams()

        const s = await requestState(a, q)

        checkJwtAlg(s, "HS256", "yyy")
      })

      const ta: jwt.Algorithm[] = [
        "HS256",
        "HS384",
        "HS512",
      ]

      for (const tt of ta) {
        void test(`signs state token with ${tt} algorithm`, async(t) => {
          const e: object = {
            DOCSPACE_OAUTH_STATE_TOKEN_ALGORITHM: tt,
            DOCSPACE_OAUTH_STATE_TOKEN_SECRET_KEY: "yyy",
          }

          const a = await setup(t, e)

          const q = new URLSearchParams()

          const s = await requestState(a, q)

          checkJwtAlg(s, tt, "yyy")
        })
      }

      void test("signs state token with key derived from client secret", async(t) => {
        const e: object = {
          DOCSPACE_OAUTH_CLIENT_ID: "xxx",
          DOCSPACE_OAUTH_CLIENT_SECRET: "yyy",
          DOCSPACE_OAUTH_STATE_TOKEN_SECRET_KEY: "",
        }

        const a = await setup(t, e)

        const q = new URLSearchParams()

        const s = await requestState(a, q)

        checkJwtAlg(s, "HS256", deriveKey("yyy", "docspace-mcp oauth state token"))
      })

      void test("signs state token without signature when algorithm is disabled", async(t) => {
        const e: object = {
          DOCSPACE_OAUTH_STATE_TOKEN_ALGORITHM: "",
          DOCSPACE_OAUTH_STATE_TOKEN_SECRET_KEY: "",
        }

        const a = await setup(t, e)

        const q = new URLSearchParams()

        const s = await requestState(a, q)

        checkJwtAlg(s, "none", "")
      })
    })

    void test.suite("state token expiration time", () => {
      void test("sets default state token expiration", async(t) => {
        const a = await setup(t, {})

        const q = new URLSearchParams()

        const s = await requestState(a, q)

        checkJwtTtl(s, 3600000)
      })

      void test("sets custom state token expiration", async(t) => {
        const e: object = {
          DOCSPACE_OAUTH_STATE_TOKEN_TTL: 1800000,
        }

        const a = await setup(t, e)

        const q = new URLSearchParams()

        const s = await requestState(a, q)

        checkJwtTtl(s, 1800000)
      })

      void test("creates state token without expiration when ttl is disabled", async(t) => {
        const e: object = {
          DOCSPACE_OAUTH_STATE_TOKEN_TTL: 0,
        }

        const a = await setup(t, e)

        const q = new URLSearchParams()

        const s = await requestState(a, q)

        checkJwtTtl(s, 0)
      })
    })

    void test.suite("state token payload", () => {
      void test("embeds redirect_uri in state token payload", async(t) => {
        const a = await setup(t, {})

        const q = new URLSearchParams()

        q.set("redirect_uri", "http://localhost:8040")

        const s = await requestState(a, q)

        const p: object = {
          redirect_uri: "http://localhost:8040",
        }

        checkJwtPayload(s, p)
      })

      void test("embeds client state in state token payload", async(t) => {
        const a = await setup(t, {})

        const q = new URLSearchParams()

        q.set("state", "data")

        const s = await requestState(a, q)

        const p: object = {
          state: "data",
        }

        checkJwtPayload(s, p)
      })
    })
  })

  void test.suite("/oauth/consent", () => {
    type Options =
      TestAllowedHostnamesOptions &
      TestMethodNotAllowedOptions &
      TestUnsupportedMediaTypeOptions &
      TestRateLimitOptions &
      TestRequestIdReflectionOptions

    const o: Options = {
      env: {},
      method: "POST",
      path: "/oauth/consent",
      corsDisabled: true,
      allowed: "POST",
      contentType: "application/x-www-form-urlencoded",
      defaultCapacity: 200,
      defaultWindow: 60000,
      capacityEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_AUTHORIZE_CAPACITY",
      windowEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_AUTHORIZE_WINDOW",
    }

    testAllowedHostnames(o)
    testMethodNotAllowed(o)
    testUnsupportedMediaType(o)
    testRateLimit(o)
    testRequestIdReflection(o)

    void test("redirects to upstream after approval", async(t) => {
      const e: object = {
        DOCSPACE_OAUTH_BASE_URL: "http://localhost:8020/",
      }

      const a = await setup(t, e)

      const res = await submitConsent(a, await requestConsentForm(a, new URLSearchParams()), "allow")
      assert.equal(res.status, 303)

      const l = parseFetchLocation(res)
      assert.ok(l.err === undefined)
      assert.equal(`${l.v.origin}${l.v.pathname}`, "http://localhost:8020/oauth2/authorize")

      const aq = Object.fromEntries(l.v.searchParams.entries())

      const eq: object = {
        client_id: "xxx",
        redirect_uri: endpoint(a, "/oauth/callback").href,
        response_type: "code",
        state: aq.state,
        code_challenge: aq.code_challenge,
        code_challenge_method: "S256",
      }

      assert.deepEqual(aq, eq)
      assert.match(aq.code_challenge, /^[\w-]{43}$/)
    })

    void test("shows the access denied page after refusal", async(t) => {
      const a = await setup(t, {})

      const res = await submitConsent(a, await requestConsentForm(a, new URLSearchParams()), "deny")
      assert.equal(res.status, 200)
      assert.equal(res.headers.get("Location"), null)
      assert.deepEqual(res.headers.getSetCookie(), [])
      assert.ok((await res.text()).includes("Access denied"))
    })

    void test("rejects a form submitted from another site", async(t) => {
      const a = await setup(t, {})

      const attacker = await requestConsentForm(a, new URLSearchParams())
      const victim = await requestConsentForm(a, new URLSearchParams())

      let res = await submitConsent(a, {cookie: "", fields: attacker.fields}, "allow")
      assert.deepEqual(res.headers.getSetCookie(), [])
      await checkError(res, "invalid_request", 403)

      res = await submitConsent(a, {cookie: victim.cookie, fields: attacker.fields}, "allow")
      assert.equal(res.status, 403)
      assert.equal(res.headers.get("Location"), null)
      assert.deepEqual(res.headers.getSetCookie(), [])
    })

    void test("asks again when another page has replaced the CSRF token", async(t) => {
      const a = await setup(t, {})

      const q = new URLSearchParams()
      q.set("redirect_uri", "https://client.example/callback")
      q.set("state", "sss")

      const first = await requestConsentForm(a, q)
      const second = await requestConsentForm(a, new URLSearchParams())
      assert.notEqual(first.fields.csrf, second.fields.csrf)

      let res = await submitConsent(a, {cookie: second.cookie, fields: first.fields}, "allow")
      assert.equal(res.status, 403)
      assert.equal(res.headers.get("X-Frame-Options"), "DENY")

      const b = await res.text()
      assert.ok(b.includes("Please choose again"))

      const fields = readFields(b)
      assert.deepEqual(fields, {...first.fields, csrf: second.fields.csrf})

      res = await submitConsent(a, {cookie: second.cookie, fields}, "allow")
      assert.equal(res.status, 303)
    })

    void test("accepts a refusal when another page has replaced the CSRF token", async(t) => {
      const a = await setup(t, {})
      const first = await requestConsentForm(a, new URLSearchParams())
      const second = await requestConsentForm(a, new URLSearchParams())

      const res = await submitConsent(a, {cookie: second.cookie, fields: first.fields}, "deny")
      assert.equal(res.status, 200)
      assert.ok((await res.text()).includes("Access denied"))
    })

    void test("rejects an unsafe redirect URI", async(t) => {
      const a = await setup(t, {})
      const f = await requestConsentForm(a, new URLSearchParams())
      f.fields.redirect_uri = "http://attacker.example/callback"
      await checkError(await submitConsent(a, f, "allow"), "invalid_request")
    })

    void test("keeps the CSRF token for pages in other tabs", async(t) => {
      const a = await setup(t, {})
      const f = await requestConsentForm(a, new URLSearchParams())

      const u = endpoint(a, "/oauth/authorize")
      u.search = "response_type=code&client_id=xxx&redirect_uri=http://localhost:8030"

      const res = await fetch(u, {headers: {Cookie: f.cookie}})
      assert.deepEqual(res.headers.getSetCookie(), [])
      assert.equal(readFields(await res.text()).csrf, f.fields.csrf)
    })

    void test.suite("cookies", () => {
      const ta: [string, string, string][] = [
        ["http://mcp.example/", "", "; Path=/; HttpOnly; SameSite=Lax"],
        ["https://mcp.example/", "__Host-", "; Path=/; HttpOnly; Secure; SameSite=Lax"],
      ]

      for (const [url, prefix, attributes] of ta) {
        void test(`sets cookies for ${url}`, async(t) => {
          const a = await setup(t, {DOCSPACE_SERVER_BASE_URL: url})

          let res = await requestAuthorize(a, "http://localhost:8030", [])
          const f: ConsentForm = {
            cookie: readCookies(res),
            fields: readFields(await res.text()),
          }
          assert.deepEqual(res.headers.getSetCookie(), [`${prefix}docspace-mcp-csrf=${f.fields.csrf}${attributes}`])

          res = await submitConsent(a, f, "allow")
          const [c, ...rest] = res.headers.getSetCookie()
          assert.deepEqual(rest, [])
          assert.ok(c.startsWith(`${prefix}docspace-mcp-consent-`))
          assert.ok(c.includes("; Max-Age=3600; "))
          assert.ok(c.replace(/ Max-Age=3600;| Expires=[^;]*;/g, "").endsWith(attributes))
        })

        void test(`limits the number of consent cookies for ${url}`, async(t) => {
          const a = await setup(t, {DOCSPACE_SERVER_BASE_URL: url})
          const f = await requestConsentForm(a, new URLSearchParams())
          const name = (i: number): string => `${prefix}docspace-mcp-consent-${String(i).padStart(43, "0")}`

          for (const [count, removed] of [[9, 0], [10, 1], [12, 3]]) {
            const names = Array.from({length: count}, (_, i) => name(i))
            const cookie = [f.cookie, `${prefix}docspace-mcp-consent-other=v`, ...names.map((n) => `${n}=v`)].join("; ")

            const res = await submitConsent(a, {...f, cookie}, "allow")
            assert.equal(res.status, 303)

            const cs = res.headers.getSetCookie()
            const added = cs.pop()
            assert.ok(added)
            assert.ok(added.startsWith(`${prefix}docspace-mcp-consent-`))
            assert.ok(added.includes("; Max-Age=3600; "))
            assert.deepEqual(cs, names.slice(0, removed).map((n) => {
              return `${n}=${attributes.replace("; Path=/;", "; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT;")}`
            }))
          }
        })
      }
    })
  })

  void test.suite("/oauth/callback", () => {
    type Options =
      TestAllowedHostnamesOptions &
      TestCorsOptions &
      TestMethodNotAllowedOptions &
      TestRateLimitOptions &
      TestRequestIdReflectionOptions

    const o: Options = {
      env: {},
      method: "GET",
      path: "/oauth/callback",
      allowed: "GET",
      contentType: "",
      defaultCapacity: 200,
      defaultWindow: 60000,
      capacityEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_CALLBACK_CAPACITY",
      windowEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_CALLBACK_WINDOW",
    }

    testAllowedHostnames(o)
    testCors(o)
    testMethodNotAllowed(o)
    testRateLimit(o)
    testRequestIdReflection(o)

    void test.suite("error handling", () => {
      void test("returns error when query parameters are missing", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/oauth/callback", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const res = await r.safeAsync(fetch, u.v)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 400)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "invalid_request",
          error_description: "Parsing query\n" +
            "\t\tcode: invalid_type Invalid input: expected string, received undefined",
        }

        assert.deepEqual(ab.v, eb)
      })

      void test("returns error when state parameter is missing", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/oauth/callback", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const q = new URLSearchParams()

        q.set("code", "vvv")

        u.v.search = q.toString()

        const res = await r.safeAsync(fetch, u.v)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 400)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "invalid_request",
          error_description: "No state",
        }

        assert.deepEqual(ab.v, eb)
      })

      void test("returns error when state token is invalid", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/oauth/callback", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const q = new URLSearchParams()

        q.set("code", "vvv")
        q.set("state", "www")

        u.v.search = q.toString()

        const res = await r.safeAsync(fetch, u.v)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 400)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "invalid_request",
          error_description: "Verifying token\n" +
            "\tVerifying token\n" +
            "\t\tjwt malformed",
        }

        assert.deepEqual(ab.v, eb)
      })

      void test("returns error when state token contains an unsafe redirect URI", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/oauth/callback", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const iat = Math.floor(Date.now() / 1000)

        const s = jwt.sign({
          iat,
          nbf: iat,
          consent: "xxx",
          client_id_hash: "xxx",
          registered: false,
          redirect_uri: "http://attacker.example/callback",
        }, "yyy")

        const q = new URLSearchParams()

        q.set("code", "vvv")
        q.set("state", s)

        u.v.search = q.toString()

        const i: RequestInit = {
          redirect: "manual",
        }

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 400)
        assert.equal(res.v.headers.get("Location"), null)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "invalid_request",
          error_description: "Checking redirect URI\n" +
            "\tRedirect URI must use HTTPS unless it is a loopback address",
        }

        assert.deepEqual(ab.v, eb)
      })
    })

    void test.suite("redirect", () => {
      void test("redirects to upstream preserving client state", async(t) => {
        const e: object = {
          DOCSPACE_OAUTH_BASE_URL: "http://localhost:8020/",
        }

        const a = await setup(t, e)

        let q = new URLSearchParams()

        q.set("redirect_uri", "http://localhost:8030/app")
        q.set("state", "data")

        const {state: s, cookie} = await approve(a, q)

        const u = r.safeNew(URL, "/oauth/callback", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        q = new URLSearchParams()

        q.set("code", "vvv")
        q.set("state", s)

        u.v.search = q.toString()

        const i: RequestInit = {
          headers: {
            Cookie: cookie,
          },
          redirect: "manual",
        }

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 302)

        const l = parseFetchLocation(res.v)
        assert.ok(l.err === undefined)

        assert.ok(`${l.v.origin}${l.v.pathname}` === "http://localhost:8030/app")

        const aq = Object.fromEntries(l.v.searchParams.entries())

        assert.match(aq.code, /^mcp-code\./)
        delete aq.code

        const eq: Record<string, string> = {
          iss: `http://[${a.address}]:${a.port}`,
          state: "data",
        }

        assert.deepEqual(aq, eq)

        const ab = await readFetchText(res.v)
        assert.ok(ab.err === undefined)

        assert.ok(ab.v === `Found. Redirecting to ${l.v}`)
      })

      void test("redirects to upstream without preserving client state", async(t) => {
        const e: object = {
          DOCSPACE_OAUTH_BASE_URL: "http://localhost:8020/",
        }

        const a = await setup(t, e)

        let q = new URLSearchParams()

        q.set("redirect_uri", "http://localhost:8030/app")

        const {state: s, cookie} = await approve(a, q)

        const u = r.safeNew(URL, "/oauth/callback", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        q = new URLSearchParams()

        q.set("code", "vvv")
        q.set("state", s)

        u.v.search = q.toString()

        const i: RequestInit = {
          headers: {
            Cookie: cookie,
          },
          redirect: "manual",
        }

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 302)

        const l = parseFetchLocation(res.v)
        assert.ok(l.err === undefined)

        assert.ok(`${l.v.origin}${l.v.pathname}` === "http://localhost:8030/app")

        const aq = Object.fromEntries(l.v.searchParams.entries())

        assert.match(aq.code, /^mcp-code\./)
        delete aq.code

        const eq: Record<string, string> = {
          iss: `http://[${a.address}]:${a.port}`,
        }

        assert.deepEqual(aq, eq)

        const ab = await readFetchText(res.v)
        assert.ok(ab.err === undefined)

        assert.ok(ab.v === `Found. Redirecting to ${l.v}`)
      })
    })

    void test("keeps the query of the redirect URI", async(t) => {
      const a = await setup(t, {})
      const p = await approve(a, new URLSearchParams({redirect_uri: "https://app.example/cb?a=1&b=2", state: "sss"}))

      const res = await requestCallback(a, p.state, p.cookie)
      assert.equal(res.status, 302)

      const l = parseFetchLocation(res)
      assert.ok(l.err === undefined)
      assert.equal(l.v.origin + l.v.pathname, "https://app.example/cb")

      const {code, ...q} = Object.fromEntries(l.v.searchParams)
      assert.ok(code)
      assert.deepEqual(q, {a: "1", b: "2", iss: endpoint(a, "/").origin, state: "sss"})
    })

    void test("does not encode the query of the redirect URI again", async(t) => {
      const a = await setup(t, {})

      for (const q of ["?a=a%20b&flag&c=%E4~(d)", "??a=1", "??code=1&?code=2"]) {
        const uri = `https://app.example/cb${q}`
        const p = await approve(a, new URLSearchParams({redirect_uri: uri, state: "sss"}))

        const res = await requestCallback(a, p.state, p.cookie)
        const l = res.headers.get("Location")
        assert.ok(l?.startsWith(`${uri}&code=mcp-code.`), String(l))
      }
    })

    void test("replaces the response parameters in the query of the redirect URI", async(t) => {
      const a = await setup(t, {})
      const p = await approve(a, new URLSearchParams({redirect_uri: "https://app.example/cb?code=x&a=1&co%64e=y&state=z&iss=w", state: "sss"}))

      const l = parseFetchLocation(await requestCallback(a, p.state, p.cookie))
      assert.ok(l.err === undefined)

      const q = l.v.searchParams
      assert.deepEqual([...q.keys()].sort(), ["a", "code", "iss", "state"])
      assert.notEqual(q.get("code"), "x")
      assert.notEqual(q.get("code"), "y")
      assert.equal(q.get("iss"), endpoint(a, "/").origin)
      assert.equal(q.get("state"), "sss")
    })

    void test.suite("browser binding", () => {
      void test("rejects a link approved in another browser", async(t) => {
        const a = await setup(t, {})

        const q = new URLSearchParams()
        q.set("redirect_uri", "https://attacker.example/callback")

        const attacker = await approve(a, q)
        const victim = await approve(a, new URLSearchParams())

        for (const cookie of ["", victim.cookie]) {
          const res = await requestCallback(a, attacker.state, cookie)
          assert.deepEqual(res.headers.getSetCookie(), [])
          await checkError(res, "invalid_request", 403)
        }
      })

      void test("rejects a state token without consent", async(t) => {
        const a = await setup(t, {})
        const {cookie} = await approve(a, new URLSearchParams())
        const s = jwt.sign({
          nbf: 0,
          client_id_hash: "xxx",
          registered: false,
          redirect_uri: "https://client.example/",
        }, "yyy")

        const res = await requestCallback(a, s, cookie)
        assert.equal(res.status, 400)

        const b = await readFetchJson(res)
        assert.ok(b.err === undefined)

        const eb: object = {
          error: "invalid_request",
          error_description: "Verifying token\n" +
            "\tParsing payload\n" +
            "\t\t\tconsent: invalid_type Invalid input: expected string, received undefined",
        }

        assert.deepEqual(b.v, eb)
      })

      void test("clears the consent cookie after use", async(t) => {
        const a = await setup(t, {})
        const {state, cookie} = await approve(a, new URLSearchParams())

        const res = await requestCallback(a, state, cookie)
        assert.equal(res.status, 302)
        assert.deepEqual(res.headers.getSetCookie(), [
          `${cookie.split("=", 1)[0]}=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax`,
        ])
      })

      void test("completes parallel sign-ins in any order", async(t) => {
        const a = await setup(t, {})

        for (const reverse of [false, true]) {
          const jar = new Map<string, string>()
          const header = (): string => [...jar].map(([k, v]) => `${k}=${v}`).join("; ")
          const store = (res: Response): void => {
            for (const c of res.headers.getSetCookie()) {
              const [k, v] = c.split(";", 1)[0].split("=", 2)
              if (v) {
                jar.set(k, v)
              } else {
                jar.delete(k)
              }
            }
          }

          const states: string[] = []
          for (let i = 0; i < 2; i += 1) {
            const f = await requestConsentForm(a, new URLSearchParams(), header())
            const res = await submitConsent(a, f, "allow")
            assert.equal(res.status, 303)
            store(res)

            const l = parseFetchLocation(res)
            assert.ok(l.err === undefined)
            const s = l.v.searchParams.get("state")
            assert.ok(s)
            states.push(s)
          }

          if (reverse) {
            states.reverse()
          }

          for (const s of states) {
            const res = await requestCallback(a, s, header())
            assert.equal(res.status, 302)
            store(res)
          }

          assert.equal(jar.size, 0)
        }
      })
    })
  })

  void test.suite("/oauth/introspect", () => {
    type Options =
      TestAllowedHostnamesOptions &
      TestCorsOptions &
      TestMethodNotAllowedOptions &
      TestUnsupportedMediaTypeOptions &
      TestRateLimitOptions &
      TestClientAuthErrorHandlingOptions &
      TestClientAuthOptions &
      TestUserAgentOptions &
      TestAbortPropagationOptions &
      TestProxyHeaderForwardingOptions &
      TestProxyErrorHandlingOptions &
      TestRequestIdReflectionOptions &
      TestRequestIdForwardingOptions

    const o: Options = {
      env: {
        DOCSPACE_SERVER_BASE_URL: wu,
      },
      method: "POST",
      path: "/oauth/introspect",
      allowed: "POST",
      contentType: "application/x-www-form-urlencoded",
      defaultCapacity: 10,
      defaultWindow: 60000,
      capacityEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_INTROSPECT_CAPACITY",
      windowEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_INTROSPECT_WINDOW",
      skipCredentials: true,
      body: {
        get token() {
          return wt
        },
      },
    }

    testAllowedHostnames(o)
    testCors(o)
    testMethodNotAllowed(o)
    testUnsupportedMediaType(o)
    testRateLimit(o)
    testClientAuthErrorHandling(o)
    testClientAuth(o)
    testUserAgent(o)
    testAbortPropagation(o)
    testProxyHeaderForwarding(o)
    testProxyErrorHandling(o)
    testRequestIdReflection(o)
    testRequestIdForwarding(o)

    void test.suite("error handling", () => {
      void test("returns error when token parameter is missing", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/oauth/introspect", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 400)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "invalid_request",
          error_description: "Parsing body\n" +
            "\t\ttoken: invalid_type Invalid input: expected string, received undefined",
        }

        assert.deepEqual(ab.v, eb)
      })

      void test("returns error when upstream is unreachable", async(t) => {
        const e: object = {
          DOCSPACE_OAUTH_BASE_URL: "http://localhost:8020/",
          DOCSPACE_SERVER_BASE_URL: wu,
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, "/oauth/introspect", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        f.set("token", wt)

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 500)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const d = "Introspecting token\n" +
          "\tMaking request\n" +
          "\t\tMaking bare request\n" +
          "\t\t\tMaking native request\n" +
          "\t\t\t\tfetch failed\n" +
          "\t\t\t\t\t" // there will be a platform-specific fetch error

        assert.ok(ab.v && typeof ab.v === "object")
        assert.deepEqual(Object.keys(ab.v), ["error", "error_description"])
        assert.ok("error" in ab.v && typeof ab.v.error === "string")
        assert.ok(ab.v.error === "server_error")
        assert.ok("error_description" in ab.v && typeof ab.v.error_description === "string")
        assert.ok(ab.v.error_description.startsWith(d))
      })
    })

    void test.suite("token forwarding", () => {
      void test("unwraps and forwards original token to upstream", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hl = test.mock.fn<AsyncRequestListener>(async(req, res) => {
          const ab = await readHttpForm(req)
          assert.ok(ab.err === undefined)

          const eb: object = {
            token: ot,
          }

          assert.partialDeepStrictEqual(ab.v, eb)

          res.end()
        })

        const hp = onRequest(t, hs, hl)

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
            DOCSPACE_SERVER_BASE_URL: wu,
          }

          const a = await setup(t, e)

          const u = r.safeNew(URL, "/oauth/introspect", `http://[${a.address}]:${a.port}/`)
          assert.ok(u.err === undefined)

          const f = new URLSearchParams()

          f.set("token", wt)

          const i: RequestInit = {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: f.toString(),
          }

          const fetch = withAuth(globalThis.fetch)

          const res = await r.safeAsync(fetch, u.v, i)
          assert.ok(res.err === undefined)
        }

        await Promise.race([hp, tf()])

        assert.ok(hl.mock.callCount() === 1)
      })
    })

    void test.suite("introspection response", () => {
      const requestIntrospection = async(a: net.AddressInfo, t: string): Promise<object> => {
        const u = r.safeNew(URL, "/oauth/introspect", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        f.set("token", t)

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 200)

        const b = await readFetchJson(res.v)
        assert.ok(b.err === undefined)

        assert.ok(b.v && typeof b.v === "object")

        return b.v
      }

      const checkExpiration = (b: object, ttl: number): void => {
        assert.ok("exp" in b && typeof b.exp === "number")

        const now = Date.now()

        assert.ok(inDelta(b.exp * 1000, now + ttl, 3000))
      }

      void test("returns inactive status for expired token", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          const now = Date.now()

          const p: jwt.JwtPayload = {
            exp: Math.floor((now - 3600000) / 1000),
          }

          const o: jwt.SignOptions = {
            algorithm: "none",
          }

          const t = r.safeSync(jwt.sign, p, "", o)
          assert.ok(t.err === undefined)

          const b: object = {
            access_token: t.v,
            token_type: "test",
          }

          const s = await sendJson(res, 200, b)
          assert.ok(s.err === undefined)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          const ab = await requestIntrospection(a, s)

          const eb: object = {
            active: false,
          }

          assert.deepEqual(ab, eb)
        }

        await Promise.race([hp, tf()])
      })

      void test("returns inactive status for not-yet-valid token", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          const now = Date.now()

          const p: jwt.JwtPayload = {
            nbf: Math.floor((now + 3600000) / 1000),
          }

          const o: jwt.SignOptions = {
            algorithm: "none",
          }

          const t = r.safeSync(jwt.sign, p, "", o)
          assert.ok(t.err === undefined)

          const b: object = {
            access_token: t.v,
            token_type: "test",
          }

          const s = await sendJson(res, 200, b)
          assert.ok(s.err === undefined)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          const ab = await requestIntrospection(a, s)

          const eb: object = {
            active: false,
          }

          assert.deepEqual(ab, eb)
        }

        await Promise.race([hp, tf()])
      })

      void test("returns inactive status for invalid tokens", async(t) => {
        const e: object = {
          DOCSPACE_OAUTH_AUTH_TOKEN_ALGORITHM: "HS256",
          DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY: "secret",
          DOCSPACE_SERVER_BASE_URL: wu,
        }

        const a = await setup(t, e)

        const now = Math.floor(Date.now() / 1000)

        const p: object = {
          exp: now + 3600,
          nbf: now,
          iat: now,
          hdr: {alg: "HS256", typ: "JWT"},
          pld: {},
          sgn: "xxx",
        }

        const ta: [string, string][] = [
          ["malformed", "zzz"],
          ["no audience", jwt.sign(p, "secret")],
          ["foreign audience", jwt.sign({...p, aud: "https://other.example"}, "secret")],
          ["invalid signature", jwt.sign({...p, aud: new URL(wu).origin}, "other")],
        ]

        for (const [n, v] of ta) {
          const i: RequestInit = {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: new URLSearchParams({token: v}).toString(),
          }

          const u = new URL("/oauth/introspect", `http://[${a.address}]:${a.port}/`)
          const res = await withAuth(globalThis.fetch)(u, i)
          assert.equal(res.status, 200, n)

          const b = await readFetchJson(res)
          assert.ok(b.err === undefined)
          assert.deepEqual(b.v, {active: false}, n)
        }
      })

      void test("returns active from upstream", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hl = test.mock.fn<AsyncRequestListener>(async(_, res) => {
          switch (hl.mock.callCount()) {
          case 0:
            await sendAccessToken(_, res)
            break

          case 1: {
            const b: object = {
              active: false,
            }

            const s = await sendJson(res, 200, b)
            assert.ok(s.err === undefined)

            break
          }

          default:
            assert.fail()
          }
        })

        const hp = onRequest(t, hs, hl)

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          const ab = await requestIntrospection(a, s)

          const eb: object = {
            active: false,
          }

          assert.deepEqual(ab, eb)
        }

        await Promise.race([hp, tf()])
      })

      void test("uses minimum expiration when both token and upstream have expiration", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hl = test.mock.fn<AsyncRequestListener>(async(_, res) => {
          switch (hl.mock.callCount()) {
          case 0: {
            const now = Date.now()

            const p: jwt.JwtPayload = {
              exp: Math.floor((now + 3600000) / 1000),
            }

            const o: jwt.SignOptions = {
              algorithm: "none",
            }

            const t = r.safeSync(jwt.sign, p, "", o)
            assert.ok(t.err === undefined)

            const b: object = {
              access_token: t.v,
              token_type: "test",
            }

            const s = await sendJson(res, 200, b)
            assert.ok(s.err === undefined)

            break
          }

          case 1: {
            const now = Date.now()

            const b: object = {
              active: true,
              exp: Math.floor((now + 7200000) / 1000),
            }

            const s = await sendJson(res, 200, b)
            assert.ok(s.err === undefined)

            break
          }

          default:
            assert.fail()
          }
        })

        const hp = onRequest(t, hs, hl)

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
            DOCSPACE_OAUTH_AUTH_TOKEN_TTL: 0,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          const b = await requestIntrospection(a, s)

          checkExpiration(b, 3600000)
        }

        await Promise.race([hp, tf()])
      })

      void test("uses upstream expiration when token has no expiration", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hl = test.mock.fn<AsyncRequestListener>(async(_, res) => {
          switch (hl.mock.callCount()) {
          case 0:
            await sendAccessToken(_, res)
            break

          case 1: {
            const now = Date.now()

            const b: object = {
              active: true,
              exp: Math.floor((now + 7200000) / 1000),
            }

            const s = await sendJson(res, 200, b)
            assert.ok(s.err === undefined)

            break
          }

          default:
            assert.fail()
          }
        })

        const hp = onRequest(t, hs, hl)

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
            DOCSPACE_OAUTH_AUTH_TOKEN_TTL: 0,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          const b = await requestIntrospection(a, s)

          checkExpiration(b, 7200000)
        }

        await Promise.race([hp, tf()])
      })

      void test("uses token expiration when upstream has no expiration", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hl = test.mock.fn<AsyncRequestListener>(async(_, res) => {
          switch (hl.mock.callCount()) {
          case 0: {
            const now = Date.now()

            const p: jwt.JwtPayload = {
              exp: Math.floor((now + 3600000) / 1000),
            }

            const o: jwt.SignOptions = {
              algorithm: "none",
            }

            const t = r.safeSync(jwt.sign, p, "", o)
            assert.ok(t.err === undefined)

            const b: object = {
              access_token: t.v,
              token_type: "test",
            }

            const s = await sendJson(res, 200, b)
            assert.ok(s.err === undefined)

            break
          }

          case 1: {
            const b: object = {
              active: true,
            }

            const s = await sendJson(res, 200, b)
            assert.ok(s.err === undefined)

            break
          }

          default:
            assert.fail()
          }
        })

        const hp = onRequest(t, hs, hl)

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
            DOCSPACE_OAUTH_AUTH_TOKEN_TTL: 0,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          const b = await requestIntrospection(a, s)

          checkExpiration(b, 3600000)
        }

        await Promise.race([hp, tf()])
      })

      void test("omits expiration when neither token nor upstream have expiration", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hl = test.mock.fn<AsyncRequestListener>(async(_, res) => {
          switch (hl.mock.callCount()) {
          case 0:
            await sendAccessToken(_, res)
            break

          case 1: {
            const b: object = {
              active: true,
            }

            const s = await sendJson(res, 200, b)
            assert.ok(s.err === undefined)

            break
          }

          default:
            assert.fail()
          }
        })

        const hp = onRequest(t, hs, hl)

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
            DOCSPACE_OAUTH_AUTH_TOKEN_TTL: 0,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          const ab = await requestIntrospection(a, s)

          const eb: object = {
            active: true,
          }

          assert.deepEqual(ab, eb)
        }

        await Promise.race([hp, tf()])
      })
    })
  })

  void test.suite("/oauth/register", () => {
    type Options =
      TestAllowedHostnamesOptions &
      TestCorsOptions &
      TestMethodNotAllowedOptions &
      TestUnsupportedMediaTypeOptions &
      TestRateLimitOptions &
      TestRequestIdReflectionOptions

    const o: Options = {
      env: {
        DOCSPACE_OAUTH_CLIENT_ID: "xxx",
        DOCSPACE_OAUTH_CLIENT_SECRET: "yyy",
      },
      method: "POST",
      path: "/oauth/register",
      allowed: "POST",
      contentType: "application/json",
      defaultCapacity: 10,
      defaultWindow: 60000,
      capacityEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_REGISTER_CAPACITY",
      windowEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_REGISTER_WINDOW",
    }

    testAllowedHostnames(o)
    testCors(o)
    testMethodNotAllowed(o)
    testUnsupportedMediaType(o)
    testRateLimit(o)
    testRequestIdReflection(o)

    void test.suite("endpoint availability", () => {
      void test("returns 404 when dynamic client registration is not enabled", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/oauth/register", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
        }

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 404)
      })
    })

    void test.suite("registration response", () => {
      const e: object = {
        DOCSPACE_OAUTH_CLIENT_ID: "xxx",
        DOCSPACE_OAUTH_CLIENT_SECRET: "yyy",
        DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY: "zzz",
      }

      void test("seals the redirect URIs in the client ID", async(t) => {
        const a = await setup(t, e)
        const redirects = ["https://app.example/cb", "http://127.0.0.1/", "cursor://auth/callback"]

        const id = await requestClientId(a, redirects)

        assert.deepEqual(JSON.parse(openSealed(a, "client", id)), {redirect_uris: redirects})
      })

      void test("echoes request body", async(t) => {
        const a = await setup(t, e)

        const res = await requestRegister(a, {client_id: "test", test: "test", redirect_uris: ["https://app.example/cb"]})
        assert.equal(res.status, 201)

        const b = await res.json() as Record<string, unknown>
        assert.equal(b.test, "test")
        assert.deepEqual(b.redirect_uris, ["https://app.example/cb"])
        assert.notEqual(b.client_id, "test")
      })

      void test("registers clients as public", async(t) => {
        const a = await setup(t, e)

        const ta: object[] = [
          {},
          {token_endpoint_auth_method: "client_secret_basic"},
          {client_secret: "test", client_secret_expires_at: 0},
        ]

        for (const o of ta) {
          const res = await requestRegister(a, {...o, redirect_uris: ["https://app.example/cb"]})
          assert.equal(res.status, 201)

          const b = await res.json() as Record<string, unknown>
          assert.equal(b.token_endpoint_auth_method, "none")
          assert.ok(!("client_secret" in b))
          assert.ok(!("client_secret_expires_at" in b))
        }
      })

      void test("accepts an encoded number sign in the redirect URI", async(t) => {
        const a = await setup(t, e)
        const res = await requestRegister(a, {redirect_uris: ["https://app.example/cb?a=%23"]})
        assert.equal(res.status, 201)
      })

      void test("rejects a body without a list of redirect URIs", async(t) => {
        const a = await setup(t, e)

        const ta: object[] = [
          [],
          {},
          {redirect_uris: []},
          {redirect_uris: "https://app.example/cb"},
        ]

        for (const tt of ta) {
          await checkError(await requestRegister(a, tt), "invalid_client_metadata")
        }
      })

      void test("rejects unsafe and too long redirect URIs", async(t) => {
        const a = await setup(t, {...e, DOCSPACE_SERVER_RATE_LIMITS_OAUTH_REGISTER_CAPACITY: 0})

        const ta: object[] = [
          {redirect_uris: ["https://app.example/cb", "javascript:alert(1)"]},
          {redirect_uris: ["http://app.example/cb"]},
          {redirect_uris: ["not a url"]},
          {redirect_uris: ["https://app.example/cb#"]},
          {redirect_uris: ["https://app.example/cb", "https://app.example/cb#fragment"]},
          {redirect_uris: [`https://app.example/${"a".repeat(2000)}`]},
        ]

        for (const tt of ta) {
          await checkError(await requestRegister(a, tt), "invalid_redirect_uri")
        }
      })
    })
  })

  void test.suite("registered clients", () => {
    const redirect = "https://app.example/cb"
    const verifier = "a".repeat(43)
    const pkce = {
      code_challenge: crypto.createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
    }

    const env = {
      DOCSPACE_OAUTH_CLIENT_ID: "xxx",
      DOCSPACE_OAUTH_CLIENT_SECRET: "yyy",
      DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY: "zzz",
      DOCSPACE_SERVER_RATE_LIMITS_OAUTH_AUTHORIZE_CAPACITY: 0,
      DOCSPACE_SERVER_RATE_LIMITS_OAUTH_TOKEN_CAPACITY: 0,
    }

    const authorize = async(a: net.AddressInfo, id: string, uri: string, q: Record<string, string> = pkce): Promise<Response> => {
      const u = endpoint(a, "/oauth/authorize")
      u.search = new URLSearchParams({response_type: "code", client_id: id, redirect_uri: uri, ...q}).toString()
      return await fetch(u, {redirect: "manual"})
    }

    void test("separates several errors in the description", async(t) => {
      const a = await setup(t, env)
      const uri = "http://127.0.0.1/cb"
      const id = await requestClientId(a, [uri])

      const res = await authorize(a, id, uri, {...pkce, code_challenge: `${pkce.code_challenge}=`, response_type: ""})
      const l = parseFetchLocation(res)
      assert.ok(l.err === undefined)
      assert.equal(
        l.v.searchParams.get("error_description"),
        "Parsing query: response_type: invalid_value Invalid input: expected 'code'; " +
        "code_challenge: invalid_format Must be 43 base64url characters without padding",
      )
    })

    void test("rejects a repeated parameter", async(t) => {
      const a = await setup(t, env)
      const uri = "http://127.0.0.1/cb"
      const id = await requestClientId(a, [uri])

      const send = async(name: string): Promise<Response> => {
        const u = endpoint(a, "/oauth/authorize")
        const q = new URLSearchParams({response_type: "code", client_id: id, redirect_uri: uri, ...pkce})
        q.append(name, "a")
        q.append(name, "b")
        u.search = q.toString()
        return await fetch(u, {redirect: "manual"})
      }

      const l = parseFetchLocation(await send("scope"))
      assert.ok(l.err === undefined)
      assert.equal(l.v.searchParams.get("error"), "invalid_request")

      // It is unclear which state the client expects.
      await checkError(await send("state"), "invalid_request")
    })

    const setupUpstream = async(t: test.TestContext): Promise<[net.AddressInfo, Record<string, string>[]]> => {
      const [hs, ha] = await setupHttp(t)

      const calls: Record<string, string>[] = []
      hs.on("request", (req, res) => {
        void (async() => {
          const f = await readHttpForm(req)
          assert.ok(f.err === undefined)
          calls.push(f.v as Record<string, string>)
          await sendAccessToken(req, res)
        })()
      })

      return [await setup(t, {...env, DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`}), calls]
    }

    const post = async(a: net.AddressInfo, path: string, f: Record<string, string>): Promise<Response> => {
      return await fetch(endpoint(a, path), {method: "POST", body: new URLSearchParams(f)})
    }

    void test("matches redirect URIs exactly except for the loopback port", () => {
      const ta: [string, string, boolean][] = [
        ["https://app.example/cb", "https://app.example/cb", true],
        ["https://app.example/cb/", "https://app.example/cb", false],
        ["https://app.example/cb?a=1", "https://app.example/cb", false],
        ["https://app.example:8443/cb", "https://app.example/cb", false],
        ["https://app.example.attacker.example/cb", "https://app.example/cb", false],
        ["cursor://auth/callback", "cursor://auth/callback", true],
        ["cursor://other/callback", "cursor://auth/callback", false],
        ["http://127.0.0.1:5000/cb", "http://127.0.0.1/cb", true],
        ["http://localhost:5000/cb", "http://localhost:6000/cb", true],
        ["http://[::1]:5000/cb", "http://[::1]/cb", true],
        ["http://localhost:5000", "http://localhost/", true],
        ["http://localhost:5000/other", "http://localhost/cb", false],
        ["http://localhost:5000/cb?a=1", "http://localhost/cb", false],
        ["https://localhost:5000/cb", "http://localhost/cb", false],
        ["http://localhost/cb", "http://127.0.0.1/cb", false],
        ["http://localhost@attacker.example/cb", "http://localhost/cb", false],
      ]

      for (const [q, g, ok] of ta) {
        assert.equal(matchRedirectUri(q, g), ok, `${q} ${g}`)
      }
    })

    void test("shows the consent page only for registered redirect URIs", async(t) => {
      const a = await setup(t, env)
      const id = await requestClientId(a, [redirect, "http://127.0.0.1/"])

      assert.equal((await authorize(a, id, redirect)).status, 200)
      assert.equal((await authorize(a, id, "http://127.0.0.1:5000/")).status, 200)
      await checkError(await authorize(a, id, "https://attacker.example/cb"), "invalid_request")
    })

    void test("requires PKCE before the consent page", async(t) => {
      const a = await setup(t, env)
      const id = await requestClientId(a, [redirect])

      const ta: Record<string, string>[] = [
        {},
        {code_challenge: "", code_challenge_method: ""},
      ]

      for (const tt of ta) {
        const res = await authorize(a, id, redirect, tt)
        assert.equal(res.headers.get("Set-Cookie"), null)
        assert.match(await checkErrorPage(res, "invalid_request"), /PKCE is required/)
      }

      assert.equal((await authorize(a, id, redirect)).status, 200)
    })

    const rejected: {name: string, query: Record<string, string>, error: string, description: string}[] = [
      {
        name: "foreign resource",
        query: {...pkce, resource: "https://attacker.example/mcp"},
        error: "invalid_target",
        description: "Checking resource: Resource is not served by this server",
      },
      {
        name: "plain code challenge",
        query: {...pkce, code_challenge_method: "plain"},
        error: "invalid_request",
        description: "Code challenge method must be S256",
      },
      {
        name: "padded code challenge",
        query: {...pkce, code_challenge: `${pkce.code_challenge}=`},
        error: "invalid_request",
        description: "Parsing query: code_challenge: invalid_format Must be 43 base64url characters without padding",
      },
      {
        name: "no response type",
        query: {...pkce, response_type: ""},
        error: "invalid_request",
        description: "Parsing query: response_type: invalid_value Invalid input: expected 'code'",
      },
      {
        name: "unsupported response type",
        query: {...pkce, response_type: "token"},
        error: "unsupported_response_type",
        description: "Response type must be code",
      },
      {
        name: "no code challenge",
        query: {},
        error: "invalid_request",
        description: "PKCE is required for registered clients, code challenge is missing",
      },
      {
        name: "too long state",
        query: {...pkce, state: "s".repeat(1500)},
        error: "invalid_request",
        description: "Redirect URI and state are too long",
      },
    ]

    for (const {name, query, error, description} of rejected) {
      void test.suite(`rejected request: ${name}`, () => {
        const q = {state: "sss", ...query}

        void test("returns the error to an application on this computer", async(t) => {
          const a = await setup(t, env)
          const id = await requestClientId(a, ["http://127.0.0.1/cb"])

          const res = await authorize(a, id, "http://127.0.0.1:5000/cb", q)
          assert.equal(res.status, 303)

          const l = parseFetchLocation(res)
          assert.ok(l.err === undefined)
          assert.equal(l.v.origin + l.v.pathname, "http://127.0.0.1:5000/cb")
          assert.deepEqual(Object.fromEntries(l.v.searchParams), {
            error,
            error_description: description,
            iss: endpoint(a, "/").origin,
            state: q.state,
          })
        })

        void test("asks the user before returning to other addresses", async(t) => {
          const a = await setup(t, env)
          const redirects = [redirect, "cursor://auth/callback"]
          const id = await requestClientId(a, redirects)

          for (const uri of redirects) {
            const b = await checkErrorPage(await authorize(a, id, uri, q), error)
            assert.ok(b.includes(`Reason: ${description.replaceAll("'", "&#39;")}`))
          }
        })

        void test("does not return to unregistered addresses", async(t) => {
          const a = await setup(t, env)
          const id = await requestClientId(a, [redirect])

          await checkError(await authorize(a, id, "http://127.0.0.1:5000/cb", q), "invalid_request")

          // Clients without registration may omit PKCE.
          if (name !== "no code challenge") {
            await checkError(await authorize(a, "xxx", "http://127.0.0.1:5000/cb", q), error)
          }
        })
      })
    }

    void test("does not require PKCE before the consent page from other clients", async(t) => {
      const a = await setup(t, env)

      for (const id of ["xxx", "other"]) {
        assert.equal((await authorize(a, id, redirect, {})).status, 200)
      }
    })

    void test("rejects client IDs that were not issued by this server", async(t) => {
      const a = await setup(t, env)
      const id = await requestClientId(a, [redirect])
      const v = JSON.stringify({redirect_uris: [redirect]})

      const ta: string[] = [
        "mcp-client.",
        `${id.slice(0, -4)}AAAA`,
        new Sealer({secretKey: "zzz", audience: "https://other.example"}).seal("client", v),
        sealer(a).seal("code", v).replace("mcp-code.", "mcp-client."),
      ]

      for (const tt of ta) {
        await checkError(await authorize(a, tt, redirect), "invalid_client")
        await checkError(await post(a, "/oauth/token", {grant_type: "refresh_token", refresh_token: "vvv", client_id: tt}), "invalid_client", 401)
      }
    })

    void test("rejects registered client IDs when registration is disabled", async(t) => {
      const a = await setup(t, {DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY: "zzz"})
      const id = sealer(a).seal("client", JSON.stringify({redirect_uris: [redirect]}))

      await checkError(await authorize(a, id, redirect), "invalid_client")
    })

    void test("checks the redirect URI of the consent form", async(t) => {
      const a = await setup(t, env)
      const id = await requestClientId(a, [redirect])
      const f = await requestConsentForm(a, new URLSearchParams({client_id: id, redirect_uri: redirect, ...pkce}))

      f.fields.redirect_uri = "https://attacker.example/cb"

      await checkError(await submitConsent(a, f, "allow"), "invalid_request")
    })

    const refusals: {name: string, refuse: (a: net.AddressInfo, q: URLSearchParams) => Promise<Response>}[] = [
      {
        name: "on the consent page",
        refuse: async(a, q) => {
          return await submitConsent(a, await requestConsentForm(a, q), "deny")
        },
      },
      {
        name: "in upstream",
        refuse: async(a, q) => {
          const p = await approve(a, q)
          return await requestError(a, p.state, p.cookie, "access_denied")
        },
      },
    ]

    for (const {name, refuse} of refusals) {
      void test.suite(`refusal ${name}`, () => {
        void test("returns the error to an application on this computer", async(t) => {
          const a = await setup(t, env)
          const id = await requestClientId(a, ["http://127.0.0.1/cb?a=1"])

          const res = await refuse(a, new URLSearchParams({client_id: id, redirect_uri: "http://127.0.0.1:5000/cb?a=1", state: "sss", ...pkce}))
          assert.equal(res.status, 303)

          const l = parseFetchLocation(res)
          assert.ok(l.err === undefined)
          assert.equal(l.v.origin + l.v.pathname, "http://127.0.0.1:5000/cb")
          assert.deepEqual(Object.fromEntries(l.v.searchParams), {
            a: "1",
            error: "access_denied",
            iss: endpoint(a, "/").origin,
            state: "sss",
          })
        })

        void test("does not encode the query of the redirect URI again", async(t) => {
          const a = await setup(t, env)
          const uri = "http://127.0.0.1/cb?a=a%20b&flag&c=%E4~(d)"
          const id = await requestClientId(a, [uri])

          const res = await refuse(a, new URLSearchParams({client_id: id, redirect_uri: uri, ...pkce}))
          const l = res.headers.get("Location")
          assert.ok(l?.startsWith(`${uri}&error=access_denied&`), String(l))
        })

        void test("asks the user before returning to other addresses", async(t) => {
          const a = await setup(t, env)
          const redirects = [redirect, "cursor://auth/callback", "microsoft-edge:https://attacker.example/"]
          const id = await requestClientId(a, redirects)

          for (const uri of redirects) {
            const res = await refuse(a, new URLSearchParams({client_id: id, redirect_uri: uri, ...pkce}))
            assert.equal(res.status, 200)
            assert.equal(res.headers.get("Location"), null)

            const b = await res.text()
            assert.ok(b.includes("Access denied"))

            const h = /<a href="([^"]*)">/.exec(b)
            assert.ok(h)
            assert.ok(h[1].startsWith(`${uri}?error=access_denied&#38;iss=`), h[1])

            if (uri !== redirect) {
              assert.ok(b.includes(`<p class="name">${uri}</p>`), uri)
            }
          }
        })

        void test("does not return to unregistered addresses", async(t) => {
          const a = await setup(t, env)

          for (const id of ["xxx", "other"]) {
            const res = await refuse(a, new URLSearchParams({client_id: id, redirect_uri: "http://127.0.0.1:5000/cb", ...pkce}))
            assert.equal(res.status, 200)
            assert.equal(res.headers.get("Location"), null)

            const b = await res.text()
            assert.ok(b.includes("Access denied"))
            assert.ok(!b.includes("<a "))
          }
        })
      })
    }

    void test("does not return to the client after a refusal submitted from another site", async(t) => {
      const a = await setup(t, env)
      const id = await requestClientId(a, ["http://127.0.0.1/cb"])
      const f = await requestConsentForm(a, new URLSearchParams({client_id: id, redirect_uri: "http://127.0.0.1/cb", ...pkce}))

      const ta: [ConsentForm, number][] = [
        [{...f, cookie: ""}, 200],
        [{...f, fields: {...f.fields, csrf: "bad"}}, 403],
      ]

      for (const [tt, status] of ta) {
        const res = await submitConsent(a, tt, "deny")
        assert.equal(res.status, status)
        assert.equal(res.headers.get("Location"), null)
        assert.ok(!(await res.text()).includes("<a "))
      }
    })

    void test("asks again after a refusal on an outdated page", async(t) => {
      const a = await setup(t, env)
      const id = await requestClientId(a, ["http://127.0.0.1/cb"])
      const q = new URLSearchParams({client_id: id, redirect_uri: "http://127.0.0.1/cb", state: "sss", ...pkce})

      // Pages opened at the same time on a first visit get different tokens, and
      // the browser keeps only the last cookie.
      const old = await requestConsentForm(a, q)
      const {cookie} = await requestConsentForm(a, q)

      let res = await submitConsent(a, {...old, cookie}, "deny")
      assert.equal(res.status, 403)
      assert.equal(res.headers.get("Location"), null)

      const b = await res.text()
      assert.ok(b.includes("Please choose again"))

      res = await submitConsent(a, {cookie, fields: readFields(b)}, "deny")
      assert.equal(res.status, 303)

      const l = parseFetchLocation(res)
      assert.ok(l.err === undefined)
      assert.equal(l.v.searchParams.get("error"), "access_denied")
      assert.equal(l.v.searchParams.get("state"), "sss")
    })

    void test("does not return an upstream error to the client in another browser", async(t) => {
      const a = await setup(t, env)
      const id = await requestClientId(a, ["http://127.0.0.1/cb"])
      const p = await approve(a, new URLSearchParams({client_id: id, redirect_uri: "http://127.0.0.1/cb", ...pkce}))

      await checkError(await requestError(a, p.state, "", "access_denied"), "invalid_request", 403)
      await checkError(await requestError(a, "bad", p.cookie, "access_denied"), "invalid_request")
    })

    void test("returns other upstream errors to the client", async(t) => {
      const a = await setup(t, env)
      const id = await requestClientId(a, ["http://127.0.0.1/cb", redirect])

      let p = await approve(a, new URLSearchParams({client_id: id, redirect_uri: "http://127.0.0.1/cb", ...pkce}))
      let res = await requestError(a, p.state, p.cookie, "invalid_scope")
      const l = parseFetchLocation(res)
      assert.ok(l.err === undefined)
      assert.equal(l.v.searchParams.get("error"), "invalid_scope")

      p = await approve(a, new URLSearchParams({client_id: id, redirect_uri: redirect, ...pkce}))
      res = await requestError(a, p.state, p.cookie, "invalid_scope")
      assert.ok((await res.text()).includes("Sign-in failed"))
    })

    void test("sends the shared client ID to upstream", async(t) => {
      const [a, calls] = await setupUpstream(t)
      const id = await requestClientId(a, [redirect])
      const query = {client_id: id, redirect_uri: redirect, ...pkce}

      const c = await submitConsent(a, await requestConsentForm(a, new URLSearchParams(query)), "allow")
      const l = parseFetchLocation(c)
      assert.ok(l.err === undefined)
      assert.equal(l.v.searchParams.get("client_id"), "xxx")

      const code = await requestCode(a, {query})

      let res = await post(a, "/oauth/token", {grant_type: "authorization_code", client_id: id, code, code_verifier: verifier})
      assert.equal(res.status, 200)

      res = await post(a, "/oauth/token", {grant_type: "refresh_token", client_id: id, refresh_token: "vvv"})
      assert.equal(res.status, 200)

      await post(a, "/oauth/revoke", {client_id: id, token: "vvv"})

      assert.deepEqual(calls.map((c) => [c.client_id, c.client_secret]), Array(3).fill(["xxx", "yyy"]))
    })

    void test("keeps the state short for a client with many redirect URIs", async(t) => {
      const [a, calls] = await setupUpstream(t)
      const redirects = [redirect, ...Array.from({length: 19}, (_, i) => `https://app.example/${i}/`.padEnd(95, "a"))]
      const id = await requestClientId(a, redirects)
      assert.ok(id.length > 2500)

      const p = await approve(a, new URLSearchParams({client_id: id, redirect_uri: redirect, ...pkce}))
      assert.ok(p.state.length < 1000, `${p.state.length}`)

      const l = parseFetchLocation(await requestCallback(a, p.state, p.cookie))
      assert.ok(l.err === undefined)
      const code = l.v.searchParams.get("code")
      assert.ok(code)

      const f = {grant_type: "authorization_code", client_id: id, code, code_verifier: verifier}
      assert.equal((await post(a, "/oauth/token", f)).status, 200)
      assert.equal(calls.length, 1)
    })

    void test("rejects a redirect URI and a state that are too long for upstream", async(t) => {
      const a = await setup(t, env)
      const long = `https://app.example/${"a".repeat(1900)}`
      const id = await requestClientId(a, [redirect, long])

      const ta: Record<string, string>[] = [
        {redirect_uri: long},
        {redirect_uri: redirect, state: "s".repeat(1500)},
      ]

      for (const tt of ta) {
        const u = endpoint(a, "/oauth/authorize")
        u.search = new URLSearchParams({response_type: "code", client_id: id, ...pkce, ...tt}).toString()
        await checkErrorPage(await fetch(u, {redirect: "manual"}), "invalid_request")

        const c = await requestConsentForm(a, new URLSearchParams({client_id: id, redirect_uri: redirect, ...pkce}))
        Object.assign(c.fields, tt)
        await checkErrorPage(await submitConsent(a, c, "allow"), "invalid_request")
      }

      const p = await approve(a, new URLSearchParams({client_id: id, redirect_uri: redirect, state: "s".repeat(1000), ...pkce}))
      assert.ok(p.state.length <= 2048)
    })

    void test("rejects a code issued to another client", async(t) => {
      const [a, calls] = await setupUpstream(t)
      const id = await requestClientId(a, [redirect])
      const other = await requestClientId(a, [redirect])
      const code = await requestCode(a, {query: {client_id: id, redirect_uri: redirect, ...pkce}})

      for (const tt of [other, "xxx"]) {
        const f = {grant_type: "authorization_code", client_id: tt, code, code_verifier: verifier}
        await checkError(await post(a, "/oauth/token", f), "invalid_grant")
      }

      assert.deepEqual(calls, [])
    })

    void test("rejects a refresh token issued to another client", async(t) => {
      const [a, calls] = await setupUpstream(t)
      const id = await requestClientId(a, [redirect])
      const other = await requestClientId(a, [redirect])
      const s = sealRefresh(sealer(a), "www", id)

      for (const tt of [other, "xxx"]) {
        const f = {grant_type: "refresh_token", client_id: tt, refresh_token: s}
        await checkError(await post(a, "/oauth/token", f), "invalid_grant")
      }

      assert.equal(calls.length, 0)

      const res = await post(a, "/oauth/token", {grant_type: "refresh_token", client_id: id, refresh_token: s})
      assert.equal(res.status, 200)
      assert.deepEqual(calls.map((c) => c.refresh_token), ["www"])
    })

    void test("revokes a token only for the client it was issued to", async(t) => {
      const [a, calls] = await setupUpstream(t)
      const id = await requestClientId(a, [redirect])
      const other = await requestClientId(a, [redirect])
      const code = await requestCode(a, {query: {client_id: id, redirect_uri: redirect, ...pkce}})

      const res = await post(a, "/oauth/token", {grant_type: "authorization_code", client_id: id, code, code_verifier: verifier})
      assert.equal(res.status, 200)
      const {access_token: access} = await res.json() as {access_token: string}
      calls.length = 0

      const refresh = sealRefresh(sealer(a), "www", id)

      for (const token of [access, refresh]) {
        for (const tt of [other, "xxx"]) {
          await checkError(await post(a, "/oauth/revoke", {client_id: tt, token}), "invalid_grant")
        }
      }

      assert.equal(calls.length, 0)

      for (const token of [access, refresh]) {
        assert.equal((await post(a, "/oauth/revoke", {client_id: id, token})).status, 200)
      }

      assert.equal(calls.length, 2)
      assert.notEqual(calls[0].token, access)
      assert.equal(calls[1].token, "www")
    })

    void test("revokes tokens issued before the encryption for any client", async(t) => {
      const [a, calls] = await setupUpstream(t)
      const id = await requestClientId(a, [redirect])
      const ut = jwt.sign({sub: "user"}, "qqq", {algorithm: "HS256"})
      const [hdr, pld, sgn] = ut.split(".")
      const parse = (v: string): unknown => JSON.parse(Buffer.from(v, "base64url").toString())
      const now = Math.floor(Date.now() / 1000)
      const token = jwt.sign({nbf: now, iat: now, hdr: parse(hdr), pld: parse(pld), sgn}, "zzz")

      assert.equal((await post(a, "/oauth/revoke", {client_id: id, token})).status, 200)
      assert.deepEqual(calls.map((c) => c.token), [ut])
    })

    void test("still accepts the shared client ID with any redirect URI", async(t) => {
      const a = await setup(t, env)

      assert.equal((await authorize(a, "xxx", redirect)).status, 200)
    })

    void test("logs which clients use the shared client ID and omit the resource", async(t) => {
      let out = ""
      const a = await setup(t, env, (s) => {
        out += s
      })

      const shared = "OAuth request with the shared client ID"
      const missing = "OAuth request without resource"
      const headers = {"User-Agent": `test/1.0 ${"a".repeat(300)}`}
      const userAgent = headers["User-Agent"].slice(0, 200)

      const read = async(n: number): Promise<object[]> => {
        const parse = (): Record<string, unknown>[] => out.split("\n").slice(0, -1).map((l) => logfmt.parse(l)).filter((l) => l.level === "WRN")
        for (let i = 0; i < 100 && parse().length < n; i += 1) {
          await timers.setTimeout(50)
        }
        const ls = parse().map(({time: _t, level: _l, request_id: _r, ...o}) => o)
        out = ""
        return ls
      }

      const get = async(id: string, uri: string): Promise<void> => {
        const u = endpoint(a, "/oauth/authorize")
        u.search = new URLSearchParams({response_type: "code", client_id: id, redirect_uri: uri, ...pkce}).toString()
        assert.equal((await fetch(u, {headers})).status, 200)
      }

      const authorizeLog = {endpoint: "/oauth/authorize", user_agent: userAgent}

      await get("xxx", "https://app.example:8443/cb?secret=1")
      assert.deepEqual(await read(2), [
        {msg: shared, ...authorizeLog, redirect: "https://app.example:8443"},
        {msg: missing, ...authorizeLog, redirect: "https://app.example:8443", client: "shared"},
      ])

      await get(await requestClientId(a, ["cursor://auth/cb"]), "cursor://auth/cb")
      assert.deepEqual(await read(1), [
        {msg: missing, ...authorizeLog, redirect: "cursor://auth", client: "registered"},
      ])

      await get("other", redirect)
      assert.deepEqual(await read(1), [
        {msg: missing, ...authorizeLog, redirect: "https://app.example", client: "own"},
      ])

      const tokenLog = {endpoint: "/oauth/token", user_agent: userAgent}

      // The code is invalid, so the request does not reach upstream.
      const body = new URLSearchParams({grant_type: "authorization_code", client_id: "xxx", code: "ccc", redirect_uri: redirect})
      await checkError(await fetch(endpoint(a, "/oauth/token"), {method: "POST", headers, body}), "invalid_grant")
      assert.deepEqual(await read(2), [
        {msg: shared, ...tokenLog, redirect: "https://app.example"},
        {msg: missing, ...tokenLog, redirect: "https://app.example", client: "shared"},
      ])

      body.set("resource", endpoint(a, "/mcp").href)
      body.set("redirect_uri", `https://${"a".repeat(90000)}.example/cb`)
      await checkError(await fetch(endpoint(a, "/oauth/token"), {method: "POST", headers, body}), "invalid_grant")
      assert.deepEqual(await read(1), [
        {msg: shared, ...tokenLog, redirect: `https://${"a".repeat(192)}`},
      ])

      body.append("redirect_uri", redirect)
      await checkError(await fetch(endpoint(a, "/oauth/token"), {method: "POST", headers, body}), "invalid_request")
      assert.deepEqual(await read(1), [
        {msg: shared, ...tokenLog},
      ])
    })
  })

  void test.suite("/oauth/revoke", () => {
    type Options =
      TestAllowedHostnamesOptions &
      TestCorsOptions &
      TestMethodNotAllowedOptions &
      TestUnsupportedMediaTypeOptions &
      TestRateLimitOptions &
      TestClientAuthErrorHandlingOptions &
      TestClientAuthOptions &
      TestUserAgentOptions &
      TestAbortPropagationOptions &
      TestProxyHeaderForwardingOptions &
      TestProxyErrorHandlingOptions &
      TestRequestIdReflectionOptions &
      TestRequestIdForwardingOptions

    const o: Options = {
      env: {},
      method: "POST",
      path: "/oauth/revoke",
      allowed: "POST",
      contentType: "application/x-www-form-urlencoded",
      defaultCapacity: 10,
      defaultWindow: 60000,
      capacityEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_REVOKE_CAPACITY",
      windowEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_REVOKE_WINDOW",
      skipCredentials: false,
      body: {
        token: "vvv",
      },
    }

    testAllowedHostnames(o)
    testCors(o)
    testMethodNotAllowed(o)
    testUnsupportedMediaType(o)
    testRateLimit(o)
    testClientAuthErrorHandling(o)
    testClientAuth(o)
    testUserAgent(o)
    testAbortPropagation(o)
    testProxyHeaderForwarding(o)
    testProxyErrorHandling(o)
    testRequestIdReflection(o)
    testRequestIdForwarding(o)

    void test.suite("error handling", () => {
      void test("returns error when token parameter is missing", async(t) => {
        const e: object = {
          DOCSPACE_OAUTH_BASE_URL: "http://localhost:8020/",
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, "/oauth/revoke", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "invalid_request",
          error_description: "Parsing body\n" +
            "\t\ttoken: invalid_type Invalid input: expected string, received undefined",
        }

        assert.deepEqual(ab.v, eb)
      })

      void test("returns error when upstream is unreachable", async(t) => {
        const e: object = {
          DOCSPACE_OAUTH_BASE_URL: "http://localhost:8020/",
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, "/oauth/revoke", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        f.set("token", "vvv")

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 500)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const d = "Revoking token\n" +
          "\tMaking bare request\n" +
          "\t\tMaking native request\n" +
          "\t\t\tfetch failed\n" +
          "\t\t\t\t" // there will be a platform-specific fetch error

        assert.ok(ab.v && typeof ab.v === "object")
        assert.deepEqual(Object.keys(ab.v), ["error", "error_description"])
        assert.ok("error" in ab.v && typeof ab.v.error === "string")
        assert.ok(ab.v.error === "server_error")
        assert.ok("error_description" in ab.v && typeof ab.v.error_description === "string")
        assert.ok(ab.v.error_description.startsWith(d))
      })
    })

    void test.suite("token handling", () => {
      const requestRevocation = async(a: net.AddressInfo, f: URLSearchParams): Promise<void> => {
        const u = r.safeNew(URL, "/oauth/revoke", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 200)
      }

      void test("unwraps and forwards original token to upstream", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hl = test.mock.fn<AsyncRequestListener>(async(req, res) => {
          const ab = await readHttpForm(req)
          assert.ok(ab.err === undefined)

          const eb: object = {
            token: ot,
          }

          assert.partialDeepStrictEqual(ab.v, eb)

          res.end()
        })

        const hp = onRequest(t, hs, hl)

        const hf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_SERVER_BASE_URL: wu,
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const f = new URLSearchParams()

          f.set("token", wt)

          await requestRevocation(a, f)
        }

        await Promise.race([hp, hf()])

        assert.ok(hl.mock.callCount() === 1)
      })

      void test("forwards non-wrapped token as-is to upstream", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hl = test.mock.fn<AsyncRequestListener>(async(req, res) => {
          const ab = await readHttpForm(req)
          assert.ok(ab.err === undefined)

          const eb: object = {
            token: "vvv",
          }

          assert.partialDeepStrictEqual(ab.v, eb)

          res.end()
        })

        const hp = onRequest(t, hs, hl)

        const hf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const f = new URLSearchParams()

          f.set("token", "vvv")

          await requestRevocation(a, f)
        }

        await Promise.race([hp, hf()])

        assert.ok(hl.mock.callCount() === 1)
      })

      const ta: string[] = [
        "access_token",
        "refresh_token",
      ]

      for (const tt of ta) {
        void test(`forwards token_type_hint ${tt} when provided`, async(t) => {
          const [hs, ha] = await setupHttp(t)

          const hl = test.mock.fn<AsyncRequestListener>(async(req, res) => {
            const ab = await readHttpForm(req)
            assert.ok(ab.err === undefined)

            const eb: object = {
              token_type_hint: tt,
            }

            assert.partialDeepStrictEqual(ab.v, eb)

            res.end()
          })

          const hp = onRequest(t, hs, hl)

          const hf = async(): Promise<void> => {
            const e: object = {
              DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
            }

            const a = await setup(t, e)

            const f = new URLSearchParams()

            f.set("token", wt)
            f.set("token_type_hint", tt)

            await requestRevocation(a, f)
          }

          await Promise.race([hp, hf()])

          assert.ok(hl.mock.callCount() === 1)
        })
      }
    })
  })

  void test.suite("/oauth/token", () => {
    type Options =
      TestAllowedHostnamesOptions &
      TestCorsOptions &
      TestMethodNotAllowedOptions &
      TestUnsupportedMediaTypeOptions &
      TestRateLimitOptions &
      TestClientAuthErrorHandlingOptions &
      TestClientAuthOptions &
      TestUserAgentOptions &
      TestAbortPropagationOptions &
      TestProxyHeaderForwardingOptions &
      TestProxyErrorHandlingOptions &
      TestRequestIdReflectionOptions &
      TestRequestIdForwardingOptions

    const o: Options = {
      env: {},
      method: "POST",
      path: "/oauth/token",
      allowed: "POST",
      contentType: "application/x-www-form-urlencoded",
      defaultCapacity: 10,
      defaultWindow: 60000,
      capacityEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_TOKEN_CAPACITY",
      windowEnv: "DOCSPACE_SERVER_RATE_LIMITS_OAUTH_TOKEN_WINDOW",
      skipCredentials: false,
      body: {
        grant_type: "refresh_token",
        refresh_token: "zzz",
      },
    }

    testAllowedHostnames(o)
    testCors(o)
    testMethodNotAllowed(o)
    testUnsupportedMediaType(o)
    testRateLimit(o)
    testClientAuthErrorHandling(o)
    testClientAuth(o)
    testUserAgent(o)
    testAbortPropagation(o)
    testProxyHeaderForwarding(o)
    testProxyErrorHandling(o)
    testRequestIdReflection(o)
    testRequestIdForwarding(o)

    void test.suite("error handling", () => {
      void test("returns error when grant_type is missing", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/oauth/token", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 400)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "invalid_request",
          error_description: "Parsing body\n" +
            "\t\tinvalid_union: Invalid input",
        }

        assert.deepEqual(ab.v, eb)
      })

      void test("returns error when code is missing", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/oauth/token", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        f.set("grant_type", "authorization_code")

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 400)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "invalid_request",
          error_description: "Parsing body\n" +
            "\t\tinvalid_union: Invalid input",
        }

        assert.deepEqual(ab.v, eb)
      })

      void test("returns error when refresh_token is missing", async(t) => {
        const a = await setup(t, {})

        const u = r.safeNew(URL, "/oauth/token", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        f.set("grant_type", "refresh_token")

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 400)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const eb: object = {
          error: "invalid_request",
          error_description: "Parsing body\n" +
            "\t\tinvalid_union: Invalid input",
        }

        assert.deepEqual(ab.v, eb)
      })

      void test("returns error when upstream is unreachable", async(t) => {
        const e: object = {
          DOCSPACE_OAUTH_BASE_URL: "http://localhost:8020/",
        }

        const a = await setup(t, e)

        const u = r.safeNew(URL, "/oauth/token", `http://[${a.address}]:${a.port}/`)
        assert.ok(u.err === undefined)

        const f = new URLSearchParams()

        f.set("grant_type", "authorization_code")
        f.set("code", await requestCode(a))
        f.set("redirect_uri", "http://localhost:8030")

        const i: RequestInit = {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: f.toString(),
        }

        const fetch = withAuth(globalThis.fetch)

        const res = await r.safeAsync(fetch, u.v, i)
        assert.ok(res.err === undefined)

        assert.ok(res.v.status === 500)

        const ab = await readFetchJson(res.v)
        assert.ok(ab.err === undefined)

        const d = "Requesting token\n" +
          "\tMaking request\n" +
          "\t\tMaking bare request\n" +
          "\t\t\tMaking native request\n" +
          "\t\t\t\tfetch failed\n" +
          "\t\t\t\t\t" // there will be a platform-specific fetch error

        assert.ok(ab.v && typeof ab.v === "object")
        assert.deepEqual(Object.keys(ab.v), ["error", "error_description"])
        assert.ok("error" in ab.v && typeof ab.v.error === "string")
        assert.ok(ab.v.error === "server_error")
        assert.ok("error_description" in ab.v && typeof ab.v.error_description === "string")
        assert.ok(ab.v.error_description.startsWith(d))
      })

      void test("returns error when upstream returns invalid token type", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          const b: object = {
            access_token: "invalid",
            token_type: "test",
          }

          const s = await sendJson(res, 200, b)
          assert.ok(s.err === undefined)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const u = r.safeNew(URL, "/oauth/token", `http://[${a.address}]:${a.port}/`)
          assert.ok(u.err === undefined)

          const f = new URLSearchParams()

          f.set("grant_type", "authorization_code")
          f.set("code", await requestCode(a))
          f.set("redirect_uri", "http://localhost:8030")

          const i: RequestInit = {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: f.toString(),
          }

          const fetch = withAuth(globalThis.fetch)

          const res = await r.safeAsync(fetch, u.v, i)
          assert.ok(res.err === undefined)

          assert.ok(res.v.status === 500)

          const ab = await readFetchJson(res.v)
          assert.ok(ab.err === undefined)

          const eb: object = {
            error: "server_error",
            error_description: "Encoding token\n" +
              "\tInvalid token",
          }

          assert.deepEqual(ab.v, eb)
        }

        await Promise.race([hp, tf()])
      })
    })

    void test.suite("resource", () => {
      const ta: Record<string, string>[] = [
        {grant_type: "authorization_code"},
        {grant_type: "refresh_token", refresh_token: "zzz"},
      ]

      const e: object = {
        DOCSPACE_SERVER_RATE_LIMITS_OAUTH_TOKEN_CAPACITY: 0,
      }

      for (const {...tt} of ta) {
        void test(`rejects foreign resources for ${tt.grant_type} without calling upstream`, async(t) => {
          const [hs, ha] = await setupHttp(t)

          let calls = 0
          hs.on("request", (_, res) => {
            calls += 1
            res.end()
          })

          const a = await setup(t, {...e, DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`})

          if (tt.grant_type === "authorization_code") {
            tt.code = await requestCode(a)
            tt.redirect_uri = "http://localhost:8030"
          }

          for (const v of foreignResources) {
            const res = await requestToken(a, tt, [resolveResource(a, v)])
            await checkError(res, "invalid_target")
          }

          const res = await requestToken(a, tt, [resolveResource(a, "/mcp"), "https://attacker.example/mcp"])
          await checkError(res, "invalid_target")

          assert.equal(calls, 0)
        })

        void test(`accepts own resources for ${tt.grant_type}`, async(t) => {
          const [hs, ha] = await setupHttp(t)

          hs.on("request", (req, res) => {
            void sendAccessToken(req, res)
          })

          const a = await setup(t, {...e, DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`})

          if (tt.grant_type === "authorization_code") {
            tt.code = await requestCode(a)
            tt.redirect_uri = "http://localhost:8030"
          }

          for (const v of ownResources) {
            const res = await requestToken(a, tt, [resolveResource(a, v)])
            assert.equal(res.status, 200, v)

            const b = await readFetchJson(res)
            assert.ok(b.err === undefined)
            assert.ok(b.v && typeof b.v === "object")
            assert.ok("access_token" in b.v && typeof b.v.access_token === "string")

            checkJwtPayload(b.v.access_token, {aud: `http://[${a.address}]:${a.port}`})
          }
        })
      }
    })

    void test.suite("authorization code", () => {
      const verifier = "a".repeat(43)
      const challenge = crypto.createHash("sha256").update(verifier).digest("base64url")
      const redirect = "http://localhost:8030"
      const pkce = {code_challenge: challenge, code_challenge_method: "S256"}

      const setupPublic = async(t: test.TestContext, e: object = {}): Promise<[net.AddressInfo, Record<string, string>[]]> => {
        const [hs, ha] = await setupHttp(t)

        const calls: Record<string, string>[] = []
        hs.on("request", (req, res) => {
          void (async() => {
            const f = await readHttpForm(req)
            assert.ok(f.err === undefined)
            calls.push(f.v as Record<string, string>)
            await sendAccessToken(req, res)
          })()
        })

        const a = await setup(t, {
          DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          DOCSPACE_OAUTH_CLIENT_ID: "xxx",
          DOCSPACE_OAUTH_CLIENT_SECRET: "yyy",
          DOCSPACE_SERVER_RATE_LIMITS_OAUTH_TOKEN_CAPACITY: 0,
          ...e,
        })

        return [a, calls]
      }

      const exchange = async(a: net.AddressInfo, f: Record<string, string>): Promise<Response> => {
        const body = new URLSearchParams({grant_type: "authorization_code", client_id: "xxx", ...f})
        return await fetch(endpoint(a, "/oauth/token"), {method: "POST", body})
      }

      void test("exchanges the code with the right verifier", async(t) => {
        const [a, calls] = await setupPublic(t)
        const code = await requestCode(a, {query: pkce})

        let res = await exchange(a, {code, redirect_uri: redirect, code_verifier: verifier})
        assert.equal(res.status, 200)

        res = await exchange(a, {code, code_verifier: verifier})
        assert.equal(res.status, 200)

        assert.deepEqual(calls.map((c) => c.code), ["vvv", "vvv"])
      })

      void test("rejects a code that does not match the request", async(t) => {
        const [a, calls] = await setupPublic(t)
        const code = await requestCode(a, {query: pkce})
        const plain = await requestCode(a)
        const other = await requestCode(a, {query: {...pkce, client_id: "other"}})

        const ta: Record<string, string>[] = [
          {code},
          {code, code_verifier: "b".repeat(43)},
          {code, code_verifier: verifier, redirect_uri: "https://attacker.example/cb"},
          {code: plain, redirect_uri: redirect},
          {code: plain, redirect_uri: redirect, code_verifier: verifier},
          {code: plain, client_secret: "yyy"},
          {code: other, code_verifier: verifier},
          {code: "vvv", code_verifier: verifier},
          {code: `${code.slice(0, -4)}AAAA`, code_verifier: verifier},
        ]

        for (const tt of ta) {
          await checkError(await exchange(a, tt), "invalid_grant")
        }

        assert.deepEqual(calls, [])
      })

      void test("sends upstream the verifier of the sign-in that received the code", async(t) => {
        const [a, calls] = await setupPublic(t)
        const victim = await approve(a, new URLSearchParams(pkce))
        const attacker = await approve(a, new URLSearchParams(pkce))

        for (const p of [victim, attacker]) {
          const l = parseFetchLocation(await requestCallback(a, p.state, p.cookie, "victim"))
          assert.ok(l.err === undefined)

          const code = l.v.searchParams.get("code")
          assert.ok(code)
          assert.equal((await exchange(a, {code, code_verifier: verifier})).status, 200)
        }

        assert.deepEqual(calls.map((c) => c.code), ["victim", "victim"])
        assert.deepEqual(
          calls.map((c) => crypto.createHash("sha256").update(c.code_verifier).digest("base64url")),
          [victim.challenge, attacker.challenge],
        )
        assert.notEqual(victim.challenge, attacker.challenge)
      })

      void test("accepts a code without PKCE from a client with a secret", async(t) => {
        const [a, calls] = await setupPublic(t)
        const code = await requestCode(a)

        const res = await exchange(a, {code, redirect_uri: redirect, client_secret: "yyy"})
        assert.equal(res.status, 200)
        assert.equal(calls.length, 1)
      })

      void test("requires PKCE from a client with an empty secret", async(t) => {
        const [a, calls] = await setupPublic(t, {DOCSPACE_OAUTH_CLIENT_ID: "", DOCSPACE_OAUTH_CLIENT_SECRET: ""})
        const plain = await requestCode(a)
        const code = await requestCode(a, {query: pkce})

        let res = await exchange(a, {code: plain, redirect_uri: redirect, client_secret: ""})
        await checkError(res, "invalid_grant")
        assert.deepEqual(calls, [])

        res = await exchange(a, {code, code_verifier: verifier, client_secret: ""})
        assert.equal(res.status, 200)
        assert.equal(calls.length, 1)
      })

      void test("checks the format of the verifier", async(t) => {
        const [a, calls] = await setupPublic(t)

        const request = async(v: string): Promise<Response> => {
          const c = crypto.createHash("sha256").update(v).digest("base64url")
          const code = await requestCode(a, {query: {...pkce, code_challenge: c}})
          return await exchange(a, {code, code_verifier: v})
        }

        for (const v of ["a".repeat(42), "a".repeat(129), `${"a".repeat(43)}+`, `${"a".repeat(43)}\n`]) {
          await checkError(await request(v), "invalid_request")
        }

        assert.deepEqual(calls, [])

        for (const v of ["a".repeat(43), "aZ09-._~".repeat(16)]) {
          const res = await request(v)
          assert.equal(res.status, 200, v)
        }

        assert.equal(calls.length, 2)
      })

      void test("treats empty parameters as omitted", async(t) => {
        const [a, calls] = await setupPublic(t)
        const code = await requestCode(a, {query: pkce})
        const plain = await requestCode(a, {query: {code_challenge: "", code_challenge_method: ""}})

        const accepted: Record<string, string>[] = [
          {code, redirect_uri: "", code_verifier: verifier},
          {code: plain, redirect_uri: redirect, code_verifier: "", client_secret: "yyy"},
        ]

        for (const tt of accepted) {
          const res = await exchange(a, tt)
          assert.equal(res.status, 200)
        }

        assert.equal(calls.length, accepted.length)

        const rejected: Record<string, string>[] = [
          {code, redirect_uri: redirect, code_verifier: ""},
          {code: plain, redirect_uri: redirect, code_verifier: ""},
          {code: plain, redirect_uri: "", client_secret: "yyy"},
        ]

        for (const tt of rejected) {
          await checkError(await exchange(a, tt), "invalid_grant")
        }

        assert.equal(calls.length, accepted.length)
      })

      void test("rejects an expired code", (t) => {
        t.mock.timers.enable({apis: ["Date"], now: 1})

        const c = new Codes(new Sealer({secretKey: "zzz", audience: "x"}))
        const code = c.encode({code: "vvv", code_verifier: "www", client_id_hash: sha256("xxx"), redirect_uri: redirect})
        const e = {clientId: "xxx", clientAuthenticated: true, redirectUri: redirect, codeVerifier: undefined}

        t.mock.timers.tick(5 * 60 * 1000 - 1)
        assert.deepEqual(c.exchange(code, e).v, {code: "vvv", code_verifier: "www"})

        t.mock.timers.tick(1)
        assert.match(c.exchange(code, e).err?.message ?? "", /expired/)
      })

      void test("rejects a challenge that is not S256", async(t) => {
        const a = await setup(t, {})

        const ta: Record<string, string>[] = [
          {code_challenge: challenge},
          {code_challenge: challenge, code_challenge_method: "plain"},
          {code_challenge: "short", code_challenge_method: "S256"},
        ]

        for (const tt of ta) {
          const q = new URLSearchParams({response_type: "code", client_id: "xxx", redirect_uri: redirect, ...tt})
          await checkError(await fetch(endpoint(a, `/oauth/authorize?${q.toString()}`)), "invalid_request")
        }
      })
    })

    void test.suite("sealed refresh token", () => {
      void test("opens the token for upstream", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const tokens: unknown[] = []
        hs.on("request", (req, res) => {
          void (async() => {
            const f = await readHttpForm(req)
            assert.ok(f.err === undefined)
            tokens.push(f.v.refresh_token ?? f.v.token)
            await sendAccessToken(req, res)
          })()
        })

        const a = await setup(t, {DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`})
        const s = sealRefresh(sealer(a), "www", "xxx")

        const res = await requestToken(a, {grant_type: "refresh_token", refresh_token: s}, [])
        assert.equal(res.status, 200)

        const rv = await withAuth(globalThis.fetch)(endpoint(a, "/oauth/revoke"), {
          method: "POST",
          headers: {"Content-Type": "application/x-www-form-urlencoded"},
          body: new URLSearchParams({token: s}).toString(),
        })
        assert.equal(rv.status, 200)

        assert.deepEqual(tokens, ["www", "www"])
      })

      void test("logs the exchange of a token issued before the encryption", async(t) => {
        const [hs, ha] = await setupHttp(t)

        hs.on("request", (req, res) => {
          void (async() => {
            const f = await readHttpForm(req)
            assert.ok(f.err === undefined)
            if (f.v.refresh_token === "invalid") {
              res.writeHead(400, {"Content-Type": "application/json"})
              res.end(JSON.stringify({error: "invalid_grant"}))
              return
            }
            await sendAccessToken(req, res)
          })()
        })

        let out = ""
        const a = await setup(t, {DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`}, (s) => {
          out += s
        })

        const msg = "OAuth refresh token issued before the encryption"
        const read = (): Record<string, unknown>[] => out.split("\n").slice(0, -1).map((l) => logfmt.parse(l)).filter((l) => l.msg === msg)

        const send = async(token: string): Promise<number> => {
          const res = await fetch(endpoint(a, "/oauth/token"), {
            method: "POST",
            headers: {"User-Agent": "test/1.0"},
            body: new URLSearchParams({grant_type: "refresh_token", client_id: "other", client_secret: "sss", refresh_token: token}),
          })
          return res.status
        }

        assert.equal(await send("invalid"), 400)
        assert.equal(await send(sealRefresh(sealer(a), "www", "other")), 200)
        assert.equal(await send("legacy-value"), 200)

        for (let i = 0; i < 100 && read().length === 0; i += 1) {
          await timers.setTimeout(50)
        }

        const ls = read().map(({time: _t, level: _l, request_id: _r, ...o}) => o)
        assert.deepEqual(ls, [{msg, endpoint: "/oauth/token", user_agent: "test/1.0", client: "own"}])
        assert.ok(!out.includes("legacy-value"))
      })

      void test("rejects a token sealed for another server or purpose", async(t) => {
        const a = await setup(t, {})

        const ta: string[] = [
          sealRefresh(new Sealer({secretKey: "zzz", audience: "https://attacker.example"}), "www", "xxx"),
          sealRefresh(new Sealer({secretKey: "other", audience: `http://[${a.address}]:${a.port}`}), "www", "xxx"),
          sealer(a).seal("refresh", "www"),
          sealer(a).seal("code", JSON.stringify(sealedToken("www", "xxx"))).replace("mcp-code.", "mcp-refresh."),
          "mcp-refresh.AAAA",
        ]

        for (const tt of ta) {
          const res = await requestToken(a, {grant_type: "refresh_token", refresh_token: tt}, [])
          await checkError(res, "invalid_grant")
        }
      })
    })

    void test.suite("upstream request parameters", () => {
      void test("forwards authorization code grant to upstream", async(t) => {
        let sa: net.AddressInfo | undefined

        const [hs, ha] = await setupHttp(t)

        const hl = test.mock.fn<AsyncRequestListener>(async(req, res) => {
          assert.ok(sa)

          const ab = await readHttpForm(req)
          assert.ok(ab.err === undefined)

          const eb: object = {
            grant_type: "authorization_code",
            code: "vvv",
            redirect_uri: `http://[${sa.address}]:${sa.port}/oauth/callback`,
          }

          assert.partialDeepStrictEqual(ab.v, eb)

          res.end()
        })

        const hp = onRequest(t, hs, hl)

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          sa = await setup(t, e)

          const u = r.safeNew(URL, "/oauth/token", `http://[${sa.address}]:${sa.port}/`)
          assert.ok(u.err === undefined)

          const f = new URLSearchParams()

          f.set("grant_type", "authorization_code")
          f.set("code", await requestCode(sa))
          f.set("redirect_uri", "http://localhost:8030")

          const i: RequestInit = {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: f.toString(),
          }

          const fetch = withAuth(globalThis.fetch)

          const res = await r.safeAsync(fetch, u.v, i)
          assert.ok(res.err === undefined)
        }

        await Promise.race([hp, tf()])

        assert.ok(hl.mock.callCount() === 1)
      })

      void test("forwards refresh token grant to upstream ", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hl = test.mock.fn<AsyncRequestListener>(async(req, res) => {
          const ab = await readHttpForm(req)
          assert.ok(ab.err === undefined)

          const eb: object = {
            grant_type: "refresh_token",
            refresh_token: "zzz",
          }

          assert.partialDeepStrictEqual(ab.v, eb)

          res.end()
        })

        const hp = onRequest(t, hs, hl)

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const u = r.safeNew(URL, "/oauth/token", `http://[${a.address}]:${a.port}/`)
          assert.ok(u.err === undefined)

          const f = new URLSearchParams()

          f.set("grant_type", "refresh_token")
          f.set("refresh_token", "zzz")
          f.set("scope", "test")

          const i: RequestInit = {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: f.toString(),
          }

          const fetch = withAuth(globalThis.fetch)

          const res = await r.safeAsync(fetch, u.v, i)
          assert.ok(res.err === undefined)
        }

        await Promise.race([hp, tf()])

        assert.ok(hl.mock.callCount() === 1)
      })
    })

    void test.suite("auth token signature algorithm", () => {
      void test("signs auth token with HS256 algorithm by default", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          await sendAccessToken(_, res)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
            DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY: "zzz",
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          checkJwtAlg(s, "HS256", "zzz")
        }

        await Promise.race([hp, tf()])
      })

      const ta: jwt.Algorithm[] = [
        "HS256",
        "HS384",
        "HS512",
      ]

      for (const tt of ta) {
        void test(`signs auth token with ${tt} algorithm`, async(t) => {
          const [hs, ha] = await setupHttp(t)

          const hp = onRequest(t, hs, async(_, res) => {
            await sendAccessToken(_, res)
          })

          const tf = async(): Promise<void> => {
            const e: object = {
              DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
              DOCSPACE_OAUTH_AUTH_TOKEN_ALGORITHM: tt,
              DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY: "zzz",
            }

            const a = await setup(t, e)

            const s = await requestAccessToken(a)

            checkJwtAlg(s, tt, "zzz")
          }

          await Promise.race([hp, tf()])
        })
      }

      void test("signs auth token with key derived from client secret", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          await sendAccessToken(_, res)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
            DOCSPACE_OAUTH_CLIENT_ID: "xxx",
            DOCSPACE_OAUTH_CLIENT_SECRET: "yyy",
            DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY: "",
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          checkJwtAlg(s, "HS256", deriveKey("yyy", "docspace-mcp oauth auth token"))
        }

        await Promise.race([hp, tf()])
      })

      void test("signs auth token without signature when algorithm is disabled", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          await sendAccessToken(_, res)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
            DOCSPACE_OAUTH_AUTH_TOKEN_ALGORITHM: "",
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          checkJwtAlg(s, "none", "")
        }

        await Promise.race([hp, tf()])
      })
    })

    void test.suite("auth token expiration time", () => {
      void test("sets default auth token expiration", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          await sendAccessToken(_, res)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          checkJwtTtl(s, 3600000)
        }

        await Promise.race([hp, tf()])
      })

      void test("sets custom auth token expiration", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          await sendAccessToken(_, res)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
            DOCSPACE_OAUTH_AUTH_TOKEN_TTL: 1800000,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          checkJwtTtl(s, 1800000)
        }

        await Promise.race([hp, tf()])
      })

      void test("creates auth token without expiration when ttl is disabled", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          await sendAccessToken(_, res)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
            DOCSPACE_OAUTH_AUTH_TOKEN_TTL: 0,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          checkJwtTtl(s, 0)
        }

        await Promise.race([hp, tf()])
      })

      const va: number[] = [3600000, 0]

      for (const expiresIn of va) {
        for (const ttl of va) {
          let m = 0

          const a: number[] = []

          if (expiresIn) {
            a.push(expiresIn)
          }

          if (ttl) {
            a.push(ttl)
          }

          if (a.length !== 0) {
            m = Math.min(...a)
          }

          void test(`expiresIn=${expiresIn} ttl=${ttl}`, async(t) => {
            const [hs, ha] = await setupHttp(t)

            const hp = onRequest(t, hs, async(_, res) => {
              const so: jwt.SignOptions = {
                algorithm: "none",
              }

              if (expiresIn) {
                so.expiresIn = expiresIn / 1000
              }

              const t = r.safeSync(jwt.sign, {}, "", so)
              assert.ok(t.err === undefined)

              const b: Record<string, unknown> = {
                access_token: t.v,
                token_type: "test",
              }

              const s = await sendJson(res, 200, b)
              assert.ok(s.err === undefined)
            })

            const tf = async(): Promise<void> => {
              const e: object = {
                DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
                DOCSPACE_OAUTH_AUTH_TOKEN_TTL: ttl,
              }

              const a = await setup(t, e)

              const s = await requestAccessToken(a)

              checkJwtTtl(s, m)
            }

            await Promise.race([hp, tf()])
          })
        }
      }

      void test("sets auth token expiration to current time when upstream is expired", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          const now = Date.now()

          const p: jwt.JwtPayload = {
            exp: Math.floor((now - 3600000) / 1000),
          }

          const so: jwt.SignOptions = {
            algorithm: "none",
          }

          const t = r.safeSync(jwt.sign, p, "", so)
          assert.ok(t.err === undefined)

          const b: object = {
            access_token: t.v,
            token_type: "test",
          }

          const s = await sendJson(res, 200, b)
          assert.ok(s.err === undefined)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          const o: jwt.DecodeOptions = {
            complete: true,
          }

          const decode = jwt.decode as (t: string, o: jwt.DecodeOptions) => jwt.Jwt | null

          const j = decode(s, o)
          assert.ok(j)

          assert.ok(typeof j.payload === "object")

          const now = Date.now()

          assert.ok(j.payload.exp && inDelta(j.payload.exp * 1000, now, 3000))
          assert.ok(j.payload.nbf && inDelta(j.payload.nbf * 1000, now, 3000))
          assert.ok(j.payload.iat && inDelta(j.payload.iat * 1000, now, 3000))
        }

        await Promise.race([hp, tf()])
      })
    })

    void test.suite("auth token not-before time", () => {
      void test("sets auth token not-before to current time by default", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          await sendAccessToken(_, res)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          const o: jwt.DecodeOptions = {
            complete: true,
          }

          const decode = jwt.decode as (t: string, o: jwt.DecodeOptions) => jwt.Jwt | null

          const j = decode(s, o)
          assert.ok(j)

          assert.ok(typeof j.payload === "object")

          const now = Date.now()

          assert.ok(j.payload.nbf && inDelta(j.payload.nbf * 1000, now, 3000))
          assert.ok(j.payload.iat && inDelta(j.payload.iat * 1000, now, 3000))
        }

        await Promise.race([hp, tf()])
      })

      void test("respects future not-before from upstream", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          const now = Date.now()

          const p: jwt.JwtPayload = {
            nbf: Math.floor((now + 3600000) / 1000),
          }

          const o: jwt.SignOptions = {
            algorithm: "none",
          }

          const t = r.safeSync(jwt.sign, p, "", o)
          assert.ok(t.err === undefined)

          const b: object = {
            access_token: t.v,
            token_type: "test",
          }

          const s = await sendJson(res, 200, b)
          assert.ok(s.err === undefined)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          const o: jwt.DecodeOptions = {
            complete: true,
          }

          const decode = jwt.decode as (t: string, o: jwt.DecodeOptions) => jwt.Jwt | null

          const j = decode(s, o)
          assert.ok(j)

          assert.ok(typeof j.payload === "object")

          const now = Date.now()

          assert.ok(j.payload.nbf && inDelta(j.payload.nbf * 1000, now + 3600000, 3000))
          assert.ok(j.payload.iat && inDelta(j.payload.iat * 1000, now, 3000))
        }

        await Promise.race([hp, tf()])
      })

      void test("resets auth token not-before when it exceeds expiration", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          const now = Date.now()

          const p: jwt.JwtPayload = {
            nbf: Math.floor((now + 7200000) / 1000),
          }

          const o: jwt.SignOptions = {
            algorithm: "none",
          }

          const t = r.safeSync(jwt.sign, p, "", o)
          assert.ok(t.err === undefined)

          const b: object = {
            access_token: t.v,
            token_type: "test",
          }

          const s = await sendJson(res, 200, b)
          assert.ok(s.err === undefined)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
            DOCSPACE_OAUTH_AUTH_TOKEN_TTL: 3600000,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          const o: jwt.DecodeOptions = {
            complete: true,
          }

          const decode = jwt.decode as (t: string, o: jwt.DecodeOptions) => jwt.Jwt | null

          const j = decode(s, o)
          assert.ok(j)

          assert.ok(typeof j.payload === "object")

          const now = Date.now()

          assert.ok(j.payload.nbf && inDelta(j.payload.nbf * 1000, now, 3000))
          assert.ok(j.payload.iat && inDelta(j.payload.iat * 1000, now, 3000))
          assert.ok(j.payload.exp && inDelta(j.payload.exp * 1000, now + 3600000, 3000))
        }

        await Promise.race([hp, tf()])
      })

      void test("does not modify auth token not-before when upstream not-before is in the past", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          const now = Date.now()

          const p: jwt.JwtPayload = {
            nbf: Math.floor((now - 3600000) / 1000),
          }

          const o: jwt.SignOptions = {
            algorithm: "none",
          }

          const t = r.safeSync(jwt.sign, p, "", o)
          assert.ok(t.err === undefined)

          const b: object = {
            access_token: t.v,
            token_type: "test",
          }

          const s = await sendJson(res, 200, b)
          assert.ok(s.err === undefined)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          const o: jwt.DecodeOptions = {
            complete: true,
          }

          const decode = jwt.decode as (t: string, o: jwt.DecodeOptions) => jwt.Jwt | null

          const j = decode(s, o)
          assert.ok(j)

          assert.ok(typeof j.payload === "object")

          const now = Date.now()

          assert.ok(j.payload.nbf && inDelta(j.payload.nbf * 1000, now, 3000))
          assert.ok(j.payload.iat && inDelta(j.payload.iat * 1000, now, 3000))
        }

        await Promise.race([hp, tf()])
      })
    })

    void test.suite("auth token payload", () => {
      void test("seals upstream token in auth token payload", async(t) => {
        const [hs, ha] = await setupHttp(t)

        let ut: string | undefined
        let hj: jwt.Jwt | null | undefined

        const hp = onRequest(t, hs, async(_, res) => {
          const so: jwt.SignOptions = {
            algorithm: "HS256",
            expiresIn: 3600000 / 1000,
          }

          const t = r.safeSync(jwt.sign, {}, "qqq", so)
          assert.ok(t.err === undefined)

          const co: jwt.DecodeOptions = {
            complete: true,
          }

          const decode = jwt.decode as (t: string, o: jwt.DecodeOptions) => jwt.Jwt | null

          ut = t.v
          hj = decode(t.v, co)
          assert.ok(hj)

          const b: object = {
            access_token: t.v,
            token_type: "test",
          }

          const s = await sendJson(res, 200, b)
          assert.ok(s.err === undefined)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const s = await requestAccessToken(a)

          assert.ok(hj)

          const o: jwt.DecodeOptions = {
            complete: true,
          }

          const decode = jwt.decode as (t: string, o: jwt.DecodeOptions) => jwt.Jwt | null

          const j = decode(s, o)
          assert.ok(j)

          assert.ok(typeof j.payload === "object")

          assert.deepEqual(Object.keys(j.payload).sort(), ["aud", "exp", "iat", "nbf", "tkn"])
          assert.ok(!JSON.stringify(j.payload).includes(hj.signature))
          assert.ok(ut)
          assert.deepEqual(JSON.parse(openSealed(a, "access", j.payload.tkn as string)), sealedToken(ut, "xxx"))
        }

        await Promise.race([hp, tf()])
      })
    })

    void test.suite("token response", () => {
      void test("returns token_type from upstream", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          const o: jwt.SignOptions = {
            algorithm: "none",
          }

          const t = r.safeSync(jwt.sign, {}, "", o)
          assert.ok(t.err === undefined)

          const b: object = {
            access_token: t.v,
            token_type: "test",
          }

          const s = await sendJson(res, 200, b)
          assert.ok(s.err === undefined)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const u = r.safeNew(URL, "/oauth/token", `http://[${a.address}]:${a.port}/`)
          assert.ok(u.err === undefined)

          const f = new URLSearchParams()

          f.set("grant_type", "authorization_code")
          f.set("code", await requestCode(a))
          f.set("redirect_uri", "http://localhost:8030")

          const i: RequestInit = {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: f.toString(),
          }

          const fetch = withAuth(globalThis.fetch)

          const res = await r.safeAsync(fetch, u.v, i)
          assert.ok(res.err === undefined)

          assert.ok(res.v.status === 200)

          const ab = await readFetchJson(res.v)
          assert.ok(ab.err === undefined)

          const eb: object = {
            token_type: "test",
          }

          assert.partialDeepStrictEqual(ab.v, eb)
        }

        await Promise.race([hp, tf()])
      })

      void test("returns sealed refresh_token from upstream", async(t) => {
        const [hs, ha] = await setupHttp(t)

        const hp = onRequest(t, hs, async(_, res) => {
          const o: jwt.SignOptions = {
            algorithm: "none",
          }

          const t = r.safeSync(jwt.sign, {}, "", o)
          assert.ok(t.err === undefined)

          const b: object = {
            access_token: t.v,
            token_type: "test",
            refresh_token: "www",
          }

          const s = await sendJson(res, 200, b)
          assert.ok(s.err === undefined)
        })

        const tf = async(): Promise<void> => {
          const e: object = {
            DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
          }

          const a = await setup(t, e)

          const u = r.safeNew(URL, "/oauth/token", `http://[${a.address}]:${a.port}/`)
          assert.ok(u.err === undefined)

          const f = new URLSearchParams()

          f.set("grant_type", "refresh_token")
          f.set("refresh_token", "zzz")

          const i: RequestInit = {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: f.toString(),
          }

          const fetch = withAuth(globalThis.fetch)

          const res = await r.safeAsync(fetch, u.v, i)
          assert.ok(res.err === undefined)

          assert.ok(res.v.status === 200)

          const ab = await readFetchJson(res.v)
          assert.ok(ab.err === undefined)

          assert.ok(ab.v && typeof ab.v === "object")
          assert.ok("refresh_token" in ab.v && typeof ab.v.refresh_token === "string")
          assert.deepEqual(JSON.parse(openSealed(a, "refresh", ab.v.refresh_token)), sealedToken("www", "xxx"))
        }

        await Promise.race([hp, tf()])
      })

      const va = [3600000, 1800000, 0]

      for (const expiresIn of va) {
        for (const expires_in of va) {
          for (const ttl of va) {
            let m = 0

            const a: number[] = []

            if (expiresIn) {
              a.push(expiresIn)
            }

            if (expires_in) {
              a.push(expires_in)
            }

            if (ttl) {
              a.push(ttl)
            }

            if (a.length !== 0) {
              m = Math.min(...a)
            }

            void test(`expiresIn=${expiresIn} expires_in=${expires_in} ttl=${ttl}`, async(t) => {
              const [hs, ha] = await setupHttp(t)

              const hp = onRequest(t, hs, async(_, res) => {
                const so: jwt.SignOptions = {
                  algorithm: "none",
                }

                if (expiresIn) {
                  so.expiresIn = expiresIn / 1000
                }

                const t = r.safeSync(jwt.sign, {}, "", so)
                assert.ok(t.err === undefined)

                const b: Record<string, unknown> = {
                  access_token: t.v,
                  token_type: "test",
                }

                if (expires_in) {
                  b.expires_in = expires_in / 1000
                }

                const s = await sendJson(res, 200, b)
                assert.ok(s.err === undefined)
              })

              const tf = async(): Promise<void> => {
                const e: object = {
                  DOCSPACE_OAUTH_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
                  DOCSPACE_OAUTH_AUTH_TOKEN_TTL: ttl,
                }

                const a = await setup(t, e)

                const u = r.safeNew(URL, "/oauth/token", `http://[${a.address}]:${a.port}/`)
                assert.ok(u.err === undefined)

                const f = new URLSearchParams()

                f.set("grant_type", "authorization_code")
                f.set("code", await requestCode(a))
                f.set("redirect_uri", "http://localhost:8030")

                const i: RequestInit = {
                  method: "POST",
                  headers: {
                    "Content-Type": "application/x-www-form-urlencoded",
                  },
                  body: f.toString(),
                }

                const fetch = withAuth(globalThis.fetch)

                const res = await r.safeAsync(fetch, u.v, i)
                assert.ok(res.err === undefined)

                assert.ok(res.v.status === 200)

                const b = await readFetchJson(res.v)
                assert.ok(b.err === undefined)

                assert.ok(b.v)
                assert.ok(typeof b.v === "object")

                if (m) {
                  assert.ok("expires_in" in b.v && typeof b.v.expires_in === "number")
                  assert.ok(inDelta(b.v.expires_in, m / 1000, 3000))
                } else {
                  assert.ok(!("expires_in" in b.v))
                }
              }

              await Promise.race([hp, tf()])
            })
          }
        }
      }
    })
  })
})
