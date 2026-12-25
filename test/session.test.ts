/**
 * @module test
 */

import assert from "node:assert/strict"
import type http from "node:http"
import type net from "node:net"
import test from "node:test"
import jwt from "jsonwebtoken"
import {Codes, Sealer, deriveSecretKey, hashClientId} from "../lib/oauth.ts"
import * as context from "../lib/util/context.ts"
import {Logger} from "../lib/util/logger.ts"
import * as utilMcp from "../lib/util/mcp.ts"
import type {SetupBinOptions} from "./util.ts"
import {onRequest, randomAddress, readFetchJson, readHttpForm, sendJson, setupBin, setupHttp} from "./util.ts"

type Claims = {
  sub?: string
  aud: string
  jti: string
}

type Portal = {
  url: string
  authorizations: string[]
}

async function setupPortal(t: test.TestContext): Promise<Portal> {
  const [s, a] = await setupHttp(t)

  const p: Portal = {
    url: `http://[${a.address}]:${a.port}/`,
    authorizations: [],
  }

  const listener = async(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> => {
    if (req.url === "/oauth2/introspect") {
      const f = await readHttpForm(req)
      assert.ok(f.err === undefined)
      assert.ok(typeof f.v.token === "string")

      const c = jwt.decode(f.v.token)
      assert.ok(c && typeof c === "object")

      await sendJson(res, 200, {...c, active: true})
      return
    }

    if (req.url === "/oauth2/token") {
      const f = await readHttpForm(req)
      assert.ok(f.err === undefined)
      assert.ok(typeof f.v.code === "string")

      const o: jwt.SignOptions = {
        algorithm: "none",
        expiresIn: "1h",
      }

      const c = JSON.parse(f.v.code) as Claims

      await sendJson(res, 200, {
        access_token: jwt.sign(c, "", o),
        token_type: "Bearer",
      })
      return
    }

    p.authorizations.push(req.headers.authorization ?? "")
    await sendJson(res, 200, {response: {}})
  }

  void onRequest(t, s, listener)

  return p
}

async function setup(t: test.TestContext, e: Record<string, string>): Promise<string> {
  const a = await randomAddress()
  assert.ok(a.err === undefined)

  const u = url(a.v)

  const o: SetupBinOptions = {
    host: a.v.address,
    port: a.v.port,
    env: {
      DOCSPACE_TRANSPORT: "http",
      DOCSPACE_HOST: a.v.address,
      DOCSPACE_PORT: `${a.v.port}`,
      DOCSPACE_SERVER_ALLOWED_HOSTNAMES: `[${a.v.address}]`,
      DOCSPACE_SERVER_BASE_URL: u,
      ...e,
    },
  }

  await setupBin(t, o)

  return u
}

async function setupOauth(t: test.TestContext, p: Portal): Promise<string> {
  return await setup(t, {
    DOCSPACE_OAUTH_BASE_URL: p.url,
    DOCSPACE_OAUTH_CLIENT_ID: "xxx",
    DOCSPACE_OAUTH_CLIENT_SECRET: "yyy",
  })
}

function url(a: net.AddressInfo): string {
  return `http://[${a.address}]:${a.port}/`
}

async function login(u: string, c: Claims): Promise<Record<string, string>> {
  const redirect = "http://localhost:8030"
  const codes = new Codes(new Sealer({secretKey: "yyy", audience: new URL(u).origin}))

  const res = await fetch(new URL("oauth/token", u), {
    method: "POST",
    headers: {
      Authorization: `Basic ${Buffer.from("xxx:yyy").toString("base64")}`,
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: codes.encode({code: JSON.stringify(c), code_verifier: "www", client_id_hash: hashClientId("xxx"), redirect_uri: redirect}),
      redirect_uri: redirect,
    }),
  })
  assert.equal(res.status, 200)

  const b = await readFetchJson(res)
  assert.ok(b.err === undefined)
  assert.ok(b.v && typeof b.v === "object")
  assert.ok("access_token" in b.v && typeof b.v.access_token === "string")

  return {
    Authorization: `Bearer ${b.v.access_token}`,
  }
}

async function post(u: string, h: Record<string, string>, b: object): Promise<Response> {
  return await fetch(new URL("mcp", u), {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Accept": "application/json, text/event-stream",
      ...h,
    },
    body: JSON.stringify({jsonrpc: "2.0", id: 1, ...b}),
  })
}

async function initialize(u: string, h: Record<string, string>): Promise<string> {
  const res = await post(u, h, {
    method: "initialize",
    params: {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: {
        name: "test",
        version: "0.0.0",
      },
    },
  })
  await res.text()
  assert.equal(res.status, 200)

  const id = res.headers.get("Mcp-Session-Id")
  assert.ok(id)

  return id
}

async function callTool(u: string, h: Record<string, string>, id: string): Promise<number> {
  const res = await post(u, {...h, "Mcp-Session-Id": id}, {
    method: "tools/call",
    params: {
      name: "get_my_folder",
      arguments: {
        filters: {
          fields: ["files.title"],
        },
      },
    },
  })
  await res.text()
  return res.status
}

async function send(u: string, method: string, h: Record<string, string>, id: string): Promise<number> {
  const res = await fetch(new URL("mcp", u), {
    method,
    headers: {
      "Accept": "text/event-stream",
      ...h,
      "Mcp-Session-Id": id,
    },
  })
  await res.body?.cancel()
  return res.status
}

function tokenId(h: string | undefined): unknown {
  assert.ok(h)
  const c = jwt.decode(h.replace("Bearer ", ""))
  assert.ok(c && typeof c === "object")
  return c.jti
}

type Stream = {
  endpoint: string
  next(): Promise<string>
}

async function openStream(t: test.TestContext, u: string, h: Record<string, string>): Promise<Stream> {
  const res = await fetch(new URL("sse", u), {headers: h})
  assert.equal(res.status, 200)
  assert.ok(res.body)

  const rd = res.body.pipeThrough(new TextDecoderStream()).getReader()

  t.after(async() => {
    await rd.cancel()
  })

  let b = ""

  const next = async(): Promise<string> => {
    while (!b.includes("\n\n")) {
      const c = await rd.read()
      assert.ok(!c.done)
      b += c.value
    }

    const i = b.indexOf("\n\n")
    const e = b.slice(0, i)
    b = b.slice(i + 2)

    const d = e.split("\n").find((l) => l.startsWith("data: "))
    assert.ok(d)

    return d.slice("data: ".length)
  }

  return {endpoint: await next(), next}
}

async function waitForResult(s: Stream): Promise<void> {
  // Log notifications arrive in the same stream before the result.
  while (!("id" in (JSON.parse(await s.next()) as object))) {
    // Skip the notification.
  }
}

async function sendMessage(u: string, h: Record<string, string>, s: Stream): Promise<number> {
  const res = await fetch(new URL(s.endpoint, u), {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...h,
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "get_my_folder",
        arguments: {
          filters: {
            fields: ["files.title"],
          },
        },
      },
    }),
  })
  await res.text()
  return res.status
}

void test.suite("oauth token audience", () => {
  const ta: [string, string | undefined][] = [
    ["of another server", "https://attacker.example"],
    ["without an audience", undefined],
  ]

  for (const [n, aud] of ta) {
    void test(`rejects a token ${n}`, async(t) => {
      const p = await setupPortal(t)
      const u = await setupOauth(t, p)

      const h = await login(u, {sub: "a", aud: p.url, jti: "a1"})
      await initialize(u, h)

      const c = jwt.decode(h.Authorization.replace("Bearer ", ""))
      assert.ok(c && typeof c === "object")
      assert.equal(c.aud, new URL(u).origin)

      if (aud) {
        c.aud = aud
      } else {
        delete c.aud
      }

      const k = deriveSecretKey("yyy", "docspace-mcp oauth auth token")

      const res = await post(u, {Authorization: `Bearer ${jwt.sign(c, k)}`}, {method: "ping"})
      assert.equal(res.status, 401)
      assert.match(res.headers.get("WWW-Authenticate") ?? "", /^Bearer error="invalid_token"/)

      const b = await readFetchJson(res)
      assert.ok(b.err === undefined)
      assert.match(JSON.stringify(b.v), /jwt audience invalid/)
    })
  }
})

void test.suite("session owner", () => {
  void test("binds the sse session to its user", {timeout: 30000}, async(t) => {
    const p = await setupPortal(t)
    const u = await setupOauth(t, p)

    const a = await login(u, {sub: "a", aud: p.url, jti: "a1"})
    const b = await login(u, {sub: "b", aud: p.url, jti: "b1"})
    const c = await login(u, {sub: "a", aud: p.url, jti: "a2"})

    const s = await openStream(t, u, a)

    assert.equal(await sendMessage(u, b, s), 404)
    assert.deepEqual(p.authorizations, [])

    assert.equal(await sendMessage(u, a, s), 202)
    await waitForResult(s)
    assert.equal(await sendMessage(u, c, s), 202)
    await waitForResult(s)
    assert.deepEqual(p.authorizations.map(tokenId), ["a1", "a2"])
  })

  void test("rejects requests of another oauth user", async(t) => {
    const p = await setupPortal(t)
    const u = await setupOauth(t, p)

    const a = await login(u, {sub: "a", aud: p.url, jti: "a1"})
    const b = await login(u, {sub: "b", aud: p.url, jti: "b1"})

    const id = await initialize(u, a)

    assert.equal(await callTool(u, b, id), 404)
    assert.equal(await send(u, "GET", b, id), 404)
    assert.equal(await send(u, "DELETE", b, id), 404)
    assert.deepEqual(p.authorizations, [])

    assert.equal(await callTool(u, a, id), 200)
    assert.deepEqual(p.authorizations.map(tokenId), ["a1"])

    assert.equal(await send(u, "DELETE", a, id), 200)
    assert.equal(await callTool(u, a, id), 404)
  })

  void test("rejects the same oauth subject of another portal", async(t) => {
    const p = await setupPortal(t)
    const u = await setupOauth(t, p)

    const a = await login(u, {sub: "a", aud: p.url, jti: "a1"})
    const b = await login(u, {sub: "a", aud: "http://other.example/", jti: "b1"})

    const id = await initialize(u, a)

    assert.equal(await callTool(u, b, id), 404)
    assert.deepEqual(p.authorizations, [])
  })

  void test("uses the refreshed oauth token", async(t) => {
    const p = await setupPortal(t)
    const u = await setupOauth(t, p)

    const a = await login(u, {sub: "a", aud: p.url, jti: "a1"})
    const b = await login(u, {sub: "a", aud: p.url, jti: "a2"})

    const id = await initialize(u, a)

    assert.equal(await callTool(u, a, id), 200)
    assert.equal(await callTool(u, b, id), 200)
    assert.deepEqual(p.authorizations.map(tokenId), ["a1", "a2"])
  })

  void test("accepts only the same oauth token without a subject", async(t) => {
    const p = await setupPortal(t)
    const u = await setupOauth(t, p)

    const a = await login(u, {aud: p.url, jti: "a1"})
    const b = await login(u, {aud: p.url, jti: "b1"})

    const id = await initialize(u, a)

    assert.equal(await callTool(u, b, id), 404)
    assert.equal(await callTool(u, a, id), 200)
    assert.deepEqual(p.authorizations.map(tokenId), ["a1"])
  })

  for (const [n, a, b] of [
    ["api key", {"X-Mcp-Api-Key": "a"}, {"X-Mcp-Api-Key": "b"}],
    ["pat", {"X-Mcp-Auth-Token": "a"}, {"X-Mcp-Auth-Token": "b"}],
    [
      "username and password",
      {"X-Mcp-Username": "a", "X-Mcp-Password": "x"},
      {"X-Mcp-Username": "b", "X-Mcp-Password": "x"},
    ],
  ] as [string, Record<string, string>, Record<string, string>][]) {
    void test(`rejects another ${n}`, async(t) => {
      const p = await setupPortal(t)
      const u = await setup(t, {})

      const h = {"X-Mcp-Base-Url": p.url}

      const id = await initialize(u, {...h, ...a})

      assert.equal(await callTool(u, {...h, ...b}, id), 404)
      assert.deepEqual(p.authorizations, [])

      assert.equal(await callTool(u, {...h, ...a}, id), 200)
      assert.equal(p.authorizations.length, 1)
    })
  }

  void test("accepts another referer path on the internal transport", async(t) => {
    const p = await setupPortal(t)
    const u = await setup(t, {DOCSPACE_INTERNAL: "1"})

    const id = await initialize(u, {Authorization: "a", Referer: p.url})

    assert.equal(await callTool(u, {Authorization: "b", Referer: p.url}, id), 404)
    assert.equal(await callTool(u, {Authorization: "a", Referer: `${p.url}rooms`}, id), 200)
    assert.deepEqual(p.authorizations.length, 1)
  })
})

void test("logger masks the session id", () => {
  let s = ""

  const w = {
    write(d: string): void {
      s += d
    },
  }

  const l = new Logger(w, w)
  const id = crypto.randomUUID()

  context.run({[utilMcp.sessionIdKey]: id}, () => {
    l.info("test")
  })

  assert.ok(!s.includes(id))
  assert.ok(s.includes(`mcp_session_id=${utilMcp.maskSessionId(id)}`))
})
