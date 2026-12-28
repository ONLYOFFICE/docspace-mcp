/**
 * @module test
 */

import assert from "node:assert/strict"
import type net from "node:net"
import test from "node:test"
import * as z from "zod"
import * as r from "../lib/util/result.ts"
import * as zod from "../lib/util/zod.ts"
import type {SetupBinOptions} from "./util.ts"
import {randomAddress, readFetchJson, setupBin} from "./util.ts"

async function setup(t: test.TestContext, e: object): Promise<net.AddressInfo> {
  const a = await randomAddress()
  assert.ok(a.err === undefined)

  const o: SetupBinOptions = {
    host: a.v.address,
    port: a.v.port,
    env: {
      DOCSPACE_TRANSPORT: "http",
      DOCSPACE_HOST: a.v.address,
      DOCSPACE_PORT: `${a.v.port}`,
      DOCSPACE_BASE_URL: "http://localhost/",
      DOCSPACE_API_KEY: "sk-test",
      DOCSPACE_SERVER_ALLOWED_HOSTNAMES: `[${a.v.address}]`,
      ...e,
    },
  }

  await setupBin(t, o)

  return a.v
}

async function initialize(a: net.AddressInfo, h: Record<string, string>): Promise<Response> {
  const u = r.safeNew(URL, "mcp", `http://[${a.address}]:${a.port}/`)
  assert.ok(u.err === undefined)

  const b = {
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: {
        name: "test",
        version: "0.0.0",
      },
    },
  }

  const i: RequestInit = {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Accept": "application/json, text/event-stream",
      ...h,
    },
    body: JSON.stringify(b),
  }

  const res = await r.safeAsync(fetch, u.v, i)
  assert.ok(res.err === undefined)

  return res.v
}

async function connect(a: net.AddressInfo, h: Record<string, string>): Promise<Response> {
  const u = r.safeNew(URL, "sse", `http://[${a.address}]:${a.port}/`)
  assert.ok(u.err === undefined)

  const i: RequestInit = {
    headers: h,
  }

  const res = await r.safeAsync(fetch, u.v, i)
  assert.ok(res.err === undefined)

  await res.v.body?.cancel()

  return res.v
}

void test.suite("origin hostname list", () => {
  const s = z.string().transform(zod.envOriginHostnameList())

  void test("parses hostnames and extension wildcards", () => {
    const p = s.safeParse(" localhost, [::1],Example.com,moz-extension://*,localhost ")
    assert.ok(p.success)
    assert.deepEqual(p.data, ["moz-extension://*", "localhost", "[::1]", "example.com"])
  })

  for (const v of ["https://example.com", "https://*", "http://*", "example.com:8080"]) {
    void test(`rejects ${v}`, () => {
      const p = s.safeParse(v)
      assert.ok(!p.success)
    })
  }
})

void test.suite("preflight", () => {
  void test("allows the headers that MCP clients send", async(t) => {
    const a = await setup(t, {})

    for (const p of ["mcp", "sse", "messages"]) {
      const i: RequestInit = {
        method: "OPTIONS",
        headers: {
          "Origin": "http://localhost:6274",
          "Access-Control-Request-Method": "POST",
          "Access-Control-Request-Headers": "authorization,content-type,mcp-protocol-version,mcp-session-id",
        },
      }

      const res = await fetch(`http://[${a.address}]:${a.port}/${p}`, i)
      assert.equal(res.status, 204)

      const h = (res.headers.get("Access-Control-Allow-Headers") ?? "").toLowerCase().split(",")
      for (const n of ["authorization", "content-type", "mcp-protocol-version", "mcp-session-id"]) {
        assert.ok(h.includes(n), `${p} ${n}`)
      }
    }
  })
})

void test.suite("streamable http", () => {
  void test("accepts request without origin", async(t) => {
    const a = await setup(t, {})

    const res = await initialize(a, {})
    await res.body?.cancel()

    assert.ok(res.status === 200)
    assert.ok(res.headers.get("Mcp-Session-Id"))
  })

  void test("accepts request with localhost origin by default", async(t) => {
    const a = await setup(t, {})

    for (const o of ["http://localhost:6274", "http://127.0.0.1", "https://[::1]:8443"]) {
      const res = await initialize(a, {Origin: o})
      await res.body?.cancel()

      assert.ok(res.status === 200)
      assert.ok(res.headers.get("Access-Control-Allow-Origin") === "*")
    }
  })

  void test("rejects request with other origin by default", async(t) => {
    const a = await setup(t, {})

    const res = await initialize(a, {Origin: "https://evil.example"})

    assert.ok(res.status === 403)
    assert.ok(res.headers.get("Access-Control-Allow-Origin") === "*")
    assert.ok(res.headers.get("Mcp-Session-Id") === null)

    const j = await readFetchJson(res)
    assert.ok(j.err === undefined)
    assert.deepEqual(j.v, {
      jsonrpc: "2.0",
      error: {
        code: -32000,
        message: "Origin hostname evil.example is not allowed",
      },
      id: null,
    })
  })

  void test("rejects request with unparsable origin", async(t) => {
    const a = await setup(t, {})

    const res = await initialize(a, {Origin: "null"})
    await res.body?.cancel()

    assert.ok(res.status === 403)
  })

  void test("answers preflight with other origin by default", async(t) => {
    const a = await setup(t, {})

    const u = r.safeNew(URL, "mcp", `http://[${a.address}]:${a.port}/`)
    assert.ok(u.err === undefined)

    const i: RequestInit = {
      method: "OPTIONS",
      headers: {
        "Origin": "https://evil.example",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type",
      },
    }

    const res = await r.safeAsync(fetch, u.v, i)
    assert.ok(res.err === undefined)
    await res.v.body?.cancel()

    assert.ok(res.v.status === 204)
    assert.ok(res.v.headers.get("Access-Control-Allow-Origin") === "*")
  })

  void test("compares origin hostname regardless of scheme and port", async(t) => {
    const a = await setup(t, {
      DOCSPACE_SERVER_ALLOWED_ORIGINS: "example.com",
    })

    let res = await initialize(a, {Origin: "http://example.com:8080"})
    await res.body?.cancel()
    assert.ok(res.status === 200)

    res = await initialize(a, {Origin: "http://localhost"})
    await res.body?.cancel()
    assert.ok(res.status === 403)
  })

  void test("accepts request with extension origin when its scheme is listed", async(t) => {
    const a = await setup(t, {
      DOCSPACE_SERVER_ALLOWED_ORIGINS: "moz-extension://*",
    })

    let res = await initialize(a, {Origin: "moz-extension://0a1b2c3d"})
    await res.body?.cancel()
    assert.ok(res.status === 200)

    res = await initialize(a, {Origin: "chrome-extension://0a1b2c3d"})
    await res.body?.cancel()
    assert.ok(res.status === 403)
  })

  void test("accepts request with any origin when the list is empty", async(t) => {
    const a = await setup(t, {
      DOCSPACE_SERVER_ALLOWED_ORIGINS: "",
    })

    const res = await initialize(a, {Origin: "https://evil.example"})
    await res.body?.cancel()

    assert.ok(res.status === 200)
  })

  void test("accepts request with origin listed in cors origins", async(t) => {
    const a = await setup(t, {
      DOCSPACE_SERVER_CORS_MCP_ORIGIN: "https://example.com,*",
    })

    let res = await initialize(a, {Origin: "https://example.com"})
    await res.body?.cancel()
    assert.ok(res.status === 200)

    res = await initialize(a, {Origin: "http://localhost"})
    await res.body?.cancel()
    assert.ok(res.status === 200)

    res = await initialize(a, {Origin: "https://evil.example"})
    await res.body?.cancel()
    assert.ok(res.status === 403)
  })

  void test("rejects request with origin not listed in cors origins", async(t) => {
    const a = await setup(t, {
      DOCSPACE_SERVER_CORS_MCP_ORIGIN: "https://example.com",
    })

    const res = await initialize(a, {Origin: "https://evil.example"})
    await res.body?.cancel()

    assert.ok(res.status === 403)
    assert.ok(res.headers.get("Access-Control-Allow-Origin") === null)
  })

  void test("includes origin listed in cors origins in cors headers", async(t) => {
    const a = await setup(t, {
      DOCSPACE_SERVER_CORS_MCP_ORIGIN: "https://example.com",
    })

    const res = await initialize(a, {Origin: "https://example.com"})
    await res.body?.cancel()

    assert.ok(res.status === 200)
    assert.ok(res.headers.get("Access-Control-Allow-Origin") === "https://example.com")
  })

  void test("accepts request with any origin when the list is empty despite cors origins", async(t) => {
    const a = await setup(t, {
      DOCSPACE_SERVER_ALLOWED_ORIGINS: "",
      DOCSPACE_SERVER_CORS_MCP_ORIGIN: "https://example.com",
    })

    const res = await initialize(a, {Origin: "https://evil.example"})
    await res.body?.cancel()

    assert.ok(res.status === 200)
  })
})

void test.suite("sse", () => {
  void test("accepts request without origin", async(t) => {
    const a = await setup(t, {})

    const res = await connect(a, {})

    assert.ok(res.status === 200)
  })

  void test("accepts request with localhost origin by default", async(t) => {
    const a = await setup(t, {})

    const res = await connect(a, {Origin: "http://localhost:6274"})

    assert.ok(res.status === 200)
  })

  void test("rejects request with other origin by default", async(t) => {
    const a = await setup(t, {})

    const res = await connect(a, {Origin: "https://evil.example"})

    assert.ok(res.status === 403)
  })
})
