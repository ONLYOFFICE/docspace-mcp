/**
 * @module test
 */

import assert from "node:assert/strict"
import type http from "node:http"
import test from "node:test"
import * as client from "@modelcontextprotocol/sdk/client/index.js"
import * as sse from "@modelcontextprotocol/sdk/client/sse.js"
import express from "express"
import * as utilExpress from "../lib/util/express.ts"
import type {AsyncRequestListener, SetupBinOptions} from "./util.ts"
import {Deferred, onRequest, randomAddress, sendJson, setupBin, setupHttp} from "./util.ts"

const params = {
  name: "get_my_folder",
  arguments: {
    filters: {
      fields: ["files.title"],
    },
  },
}

async function setup(t: test.TestContext, l: AsyncRequestListener): Promise<string> {
  const [hs, ha] = await setupHttp(t)

  void onRequest(t, hs, l)

  const a = await randomAddress()
  assert.ok(a.err === undefined)

  const o: SetupBinOptions = {
    host: a.v.address,
    port: a.v.port,
    env: {
      DOCSPACE_TRANSPORT: "sse",
      DOCSPACE_HOST: a.v.address,
      DOCSPACE_PORT: `${a.v.port}`,
      DOCSPACE_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
      DOCSPACE_API_KEY: "xxx",
      DOCSPACE_SERVER_ALLOWED_HOSTNAMES: `[${a.v.address}]`,
    },
  }

  await setupBin(t, o)

  return `http://[${a.v.address}]:${a.v.port}/`
}

async function connect(t: test.TestContext, u: string): Promise<client.Client> {
  const c = new client.Client({name: "test", version: "0.0.0"})

  t.after(async() => {
    await c.close()
  })

  await c.connect(new sse.SSEClientTransport(new URL("sse", u)))

  return c
}

async function post(u: string, p: string): Promise<[number, string]> {
  const res = await fetch(new URL(p, u), {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({jsonrpc: "2.0", id: 1, method: "ping"}),
  })
  return [res.status, await res.text()]
}

void test.suite("sse", () => {
  void test("returns the result of a tool that outlives its request", async(t) => {
    const u = await setup(t, async(_, res) => {
      await new Promise((resolve) => {
        setTimeout(resolve, 300)
      })

      await sendJson(res, 200, {
        response: {files: [{title: "xxx"}]},
        count: 1,
        links: [],
        status: 0,
        statusCode: 200,
      })
    })

    const c = await connect(t, u)

    const l = await c.listTools()
    assert.ok(l.tools.length !== 0)

    const r = await c.callTool(params)
    assert.ok(!r.isError, JSON.stringify(r.content))
    assert.ok(JSON.stringify(r.content).includes("xxx"))
  })

  void test("aborts a tool when the stream closes", {timeout: 30000}, async(t) => {
    const requested = new Deferred()
    const closed = new Deferred()

    const l = (_: http.IncomingMessage, res: http.ServerResponse): void => {
      res.once("close", () => {
        closed.resolve()
      })
      requested.resolve()
    }

    const u = await setup(t, l)
    const c = await connect(t, u)

    const p = assert.rejects(c.callTool(params))

    await requested.promise
    await c.close()
    await closed.promise
    await p
  })

  void test("rejects a message without a known session", async(t) => {
    const u = await setup(t, () => {})

    for (const [p, s, m] of [
      ["messages", 400, "sessionId query parameter is required"],
      ["messages?sessionId=", 400, "sessionId query parameter is required"],
      ["messages?sessionId=a&sessionId=b", 400, "sessionId query parameter must be a single value"],
      ["messages?sessionId=a", 404, "not found"],
    ] as [string, number, string][]) {
      const [status, body] = await post(u, p)
      assert.equal(status, s)
      assert.ok(body.includes(m), body)
    }
  })

  void test("hides the session id in the logged url", async(t) => {
    const urls: string[] = []

    const log = (_: string, o?: object): void => {
      assert.ok(o && "url" in o && typeof o.url === "string")
      urls.push(o.url)
    }

    const e = express()
    e.use(utilExpress.logger({info: log, warn: log, error: log}))
    e.use((_, res) => {
      res.end()
    })

    const [hs, ha] = await setupHttp(t)
    hs.on("request", e)

    const res = await fetch(`http://[${ha.address}]:${ha.port}/messages?a=1&sessionId=xxx&b=2`)
    await res.text()

    assert.deepEqual(new Set(urls), new Set(["/messages?a=1&sessionId=***&b=2"]))
  })
})
