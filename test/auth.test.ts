/**
 * @module test
 */

import assert from "node:assert/strict"
import type net from "node:net"
import test from "node:test"
import * as r from "../lib/util/result.ts"
import type {SetupBinOptions} from "./util.ts"
import {randomAddress, readFetchJson, setupBin} from "./util.ts"

const portal = "https://portal.example/"

const oauthEnv = {
  DOCSPACE_OAUTH_BASE_URL: "http://localhost/",
  DOCSPACE_OAUTH_CLIENT_ID: "xxx",
  DOCSPACE_OAUTH_CLIENT_SECRET: "yyy",
}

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
      DOCSPACE_REQUEST_AUTHORIZATION_HEADER: "true",
      DOCSPACE_SERVER_ALLOWED_HOSTNAMES: `[${a.v.address}]`,
      DOCSPACE_SERVER_BASE_URL: `http://[${a.v.address}]:${a.v.port}/`,
      ...e,
    },
  }

  await setupBin(t, o)

  return a.v
}

async function initialize(a: net.AddressInfo, query: string, headers: Record<string, string>): Promise<Response> {
  const res = await r.safeAsync(fetch, `http://[${a.address}]:${a.port}/mcp${query}`, {
    method: "POST",
    headers: {
      "Accept": "application/json, text/event-stream",
      "Content-Type": "application/json",
      ...headers,
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-06-18",
        capabilities: {},
        clientInfo: {name: "test", version: "1.0.0"},
      },
    }),
  })
  assert.ok(res.err === undefined)

  return res.v
}

void test.suite("base url credentials", () => {
  const query = `?base_url=${encodeURIComponent(portal)}`

  for (const [mode, env] of [["with oauth", oauthEnv], ["without oauth", {}]] as const) {
    for (const [source, q, h] of [
      ["query", query, {}],
      ["header", "", {"X-Mcp-Base-Url": portal}],
    ] as const) {
      void test(`requests credentials for a base url in the ${source} ${mode}`, async(t) => {
        const a = await setup(t, env)

        const res = await initialize(a, q, h)
        assert.equal(res.status, 401)
        assert.equal(res.headers.get("WWW-Authenticate"), "Bearer")

        const b = await readFetchJson(res)
        assert.ok(b.err === undefined)
        assert.deepEqual(b.v, {message: "Base URL without credentials"})
      })

      void test(`accepts an authorization header with a base url in the ${source} ${mode}`, async(t) => {
        const a = await setup(t, env)

        const res = await initialize(a, q, {...h, Authorization: "Bearer sk-xxx"})
        assert.equal(res.status, 200)
        await res.body?.cancel()
      })
    }
  }
})
