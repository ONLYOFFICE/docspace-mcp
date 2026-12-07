/**
 * @module test
 */

import assert from "node:assert/strict"
import test from "node:test"
import type * as client from "@modelcontextprotocol/sdk/client/index.js"
import type * as types from "@modelcontextprotocol/sdk/types.js"
import * as r from "../lib/util/result.ts"
import type {AsyncRequestListener, SetupMcpOptions} from "./util.ts"
import {onRequest, readHttpData, sendJson, setupHttp, setupMcp} from "./util.ts"

function listener(bodies: unknown[]): AsyncRequestListener {
  return async(req, res) => {
    if (req.method === "PUT" && req.url && req.url.startsWith("/api/2.0/files/rooms/7/share")) {
      const d = await readHttpData(req)
      assert.ok(d.err === undefined)

      const b = r.safeSync(JSON.parse, Buffer.concat(d.v).toString("utf8"))
      assert.ok(b.err === undefined)

      bodies.push(b.v)

      const s = await sendJson(res, 200, {response: {members: []}, count: 1, links: [], status: 0, statusCode: 200})
      assert.ok(s.err === undefined)

      return
    }

    assert.fail(`Unexpected request: ${req.method} ${req.url}`)
  }
}

async function setup(t: test.TestContext, bodies: unknown[]): Promise<[client.Client, Promise<void>]> {
  const [hs, ha] = await setupHttp(t)

  const hp = onRequest(t, hs, listener(bodies))

  const so: SetupMcpOptions = {
    transport: "stdio",
    host: "",
    port: 0,
    env: {
      DOCSPACE_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
      DOCSPACE_API_KEY: "xxx",
    },
  }

  const cl = await setupMcp(t, so)

  return [cl, hp]
}

void test.suite("set room security", () => {
  void test("passes the invitation options to the portal", async(t) => {
    const bodies: unknown[] = []

    const [cl, hp] = await setup(t, bodies)

    const tf = async(): Promise<void> => {
      const cp: types.CallToolRequest["params"] = {
        name: "set_room_security",
        arguments: {
          roomId: 7,
          invitations: [{email: "guest@example.com", access: 2}],
          notify: true,
          message: "Welcome",
          culture: "de-DE",
          filters: {fields: ["warning"]},
        },
      }

      const cr = await r.safeAsync(cl.callTool.bind(cl), cp)
      assert.ok(cr.err === undefined)
      assert.ok(!cr.v.isError, JSON.stringify(cr.v.content))

      assert.equal(bodies.length, 1)
      assert.deepEqual(bodies[0], {
        invitations: [{email: "guest@example.com", access: 2}],
        notify: true,
        message: "Welcome",
        culture: "de-DE",
      })
    }

    await Promise.race([hp, tf()])
  })
})
