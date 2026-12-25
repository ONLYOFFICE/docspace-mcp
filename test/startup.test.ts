/**
 * @module test
 */

import assert from "node:assert/strict"
import test from "node:test"
import {runBin, setupMcp} from "./util.ts"

void test.suite("invalid configuration", () => {
  const http = {
    DOCSPACE_HOST: "127.0.0.1",
    DOCSPACE_PORT: "0",
    DOCSPACE_SERVER_BASE_URL: "http://127.0.0.1/",
  }

  const ta: [string, Record<string, string>, string][] = [
    ["base URL", {DOCSPACE_TRANSPORT: "streamable-http", DOCSPACE_SERVER_BASE_URL: "htps://mcp.example"}, "DOCSPACE_SERVER_BASE_URL"],
    ["port", {DOCSPACE_TRANSPORT: "SSE", DOCSPACE_PORT: "abc"}, "DOCSPACE_PORT"],
    ["transport", {DOCSPACE_TRANSPORT: "streamable_http"}, "DOCSPACE_TRANSPORT"],
    ["internal without transport", {DOCSPACE_INTERNAL: "1", DOCSPACE_TRANSPORT: "", DOCSPACE_PORT: "abc"}, "DOCSPACE_PORT"],
    ["internal with stdio", {DOCSPACE_INTERNAL: "yes", DOCSPACE_TRANSPORT: "stdio", DOCSPACE_PORT: "abc"}, "DOCSPACE_PORT"],
    ["unknown internal value", {DOCSPACE_INTERNAL: "on", DOCSPACE_TRANSPORT: ""}, "DOCSPACE_INTERNAL"],
  ]

  for (const [name, e, option] of ta) {
    void test(`stops an http server: ${name}`, async(t) => {
      const x = await runBin(t, {...http, ...e})
      assert.equal(x.code, 1)
      assert.equal(x.stdout, "")
      assert.ok(x.stderr.includes("Loading config"), x.stderr)
      assert.ok(x.stderr.includes(option), x.stderr)
    })
  }

  for (const transport of ["", "stdio", " STDIO "]) {
    void test(`returns the error to a stdio client: "${transport}"`, async(t) => {
      const c = await setupMcp(t, {
        transport: "stdio",
        host: "",
        port: 0,
        env: {DOCSPACE_TRANSPORT: transport, DOCSPACE_BASE_URL: "htps://portal.example"},
      })
      const res = await c.callTool({name: "get_my_folder", arguments: {}})
      assert.equal(res.isError, true)
      assert.match(JSON.stringify(res.content), /DOCSPACE_BASE_URL/)
    })
  }
})
