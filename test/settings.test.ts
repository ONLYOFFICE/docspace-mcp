/**
 * @module test
 */

import assert from "node:assert/strict"
import test from "node:test"
import type express from "express"
import {resolveTools} from "../lib/config/tools.ts"
import * as config from "../lib/config.ts"

function setup(): config.SettingsParser {
  const t = resolveTools({toolsets: ["all"], enabledTools: [], disabledTools: []})
  return new config.SettingsParser({
    defaultDynamic: false,
    defaultToolsets: t.toolsets,
    defaultTools: t.tools,
    queryEnabled: true,
    headerPrefix: "X-Mcp-",
  })
}

function request(query: Record<string, string>, headers: Record<string, string>): express.Request {
  return {query, headers} as unknown as express.Request
}

void test.suite("settings parser", () => {
  void test("accepts toolsets in the query", () => {
    const p = setup()
    const s = p.parse(request({toolsets: "files"}, {}))
    assert.ok(s.err === undefined)
    assert.ok(s.v.toolsets.includes("files"))
  })

  void test("accepts disabled tools in the query", () => {
    const p = setup()
    const s = p.parse(request({disabled_tools: "delete_file"}, {}))
    assert.ok(s.err === undefined)
    assert.ok(!s.v.tools.includes("delete_file"))
  })

  void test("accepts enabled tools in the query", () => {
    const p = setup()
    const s = p.parse(request({enabled_tools: "delete_file"}, {}))
    assert.ok(s.err === undefined)
    assert.ok(s.v.tools.includes("delete_file"))
  })

  void test("rejects unknown values in the query", () => {
    const p = setup()
    const s = p.parse(request({toolsets: "unknown"}, {}))
    assert.ok(s.err !== undefined)
  })

  void test("parses the query and the header the same way", () => {
    const p = setup()
    const q = p.parse(request({disabled_tools: "delete_file"}, {}))
    const h = p.parse(request({}, {"x-mcp-disabled-tools": "delete_file"}))
    assert.ok(q.err === undefined)
    assert.ok(h.err === undefined)
    assert.deepEqual(q.v, h.v)
  })
})
