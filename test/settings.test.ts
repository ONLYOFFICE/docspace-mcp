/**
 * @module test
 */

import assert from "node:assert/strict"
import test from "node:test"
import type express from "express"
import type {ResolveToolsOptions} from "../lib/config/tools.ts"
import {resolveTools} from "../lib/config/tools.ts"
import * as config from "../lib/config.ts"
import * as mcp from "../lib/mcp.ts"

function setup(g?: Partial<ResolveToolsOptions>): config.SettingsParser {
  const t = resolveTools({toolsets: ["all"], enabledTools: [], disabledTools: [], ...g})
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

function toolsetTools(n: string): string[] {
  const s = mcp.regularToolsets.find((s) => s.name === n)
  assert.ok(s)
  return s.tools.map((t) => t.name)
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

  void test("uses the global tools without request settings", () => {
    const g = {toolsets: ["files"], enabledTools: ["get_all_people"], disabledTools: ["delete_file"]}
    const p = setup(g)
    const s = p.parse(request({}, {}))
    assert.ok(s.err === undefined)
    assert.deepEqual(s.v.tools, resolveTools({...g}).tools)
  })

  void test("limits the tools to the toolsets in the query", () => {
    const p = setup()
    const s = p.parse(request({toolsets: "files"}, {}))
    assert.ok(s.err === undefined)
    assert.deepEqual(s.v.toolsets, ["files"])
    assert.deepEqual(s.v.tools, toolsetTools("files"))
  })

  void test("limits the tools to the toolsets in the header", () => {
    const p = setup()
    const s = p.parse(request({}, {"x-mcp-toolsets": "files"}))
    assert.ok(s.err === undefined)
    assert.deepEqual(s.v.toolsets, ["files"])
    assert.deepEqual(s.v.tools, toolsetTools("files"))
  })

  void test("combines toolsets, enabled and disabled tools in the header", () => {
    const p = setup()
    const s = p.parse(request({}, {
      "x-mcp-toolsets": "files",
      "x-mcp-enabled-tools": "get_all_people",
      "x-mcp-disabled-tools": "delete_file",
    }))
    assert.ok(s.err === undefined)
    assert.deepEqual(s.v.toolsets, ["files", "people"])
    assert.deepEqual(s.v.tools, [...toolsetTools("files").filter((n) => n !== "delete_file"), "get_all_people"])
  })

  void test("does not return tools disabled globally", () => {
    const p = setup({disabledTools: ["delete_file"]})
    const s = p.parse(request({}, {"x-mcp-toolsets": "files"}))
    assert.ok(s.err === undefined)
    assert.ok(!s.v.tools.includes("delete_file"))
  })

  void test("accepts all in the query", () => {
    const p = setup()
    const s = p.parse(request({toolsets: "all"}, {}))
    assert.ok(s.err === undefined)
    assert.deepEqual(s.v, p.parse(request({}, {})).v)
  })

  void test("limits all to the global toolsets", () => {
    const g = {toolsets: ["files"], enabledTools: ["get_all_people"], disabledTools: ["delete_file"]}
    const p = setup(g)
    const s = p.parse(request({}, {"x-mcp-toolsets": "all"}))
    assert.ok(s.err === undefined)
    assert.deepEqual(s.v.toolsets, ["files", "people"])
    assert.deepEqual(s.v.tools, resolveTools({...g}).tools)
  })

  void test("does not return all among the resolved toolsets", () => {
    const t = resolveTools({toolsets: ["all"], enabledTools: [], disabledTools: []})
    assert.ok(!t.toolsets.includes("all"))
    assert.deepEqual(t.toolsets, mcp.regularToolsets.map((s) => s.name))
  })

  void test("does not return tools of a toolset enabled globally only in part", () => {
    const p = setup({toolsets: ["files"], enabledTools: ["get_all_people"]})
    const s = p.parse(request({}, {"x-mcp-toolsets": "people"}))
    assert.ok(s.err === undefined)
    assert.deepEqual(s.v.toolsets, ["people"])
    assert.deepEqual(s.v.tools, ["get_all_people"])
  })

  void test("does not return adjacent toolsets left without tools", () => {
    const t = resolveTools({
      toolsets: ["files", "folders", "rooms", "people"],
      enabledTools: [],
      disabledTools: [...toolsetTools("folders"), ...toolsetTools("rooms")],
    })
    assert.deepEqual(t.toolsets, ["files", "people"])
  })

  void test("does not return toolsets left without tools by the request", () => {
    const p = setup({toolsets: ["files"], enabledTools: ["get_all_people", "create_folder"]})
    const s = p.parse(request({}, {"x-mcp-disabled-tools": "get_all_people,create_folder"}))
    assert.ok(s.err === undefined)
    assert.deepEqual(s.v.toolsets, ["files"])
  })
})
