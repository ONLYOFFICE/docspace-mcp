/**
 * @module test
 */

import assert from "node:assert/strict"
import test from "node:test"
import type * as client from "@modelcontextprotocol/sdk/client/index.js"
import * as types from "@modelcontextprotocol/sdk/types.js"
import * as r from "../lib/util/result.ts"
import type {AsyncRequestListener, SetupMcpOptions} from "./util.ts"
import {onRequest, readHttpData, sendJson, setupHttp, setupMcp} from "./util.ts"

type Seen = {
  method: string
  path: string
  query: string[]
  body: unknown
}

type Reply = (s: Seen) => [number, unknown]

type Portal = {
  seen: Seen[]
  reply: Reply
}

const formSpace = {
  id: 7,
  rootFolderId: 5,
  title: "Customer Survey",
  canShare: true,
  shared: false,
  created: "2026-11-20T10:15:00.0000000+00:00",
  parentId: 5,
  filesCount: 2,
  foldersCount: 2,
  isShareable: true,
  isFavorite: false,
  tags: [],
  roomType: 1,
  private: false,
  type: 15,
  inRoom: true,
}

const publicRoom = {
  ...formSpace,
  id: 8,
  title: "Press Kit",
  roomType: 6,
  type: 22,
}

const formsFolder = {
  files: [],
  folders: [formSpace],
  current: {id: 5, title: "Rooms", rootFolderId: 5, parentId: 0, filesCount: 0, foldersCount: 1, type: 14},
  startIndex: 0,
  count: 1,
  total: 1,
}

const shares = [
  {
    access: 9,
    sharedTo: {id: "6a1a2d1c-39a1-4c5d-9a2f-6e2c0f4b7e11", displayName: "Anna Owner", email: "anna@example.com"},
    isLocked: false,
    isOwner: true,
    canEditAccess: false,
    subjectType: 0,
  },
  {
    access: 7,
    sharedTo: {id: "0b2f1f8e-7d4b-4a57-8b8e-2f8a1d7c5e22", displayName: "Ben Filler", email: "ben@example.com"},
    isLocked: false,
    isOwner: false,
    canEditAccess: true,
    subjectType: 0,
  },
]

function success(response: unknown): [number, unknown] {
  return [200, {response, count: 1, links: [], status: 0, statusCode: 200}]
}

function failure(statusCode: number, message: string): [number, unknown] {
  const error = {message, type: "System.Security.SecurityException", stack: "", hresult: -2146233078}
  return [statusCode, {error, status: 1, statusCode}]
}

function unexpected(s: Seen): [number, unknown] {
  return failure(404, `Unexpected request: ${s.method} ${s.path}`)
}

function listener(p: Portal): AsyncRequestListener {
  return async(req, res) => {
    const d = await readHttpData(req)
    assert.ok(d.err === undefined)

    const t = Buffer.concat(d.v).toString("utf8")

    let body: unknown

    if (t) {
      const j = r.safeSync(JSON.parse, t)
      assert.ok(j.err === undefined)
      body = j.v
    }

    const u = new URL(req.url ?? "", "http://localhost/")

    const s: Seen = {
      method: req.method ?? "",
      path: u.pathname,
      query: [...u.searchParams].map(([k, v]) => `${k}=${v}`).sort(),
      body,
    }

    p.seen.push(s)

    const [c, b] = p.reply(s)

    const w = await sendJson(res, c, b)
    assert.ok(w.err === undefined)
  }
}

async function setup(t: test.TestContext, env: Record<string, string> = {}): Promise<[Portal, client.Client, Promise<void>]> {
  const p: Portal = {seen: [], reply: unexpected}

  const [hs, ha] = await setupHttp(t)

  const hp = onRequest(t, hs, listener(p))

  const so: SetupMcpOptions = {
    transport: "stdio",
    host: "",
    port: 0,
    env: {
      DOCSPACE_BASE_URL: `http://[${ha.address}]:${ha.port}/`,
      DOCSPACE_API_KEY: "xxx",
      ...env,
    },
  }

  const cl = await setupMcp(t, so)

  return [p, cl, hp]
}

async function call(p: Portal, cl: client.Client, name: string, args?: Record<string, unknown>): Promise<types.CallToolResult> {
  p.seen = []

  const req: types.CallToolRequest = {
    method: "tools/call",
    params: {name, arguments: args},
  }

  const cr = await r.safeAsync(cl.request.bind(cl), req, types.CallToolResultSchema)
  assert.ok(cr.err === undefined)

  return cr.v
}

function text(res: types.CallToolResult): string {
  let s = ""
  for (const c of res.content) {
    if (c.type === "text") {
      s += c.text
    }
  }
  return s
}

async function rejects(p: Portal, cl: client.Client, name: string, args: Record<string, unknown>): Promise<void> {
  const res = await call(p, cl, name, args)
  assert.ok(res.isError, `${name} accepted ${JSON.stringify(args)}`)
  assert.match(text(res), /Parsing input/)
  assert.deepEqual(p.seen, [])
}

async function surfaces(p: Portal, cl: client.Client, name: string, args: Record<string, unknown>): Promise<void> {
  p.reply = () => failure(403, "Access denied")

  let res = await call(p, cl, name, args)
  assert.ok(res.isError)
  assert.match(text(res), /403 Access denied/)
  assert.equal(p.seen.length, 1)

  p.reply = () => [500, {status: 1, statusCode: 500}]

  res = await call(p, cl, name, args)
  assert.ok(res.isError)
  assert.match(text(res), /500 Internal Server Error/)
  assert.equal(p.seen.length, 1)
}

function consts(res: types.CallToolResult): unknown[] {
  const j = r.safeSync(JSON.parse, text(res))
  assert.ok(j.err === undefined)

  const s = j.v as {anyOf: {const: unknown}[]}
  return s.anyOf.map((o) => o.const)
}

void test.suite("form spaces in the rooms toolset", () => {
  void test("get_rooms_folder", async(t) => {
    const [p, cl, hp] = await setup(t)

    const tf = async(): Promise<void> => {
      await t.test("lists form spaces with the Forms search area", async() => {
        p.reply = () => success(formsFolder)

        const res = await call(p, cl, "get_rooms_folder", {filters: {searchArea: "Forms", fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(res.structuredContent, success(formsFolder)[1])

        assert.deepEqual(p.seen, [{
          method: "GET",
          path: "/api/2.0/files/rooms",
          query: ["count=30", "searchArea=Forms"],
          body: undefined,
        }])
      })

      await t.test("sends every search area as given", async() => {
        p.reply = () => success(formsFolder)

        for (const a of ["Active", "Archive", "Any", "RecentByLinks", "Templates", "Forms", "FormTemplates"]) {
          const res = await call(p, cl, "get_rooms_folder", {filters: {searchArea: a, fields: []}})
          assert.ok(!res.isError, text(res))
          assert.deepEqual(p.seen[0].query, ["count=30", `searchArea=${a}`])
        }
      })

      await t.test("sends no search area by default", async() => {
        p.reply = () => success(formsFolder)

        const res = await call(p, cl, "get_rooms_folder", {filters: {fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(p.seen[0].query, ["count=30"])
      })

      await t.test("rejects unknown search areas", async() => {
        for (const a of ["Template", "Form", "Unknown"]) {
          await rejects(p, cl, "get_rooms_folder", {filters: {searchArea: a, fields: []}})
        }
      })

      await t.test("sends the room type filter 1", async() => {
        p.reply = () => success(formsFolder)

        const res = await call(p, cl, "get_rooms_folder", {filters: {searchArea: "Forms", type: [1], fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(p.seen[0].query, ["count=30", "searchArea=Forms", "type=1"])
      })
    }

    await Promise.race([hp, tf()])
  })

  void test("create_room", async(t) => {
    const [p, cl, hp] = await setup(t)

    const tf = async(): Promise<void> => {
      await t.test("creates a form space", async() => {
        p.reply = () => success(formSpace)

        const res = await call(p, cl, "create_room", {title: "Customer Survey", roomType: 1, filters: {fields: ["id", "title"]}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(res.structuredContent, success(formSpace)[1])

        assert.deepEqual(p.seen, [{
          method: "POST",
          path: "/api/2.0/files/rooms",
          query: ["fields=id", "fields=title"],
          body: {title: "Customer Survey", roomType: 1},
        }])
      })

      await t.test("passes the XLSX option", async() => {
        p.reply = () => success(formSpace)

        for (const x of [true, false]) {
          const res = await call(p, cl, "create_room", {title: "Customer Survey", roomType: 1, saveFormAsXLSX: x, filters: {fields: []}})
          assert.ok(!res.isError, text(res))
          assert.deepEqual(p.seen[0].body, {title: "Customer Survey", roomType: 1, saveFormAsXLSX: x})
        }
      })

      await t.test("sends the other types as given", async() => {
        p.reply = () => success(publicRoom)

        for (const x of [2, 5, 6, 8]) {
          const res = await call(p, cl, "create_room", {title: "Press Kit", roomType: x, filters: {fields: []}})
          assert.ok(!res.isError, text(res))
          assert.deepEqual(p.seen[0].body, {title: "Press Kit", roomType: x})
        }

        const res = await call(p, cl, "create_room", {title: "Press Kit", filters: {fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(p.seen[0].body, {title: "Press Kit", roomType: 6})
      })

      await t.test("rejects invalid input", async() => {
        await rejects(p, cl, "create_room", {title: "Customer Survey", roomType: 1, saveFormAsXLSX: "yes", filters: {fields: []}})
        await rejects(p, cl, "create_room", {title: "Customer Survey", roomType: 3, filters: {fields: []}})
      })

      await t.test("surfaces portal errors", async() => {
        await surfaces(p, cl, "create_room", {title: "Customer Survey", roomType: 1, filters: {fields: []}})
      })
    }

    await Promise.race([hp, tf()])
  })

  void test("update_room", async(t) => {
    const [p, cl, hp] = await setup(t)

    const tf = async(): Promise<void> => {
      await t.test("renames a form space", async() => {
        p.reply = () => success({...formSpace, title: "Feedback"})

        const res = await call(p, cl, "update_room", {roomId: 7, title: "Feedback", filters: {fields: ["title"]}})
        assert.ok(!res.isError, text(res))

        assert.deepEqual(p.seen, [{
          method: "PUT",
          path: "/api/2.0/files/rooms/7",
          query: ["fields=title"],
          body: {title: "Feedback"},
        }])
      })

      await t.test("changes the XLSX option", async() => {
        p.reply = () => success(formSpace)

        const res = await call(p, cl, "update_room", {roomId: 7, saveFormAsXLSX: false, filters: {fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(p.seen[0].body, {saveFormAsXLSX: false})
      })

      await t.test("changes both at once", async() => {
        p.reply = () => success(formSpace)

        const res = await call(p, cl, "update_room", {roomId: 7, title: "Feedback", saveFormAsXLSX: true, filters: {fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(p.seen[0].body, {title: "Feedback", saveFormAsXLSX: true})
      })

      await t.test("rejects invalid input", async() => {
        await rejects(p, cl, "update_room", {roomId: 7, saveFormAsXLSX: "no", filters: {fields: []}})
      })
    }

    await Promise.race([hp, tf()])
  })

  void test("room types and access levels", async(t) => {
    const [p, cl, hp] = await setup(t)

    const tf = async(): Promise<void> => {
      await t.test("get_room_types lists form spaces", async() => {
        const res = await call(p, cl, "get_room_types")
        assert.ok(!res.isError, text(res))
        assert.deepEqual(consts(res), [1, 2, 5, 6, 8])
        assert.match(text(res), /Form space/)
        assert.deepEqual(p.seen, [])
      })

      await t.test("get_room_access_levels lists form space levels for type 1", async() => {
        p.reply = () => success(formSpace)

        const res = await call(p, cl, "get_room_access_levels", {roomId: 7})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(consts(res), [7, 9, 11])
        assert.match(text(res), /Complete and In Process folders/)
        assert.deepEqual(p.seen.map((s) => `${s.method} ${s.path}`), ["GET /api/2.0/files/rooms/7"])
      })
    }

    await Promise.race([hp, tf()])
  })

  void test("set_room_security", async(t) => {
    const [p, cl, hp] = await setup(t)

    const tf = async(): Promise<void> => {
      await t.test("passes form space access levels to the portal", async() => {
        p.reply = () => success({members: [shares[1]]})

        const invitations = [
          {id: "0b2f1f8e-7d4b-4a57-8b8e-2f8a1d7c5e22", access: 0},
          {email: "ben@example.com", access: 7},
          {id: "6a1a2d1c-39a1-4c5d-9a2f-6e2c0f4b7e11", access: 9},
          {email: "cara@example.com", access: 11},
        ]

        const res = await call(p, cl, "set_room_security", {roomId: 7, invitations, filters: {fields: []}})
        assert.ok(!res.isError, text(res))

        assert.deepEqual(p.seen, [{
          method: "PUT",
          path: "/api/2.0/files/rooms/7/share",
          query: [],
          body: {invitations},
        }])
      })
    }

    await Promise.race([hp, tf()])
  })

  void test("has no separate form space tools", async(t) => {
    const [, cl] = await setup(t)

    const lr = await r.safeAsync(cl.listTools.bind(cl))
    assert.ok(lr.err === undefined)

    const n = lr.v.tools.map((x) => x.name)
    assert.ok(!n.some((x) => x.includes("form")), n.join(", "))
  })
})
