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

const formsTools = [
  "create_form_space",
  "get_form_space_info",
  "update_form_space",
  "set_form_space_security",
  "get_form_space_security_info",
  "get_forms_folder",
]

void test.suite("forms toolset", () => {
  void test("get_forms_folder", async(t) => {
    const [p, cl, hp] = await setup(t)

    const tf = async(): Promise<void> => {
      await t.test("lists form spaces by default", async() => {
        p.reply = () => success(formsFolder)

        const res = await call(p, cl, "get_forms_folder", {filters: {fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(res.structuredContent, success(formsFolder)[1])

        assert.deepEqual(p.seen, [{
          method: "GET",
          path: "/api/2.0/files/rooms",
          query: ["count=30", "searchArea=Forms"],
          body: undefined,
        }])
      })

      await t.test("lists form space templates when asked", async() => {
        p.reply = () => success(formsFolder)

        const res = await call(p, cl, "get_forms_folder", {
          filters: {
            searchArea: "FormTemplates",
            count: 5,
            startIndex: 10,
            filterValue: "Survey",
            sortBy: "AZ",
            sortOrder: 1,
            fields: ["total", "count"],
          },
        })
        assert.ok(!res.isError, text(res))

        assert.equal(p.seen.length, 1)
        assert.equal(p.seen[0].method, "GET")
        assert.equal(p.seen[0].path, "/api/2.0/files/rooms")
        assert.deepEqual(p.seen[0].query, [
          "count=5",
          "fields=count",
          "fields=total",
          "filterValue=Survey",
          "searchArea=FormTemplates",
          "sortBy=AZ",
          "sortOrder=1",
          "startIndex=10",
        ])
      })

      await t.test("does not send a room type filter", async() => {
        p.reply = () => success(formsFolder)

        const res = await call(p, cl, "get_forms_folder", {filters: {type: [2], fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(p.seen[0].query, ["count=30", "searchArea=Forms"])
      })

      await t.test("rejects search areas outside the Forms app", async() => {
        for (const a of ["Active", "Archive", "Any", "RecentByLinks", "Templates", "Template", "Unknown"]) {
          await rejects(p, cl, "get_forms_folder", {filters: {searchArea: a, fields: []}})
        }
      })

      await t.test("rejects missing filters", async() => {
        await rejects(p, cl, "get_forms_folder", {})
      })

      await t.test("surfaces portal errors", async() => {
        await surfaces(p, cl, "get_forms_folder", {filters: {fields: []}})
      })
    }

    await Promise.race([hp, tf()])
  })

  void test("create_form_space", async(t) => {
    const [p, cl, hp] = await setup(t)

    const tf = async(): Promise<void> => {
      await t.test("creates a room of type 1", async() => {
        p.reply = () => success(formSpace)

        const res = await call(p, cl, "create_form_space", {title: "Customer Survey", filters: {fields: ["id", "title"]}})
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
          const res = await call(p, cl, "create_form_space", {title: "Customer Survey", saveFormAsXLSX: x, filters: {fields: []}})
          assert.ok(!res.isError, text(res))
          assert.deepEqual(p.seen[0].body, {title: "Customer Survey", roomType: 1, saveFormAsXLSX: x})
        }
      })

      await t.test("does not let the caller change the room type", async() => {
        p.reply = () => success(formSpace)

        const res = await call(p, cl, "create_form_space", {title: "Customer Survey", roomType: 6, filters: {fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(p.seen[0].body, {title: "Customer Survey", roomType: 1})
      })

      await t.test("rejects invalid input", async() => {
        await rejects(p, cl, "create_form_space", {filters: {fields: []}})
        await rejects(p, cl, "create_form_space", {title: 42, filters: {fields: []}})
        await rejects(p, cl, "create_form_space", {title: "Customer Survey", saveFormAsXLSX: "yes", filters: {fields: []}})
        await rejects(p, cl, "create_form_space", {title: "Customer Survey"})
      })

      await t.test("surfaces portal errors", async() => {
        await surfaces(p, cl, "create_form_space", {title: "Customer Survey", filters: {fields: []}})
      })
    }

    await Promise.race([hp, tf()])
  })

  void test("get_form_space_info", async(t) => {
    const [p, cl, hp] = await setup(t)

    const tf = async(): Promise<void> => {
      await t.test("gets the room", async() => {
        p.reply = () => success(formSpace)

        const res = await call(p, cl, "get_form_space_info", {formSpaceId: 7, filters: {fields: ["title"]}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(res.structuredContent, success(formSpace)[1])

        assert.deepEqual(p.seen, [{
          method: "GET",
          path: "/api/2.0/files/rooms/7",
          query: ["fields=title"],
          body: undefined,
        }])
      })

      await t.test("rejects invalid input", async() => {
        await rejects(p, cl, "get_form_space_info", {filters: {fields: []}})
        await rejects(p, cl, "get_form_space_info", {formSpaceId: "7", filters: {fields: []}})
        await rejects(p, cl, "get_form_space_info", {roomId: 7, filters: {fields: []}})
      })

      await t.test("surfaces portal errors", async() => {
        await surfaces(p, cl, "get_form_space_info", {formSpaceId: 7, filters: {fields: []}})
      })
    }

    await Promise.race([hp, tf()])
  })

  void test("update_form_space", async(t) => {
    const [p, cl, hp] = await setup(t)

    const tf = async(): Promise<void> => {
      await t.test("renames the room", async() => {
        p.reply = () => success({...formSpace, title: "Feedback"})

        const res = await call(p, cl, "update_form_space", {formSpaceId: 7, title: "Feedback", filters: {fields: ["title"]}})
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

        const res = await call(p, cl, "update_form_space", {formSpaceId: 7, saveFormAsXLSX: false, filters: {fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(p.seen[0].body, {saveFormAsXLSX: false})
      })

      await t.test("changes both at once", async() => {
        p.reply = () => success(formSpace)

        const res = await call(p, cl, "update_form_space", {formSpaceId: 7, title: "Feedback", saveFormAsXLSX: true, filters: {fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(p.seen[0].body, {title: "Feedback", saveFormAsXLSX: true})
      })

      await t.test("rejects invalid input", async() => {
        await rejects(p, cl, "update_form_space", {title: "Feedback", filters: {fields: []}})
        await rejects(p, cl, "update_form_space", {formSpaceId: 7, title: 1, filters: {fields: []}})
        await rejects(p, cl, "update_form_space", {formSpaceId: 7, saveFormAsXLSX: "no", filters: {fields: []}})
      })

      await t.test("surfaces portal errors", async() => {
        await surfaces(p, cl, "update_form_space", {formSpaceId: 7, title: "Feedback", filters: {fields: []}})
      })
    }

    await Promise.race([hp, tf()])
  })

  void test("set_form_space_security", async(t) => {
    const [p, cl, hp] = await setup(t)

    const tf = async(): Promise<void> => {
      await t.test("passes the invitations and options to the portal", async() => {
        p.reply = () => success({members: [shares[1]]})

        const res = await call(p, cl, "set_form_space_security", {
          formSpaceId: 7,
          invitations: [{email: "ben@example.com", access: 7}],
          notify: true,
          message: "Please fill out the survey",
          culture: "de-DE",
          filters: {fields: ["warning"]},
        })
        assert.ok(!res.isError, text(res))

        assert.deepEqual(p.seen, [{
          method: "PUT",
          path: "/api/2.0/files/rooms/7/share",
          query: ["fields=warning"],
          body: {
            invitations: [{email: "ben@example.com", access: 7}],
            notify: true,
            message: "Please fill out the survey",
            culture: "de-DE",
          },
        }])
      })

      await t.test("accepts the form space access levels", async() => {
        p.reply = () => success({members: []})

        const invitations = [
          {id: "0b2f1f8e-7d4b-4a57-8b8e-2f8a1d7c5e22", access: 0},
          {email: "ben@example.com", access: 7},
          {id: "6a1a2d1c-39a1-4c5d-9a2f-6e2c0f4b7e11", access: 9},
          {email: "cara@example.com", access: 11},
        ]

        const res = await call(p, cl, "set_form_space_security", {formSpaceId: 7, invitations, filters: {fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(p.seen[0].body, {invitations})
      })

      await t.test("rejects other access levels", async() => {
        for (const a of [1, 2, 3, 4, 5, 6, 8, 10, 12]) {
          await rejects(p, cl, "set_form_space_security", {
            formSpaceId: 7,
            invitations: [{email: "ben@example.com", access: a}],
            filters: {fields: []},
          })
        }
      })

      await t.test("rejects invalid input", async() => {
        await rejects(p, cl, "set_form_space_security", {formSpaceId: 7, invitations: [{access: 7}], filters: {fields: []}})
        await rejects(p, cl, "set_form_space_security", {formSpaceId: 7, filters: {fields: []}})
        await rejects(p, cl, "set_form_space_security", {invitations: [{email: "ben@example.com", access: 7}], filters: {fields: []}})
        await rejects(p, cl, "set_form_space_security", {formSpaceId: 7, invitations: [{email: "ben@example.com", access: 7}]})
      })

      await t.test("surfaces portal errors", async() => {
        await surfaces(p, cl, "set_form_space_security", {
          formSpaceId: 7,
          invitations: [{email: "ben@example.com", access: 7}],
          filters: {fields: []},
        })
      })
    }

    await Promise.race([hp, tf()])
  })

  void test("get_form_space_security_info", async(t) => {
    const [p, cl, hp] = await setup(t)

    const tf = async(): Promise<void> => {
      await t.test("gets the members", async() => {
        p.reply = () => success(shares)

        const res = await call(p, cl, "get_form_space_security_info", {
          formSpaceId: 7,
          filters: {count: 10, startIndex: 20, filterValue: "Ben", fields: ["access", "sharedTo"]},
        })
        assert.ok(!res.isError, text(res))
        assert.deepEqual(res.structuredContent, success(shares)[1])

        assert.deepEqual(p.seen, [{
          method: "GET",
          path: "/api/2.0/files/rooms/7/share",
          query: ["count=10", "fields=access", "fields=sharedTo", "filterValue=Ben", "startIndex=20"],
          body: undefined,
        }])
      })

      await t.test("rejects invalid input", async() => {
        await rejects(p, cl, "get_form_space_security_info", {filters: {fields: []}})
        await rejects(p, cl, "get_form_space_security_info", {formSpaceId: 7, filters: {count: 100, fields: []}})
      })

      await t.test("surfaces portal errors", async() => {
        await surfaces(p, cl, "get_form_space_security_info", {formSpaceId: 7, filters: {fields: []}})
      })
    }

    await Promise.race([hp, tf()])
  })
})

void test.suite("rooms toolset and form spaces", () => {
  void test("room types", async(t) => {
    const [p, cl, hp] = await setup(t)

    const tf = async(): Promise<void> => {
      await t.test("get_room_types omits form spaces", async() => {
        const res = await call(p, cl, "get_room_types")
        assert.ok(!res.isError, text(res))
        assert.deepEqual(consts(res), [2, 5, 6, 8])
        assert.deepEqual(p.seen, [])
      })

      await t.test("create_room rejects type 1", async() => {
        await rejects(p, cl, "create_room", {title: "Survey", roomType: 1, filters: {fields: []}})
      })

      await t.test("create_room sends the other types as given", async() => {
        p.reply = () => success(publicRoom)

        for (const x of [2, 5, 6, 8]) {
          const res = await call(p, cl, "create_room", {title: "Press Kit", roomType: x, filters: {fields: []}})
          assert.ok(!res.isError, text(res))
          assert.equal(p.seen.length, 1)
          assert.equal(p.seen[0].method, "POST")
          assert.equal(p.seen[0].path, "/api/2.0/files/rooms")
          assert.deepEqual(p.seen[0].body, {title: "Press Kit", roomType: x})
        }

        const res = await call(p, cl, "create_room", {title: "Press Kit", filters: {fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(p.seen[0].body, {title: "Press Kit", roomType: 6})
      })

      await t.test("get_room_access_levels lists form space levels for type 1", async() => {
        p.reply = () => success(formSpace)

        const res = await call(p, cl, "get_room_access_levels", {roomId: 7})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(consts(res), [7, 9, 11])
        assert.deepEqual(p.seen.map((s) => `${s.method} ${s.path}`), ["GET /api/2.0/files/rooms/7"])
      })
    }

    await Promise.race([hp, tf()])
  })

  void test("get_rooms_folder", async(t) => {
    const [p, cl, hp] = await setup(t)

    const tf = async(): Promise<void> => {
      await t.test("sends rooms search areas as given", async() => {
        p.reply = () => success(formsFolder)

        for (const a of ["Active", "Archive", "Any", "RecentByLinks", "Templates"]) {
          const res = await call(p, cl, "get_rooms_folder", {filters: {searchArea: a, fields: []}})
          assert.ok(!res.isError, text(res))
          assert.deepEqual(p.seen, [{
            method: "GET",
            path: "/api/2.0/files/rooms",
            query: ["count=30", `searchArea=${a}`],
            body: undefined,
          }])
        }
      })

      await t.test("sends no search area by default", async() => {
        p.reply = () => success(formsFolder)

        const res = await call(p, cl, "get_rooms_folder", {filters: {fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(p.seen[0].query, ["count=30"])
      })

      await t.test("rejects search areas of the Forms app and unknown ones", async() => {
        for (const a of ["Forms", "FormTemplates", "Template", "Unknown"]) {
          await rejects(p, cl, "get_rooms_folder", {filters: {searchArea: a, fields: []}})
        }
      })

      await t.test("sends room type filters other than 1", async() => {
        p.reply = () => success(formsFolder)

        const res = await call(p, cl, "get_rooms_folder", {filters: {type: [2, 8], fields: []}})
        assert.ok(!res.isError, text(res))
        assert.deepEqual(p.seen[0].query, ["count=30", "type=2", "type=8"])
      })

      await t.test("rejects the room type filter 1", async() => {
        await rejects(p, cl, "get_rooms_folder", {filters: {type: [1], fields: []}})
        await rejects(p, cl, "get_rooms_folder", {filters: {type: [2, 1], fields: []}})
      })
    }

    await Promise.race([hp, tf()])
  })

  void test("archive_room", async(t) => {
    const [p, cl, hp] = await setup(t)

    const tf = async(): Promise<void> => {
      await t.test("archives a room without reading it first", async() => {
        const op = {id: "1f0c7e4a-0d3e-4e8b-9a77-3a2b5c6d7e8f", progress: 0, error: "", finished: false}

        p.reply = (s) => {
          if (s.method === "PUT" && s.path === "/api/2.0/files/rooms/8/archive") {
            return success(op)
          }
          if (s.method === "GET" && s.path === "/api/2.0/files/fileops") {
            return success([{...op, progress: 100, finished: true}])
          }
          return unexpected(s)
        }

        const res = await call(p, cl, "archive_room", {roomId: 8})
        assert.ok(!res.isError, text(res))
        assert.equal(text(res), "Room archived.")

        assert.deepEqual(p.seen.map((s) => `${s.method} ${s.path}`), [
          "PUT /api/2.0/files/rooms/8/archive",
          "GET /api/2.0/files/fileops",
        ])
        assert.deepEqual(p.seen[0].body, {})
      })

      await t.test("surfaces archive errors", async() => {
        p.reply = () => failure(403, "Access denied")

        const res = await call(p, cl, "archive_room", {roomId: 8})
        assert.ok(res.isError)
        assert.match(text(res), /Archiving room/)
        assert.match(text(res), /403 Access denied/)
        assert.deepEqual(p.seen.map((s) => `${s.method} ${s.path}`), [
          "PUT /api/2.0/files/rooms/8/archive",
          "GET /api/2.0/files/rooms/8",
        ])
      })

      await t.test("rejects invalid input", async() => {
        await rejects(p, cl, "archive_room", {})
        await rejects(p, cl, "archive_room", {roomId: "7"})
      })
    }

    await Promise.race([hp, tf()])
  })
})

void test.suite("forms toolset listing", () => {
  void test("lists the forms tools", async(t) => {
    const [, cl] = await setup(t)

    const lr = await r.safeAsync(cl.listTools.bind(cl))
    assert.ok(lr.err === undefined)

    const n = lr.v.tools.map((x) => x.name)

    for (const x of formsTools) {
      assert.ok(n.includes(x), `${x} is missing`)
    }

    const gf = lr.v.tools.find((x) => x.name === "get_forms_folder")
    assert.ok(gf)
    assert.equal(gf.annotations?.readOnlyHint, true)
  })

  void test("lists only the forms tools when the toolset is selected", async(t) => {
    const [, cl] = await setup(t, {DOCSPACE_TOOLSETS: "forms"})

    const lr = await r.safeAsync(cl.listTools.bind(cl))
    assert.ok(lr.err === undefined)

    assert.deepEqual(lr.v.tools.map((x) => x.name).sort(), [...formsTools].sort())
  })

  void test("lists the forms tools through meta tools", async(t) => {
    const [p, cl, hp] = await setup(t, {DOCSPACE_DYNAMIC: "true"})

    const tf = async(): Promise<void> => {
      const lr = await r.safeAsync(cl.listTools.bind(cl))
      assert.ok(lr.err === undefined)
      assert.ok(!lr.v.tools.some((x) => x.name === "get_forms_folder"))

      let res = await call(p, cl, "list_toolsets")
      assert.ok(!res.isError, text(res))

      let j = r.safeSync(JSON.parse, text(res))
      assert.ok(j.err === undefined)

      const ts = j.v as {name: string}[]
      assert.ok(ts.some((x) => x.name === "forms"))

      res = await call(p, cl, "list_tools", {toolset: "forms"})
      assert.ok(!res.isError, text(res))

      j = r.safeSync(JSON.parse, text(res))
      assert.ok(j.err === undefined)

      assert.deepEqual((j.v as {name: string}[]).map((x) => x.name), formsTools)

      res = await call(p, cl, "get_tool_input_schema", {tool: "set_form_space_security"})
      assert.ok(!res.isError, text(res))
      assert.match(text(res), /formSpaceId/)

      p.reply = () => success(formsFolder)

      res = await call(p, cl, "call_tool", {tool: "get_forms_folder", input: {filters: {fields: []}}})
      assert.ok(!res.isError, text(res))
      assert.deepEqual(res.structuredContent, success(formsFolder)[1])
      assert.deepEqual(p.seen.map((s) => s.query), [["count=30", "searchArea=Forms"]])
    }

    await Promise.race([hp, tf()])
  })
})
