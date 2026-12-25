/**
 * @module test
 */

import assert from "node:assert/strict"
import test from "node:test"
import * as types from "@modelcontextprotocol/sdk/types.js"
import * as spec from "../lib/config/spec.ts"
import * as config from "../lib/config.ts"
import * as r from "../lib/util/result.ts"
import type {SetupMcpOptions} from "./util.ts"
import {powerSet, runBin, setupMcp} from "./util.ts"

void test.suite("global config", () => {
  void test("declared all env variables", () => {
    const x = Object.keys(config.EnvSchema.def.in.def.in.def.shape)

    const y = Object.values(spec)

    const i: spec.Item = {
      title: "",
      description: "",
      distributions: [],
      transports: [],
      type: "boolean",
      choices: [],
      default: false,
      sensitive: false,
      env: "INTERNAL",
      query: "",
      header: "",
    }

    y.push(i)

    for (const i of y) {
      assert.ok(x.includes(`${config.envPrefix}${i.env}`))
    }

    assert.ok(x.length === y.length)
  })

  void test("rejects base URLs with a scheme other than HTTP or HTTPS", () => {
    for (const k of ["DOCSPACE_BASE_URL", "DOCSPACE_OAUTH_BASE_URL", "DOCSPACE_SERVER_BASE_URL"]) {
      for (const v of ["htps://localhost/", "ftp://localhost/", "localhost:8080"]) {
        const p = config.EnvSchema.safeParse({[k]: v})
        assert.ok(!p.success)

        const m = `Expected a URL with HTTP or HTTPS scheme, but got ${v}`
        assert.ok(p.error.issues.some((i) => i.path[0] === k && i.message === m), `${k}=${v}`)
      }
    }
  })

  void test("parses the transport", () => {
    const ta: [string | undefined, string][] = [
      [undefined, "stdio"],
      ["", "stdio"],
      ["  ", "stdio"],
      [" STDIO ", "stdio"],
      [" http ", "http"],
      ["SSE", "sse"],
    ]

    for (const [v, transport] of ta) {
      const e: Record<string, string> = {
        DOCSPACE_BASE_URL: "http://localhost/",
        DOCSPACE_API_KEY: "xxx",
      }
      if (v !== undefined) {
        e.DOCSPACE_TRANSPORT = v
      }

      const p = config.EnvSchema.safeParse(e)
      assert.ok(p.success, `"${v}"`)
      assert.equal(p.data.mcp.transport, transport)
      assert.equal(config.isStdio(e), transport === "stdio", `"${v}"`)
    }
  })

  void test("rejects an unknown transport", () => {
    const p = config.EnvSchema.safeParse({DOCSPACE_TRANSPORT: "streamable_http"})
    assert.ok(!p.success)
    assert.ok(p.error.issues.some((i) => i.path[0] === "DOCSPACE_TRANSPORT"))
  })

  void test.suite("validates complex combinations", () => {
    type Suite = {
      name: string
      tests: Record<string, string>[]
      text: string
    }

    const suits: Suite[] = [
      {
        name: "no tools left",
        tests: [
          {
            DOCSPACE_TOOLSETS: "",
            DOCSPACE_BASE_URL: "http://localhost/",
            DOCSPACE_API_KEY: "xxx",
          },
          {
            DOCSPACE_TOOLSETS: "people",
            DOCSPACE_ENABLED_TOOLS: "download_file_as_text",
            DOCSPACE_DISABLED_TOOLS: "download_file_as_text,get_all_people",
            DOCSPACE_BASE_URL: "http://localhost/",
            DOCSPACE_API_KEY: "xxx",
          },
        ],
        text: "No tools left",
      },
      {
        name: "no password",
        tests: [
          {
            DOCSPACE_BASE_URL: "http://localhost/",
            DOCSPACE_USERNAME: "xxx",
          },
        ],
        text: "No password",
      },
      {
        name: "no username",
        tests: [
          {
            DOCSPACE_BASE_URL: "http://localhost/",
            DOCSPACE_PASSWORD: "xxx",
          },
        ],
        text: "No username",
      },
      {
        name: "no api base url",
        tests: [],
        text: "No API base URL",
      },
      {
        name: "no oauth client secret",
        tests: [],
        text: "No OAuth client secret",
      },
      {
        name: "no oauth client id",
        tests: [],
        text: "No OAuth client ID",
      },
      {
        name: "no auth method",
        tests: [],
        text: "No authentication method",
      },
      {
        name: "multiple auth methods",
        tests: [],
        text: "Multiple authentication methods",
      },
      {
        name: "no server base url",
        tests: [],
        text: "No server base URL",
      },
      {
        name: "no server host",
        tests: [],
        text: "No server host",
      },
      {
        name: "no oauth auth token secret key",
        tests: [],
        text: "No OAuth auth token secret key",
      },
      {
        name: "no oauth state token secret key",
        tests: [],
        text: "No OAuth state token secret key",
      },
    ]

    for (let i = 0; i < 4; i += 1) {
      const t: Record<string, string> = {}

      switch (i) {
      case 0:
        t.DOCSPACE_AUTHORIZATION = "xxx"
        break
      case 1:
        t.DOCSPACE_API_KEY = "xxx"
        break
      case 2:
        t.DOCSPACE_AUTH_TOKEN = "xxx"
        break
      case 3:
        t.DOCSPACE_USERNAME = "xxx"
        t.DOCSPACE_PASSWORD = "xxx"
        break
      }

      suits[3].tests.push(t)
    }

    for (const tr of ["stdio", "sse", "streamable-http", "http"]) {
      if (tr !== "stdio") {
        suits[4].tests.push(
          {
            DOCSPACE_TRANSPORT: tr,
            DOCSPACE_OAUTH_BASE_URL: "http://localhost/",
            DOCSPACE_OAUTH_CLIENT_ID: "xxx",
            DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY: "xxx",
            DOCSPACE_OAUTH_STATE_TOKEN_SECRET_KEY: "xxx",
            DOCSPACE_SERVER_BASE_URL: "http://localhost/",
          },
        )

        suits[5].tests.push(
          {
            DOCSPACE_TRANSPORT: tr,
            DOCSPACE_OAUTH_BASE_URL: "http://localhost/",
            DOCSPACE_OAUTH_CLIENT_SECRET: "xxx",
            DOCSPACE_SERVER_BASE_URL: "http://localhost/",
          },
        )
      }

      if (tr === "stdio") {
        suits[6].tests.push(
          {
            DOCSPACE_TRANSPORT: tr,
          },
        )
      } else {
        suits[6].tests.push(
          {
            DOCSPACE_TRANSPORT: tr,
            DOCSPACE_REQUEST_QUERY: "0",
            DOCSPACE_REQUEST_HEADER_PREFIX: "",
          },
          {
            DOCSPACE_TRANSPORT: tr,
            DOCSPACE_REQUEST_AUTHORIZATION_HEADER: "0",
            DOCSPACE_REQUEST_HEADER_PREFIX: "",
          },
        )
      }

      if (tr === "stdio") {
        for (const g of powerSet([0, 1, 2, 3, 4])) {
          if (
          // The case when no auth.
            g.length === 0 ||
            // The case when auth is set correctly.
            g.length === 1 ||
            // The case when auth is username+password.
            g.length === 2 &&
            g[0] === 3 &&
            g[1] === 4
          ) {
            continue
          }

          const t: Record<string, string> = {
            DOCSPACE_TRANSPORT: tr,
            DOCSPACE_BASE_URL: "http://localhost/",
          }

          for (const i of g) {
            switch (i) {
            case 0:
              t.DOCSPACE_AUTHORIZATION = "xxx"
              break
            case 1:
              t.DOCSPACE_API_KEY = "xxx"
              break
            case 2:
              t.DOCSPACE_AUTH_TOKEN = "xxx"
              break
            case 3:
              t.DOCSPACE_USERNAME = "xxx"
              t.DOCSPACE_PASSWORD = "xxx"
              break
            case 4:
              t.DOCSPACE_USERNAME = "xxx"
              t.DOCSPACE_PASSWORD = "xxx"
              break
            }
          }

          suits[7].tests.push(t)
        }
      } else {
        for (const g of powerSet([0, 1, 2, 3, 4, 5])) {
          if (
          // The case when no auth.
            g.length === 0 ||
            // The case when auth is set correctly.
            g.length === 1 ||
            // The case when auth is username+password.
            g.length === 2 &&
            g[0] === 3 &&
            g[1] === 4
          ) {
            continue
          }

          const t: Record<string, string> = {
            DOCSPACE_TRANSPORT: tr,
          }

          for (const i of g) {
            switch (i) {
            case 0:
              t.DOCSPACE_BASE_URL = "http://localhost/"
              t.DOCSPACE_AUTHORIZATION = "xxx"
              break
            case 1:
              t.DOCSPACE_BASE_URL = "http://localhost/"
              t.DOCSPACE_API_KEY = "xxx"
              break
            case 2:
              t.DOCSPACE_BASE_URL = "http://localhost/"
              t.DOCSPACE_AUTH_TOKEN = "xxx"
              break
            case 3:
              t.DOCSPACE_BASE_URL = "http://localhost/"
              t.DOCSPACE_USERNAME = "xxx"
              t.DOCSPACE_PASSWORD = "xxx"
              break
            case 4:
              t.DOCSPACE_BASE_URL = "http://localhost/"
              t.DOCSPACE_USERNAME = "xxx"
              t.DOCSPACE_PASSWORD = "xxx"
              break
            case 5:
              t.DOCSPACE_OAUTH_BASE_URL = "http://localhost/"
              t.DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY = "xxx"
              t.DOCSPACE_OAUTH_STATE_TOKEN_SECRET_KEY = "xxx"
              t.DOCSPACE_SERVER_BASE_URL = "http://localhost/"
              break
            }
          }

          suits[7].tests.push(t)
        }
      }

      if (tr !== "stdio") {
        suits[8].tests.push(
          {
            DOCSPACE_TRANSPORT: tr,
            DOCSPACE_OAUTH_BASE_URL: "http://localhost/",
            DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY: "xxx",
            DOCSPACE_OAUTH_STATE_TOKEN_SECRET_KEY: "xxx",
          },
        )

        suits[9].tests.push(
          {
            DOCSPACE_TRANSPORT: tr,
            DOCSPACE_HOST: "",
          },
        )

        suits[10].tests.push(
          {
            DOCSPACE_TRANSPORT: tr,
            DOCSPACE_OAUTH_BASE_URL: "http://localhost/",
            DOCSPACE_OAUTH_STATE_TOKEN_SECRET_KEY: "xxx",
            DOCSPACE_SERVER_BASE_URL: "http://localhost/",
          },
        )

        suits[11].tests.push(
          {
            DOCSPACE_TRANSPORT: tr,
            DOCSPACE_OAUTH_BASE_URL: "http://localhost/",
            DOCSPACE_OAUTH_AUTH_TOKEN_SECRET_KEY: "xxx",
            DOCSPACE_SERVER_BASE_URL: "http://localhost/",
          },
        )
      }
    }

    for (const c of suits) {
      void test.suite(c.name, () => {
        for (const tt of c.tests) {
          let n = ""

          for (const [k, v] of Object.entries(tt)) {
            n += `${k}=${v} `
          }

          if (n.length !== 0) {
            n = n.slice(0, -1)
          }

          void test(n, async(t) => {
            if (tt.DOCSPACE_TRANSPORT && tt.DOCSPACE_TRANSPORT !== "stdio") {
              const x = await runBin(t, tt)
              assert.equal(x.code, 1)
              assert.ok(x.stderr.trimEnd().endsWith(`tcustom: ${c.text}"`), x.stderr)
              return
            }

            const so: SetupMcpOptions = {
              transport: "stdio",
              host: "",
              port: 0,
              env: tt,
            }

            const cl = await setupMcp(t, so)

            const req: types.CallToolRequest = {
              method: "tools/call",
              params: {
                name: "non_existed",
              },
            }

            const a = await r.safeAsync(cl.request.bind(cl), req, types.CallToolResultSchema)
            assert.ok(a.err === undefined)

            const e: types.CallToolResult = {
              content: [
                {
                  type: "text",
                  text: `\tcustom: ${c.text}`,
                },
              ],
              isError: true,
            }

            assert.deepEqual(a.v, e)
          })
        }
      })
    }
  })
})
