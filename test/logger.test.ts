/**
 * @module test
 */

import assert from "node:assert/strict"
import test from "node:test"
import express from "express"
import * as utilExpress from "../lib/util/express.ts"
import {setupHttp} from "./util.ts"

void test("logger hides secrets in the logged url", async(t) => {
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

  const ta: [string, string][] = [
    ["/messages?a=1&sessionId=xxx&b=2", "/messages?a=1&sessionId=***&b=2"],
    ["/oauth/callback?code=xxx&state=yyy", "/oauth/callback?code=***&state=***"],
    ["/oauth/callback?state=yyy&error=access_denied", "/oauth/callback?state=***&error=access_denied"],
    ["/oauth/authorize?state=yyy&code_challenge=zzz", "/oauth/authorize?state=***&code_challenge=zzz"],
  ]

  for (const [u] of ta) {
    const res = await fetch(`http://[${ha.address}]:${ha.port}${u}`)
    await res.text()
  }

  assert.deepEqual(new Set(urls), new Set(ta.map(([, u]) => u)))
})
