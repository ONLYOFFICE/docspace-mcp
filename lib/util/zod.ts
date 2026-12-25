/**
 * @module util/zod
 */

import * as z from "zod"
import * as result from "./result.ts"

export function wrapUnion<
  A extends readonly [z.ZodLiteral<string>, z.ZodLiteral<string>, ...z.ZodLiteral<string>[]],
>(v: z.ZodUnion<A>, f: string): z.ZodUnion<A> {
  const a: z.core.SomeType[] = []

  for (const o of v.options) {
    if (o.values.size !== 0) {
      const [v] = o.values

      let c = z.literal(`${f}.${v}`)

      if (o.description) {
        c = c.describe(o.description)
      }

      a.push(c)
    }
  }

  return z.union(a as unknown as A)
}

export function unionToEnum<T extends string | number>(
  u: z.ZodUnion<readonly [z.ZodLiteral<T>, z.ZodLiteral<T>, ...z.ZodLiteral<T>[]]>,
  d: string,
): T extends string ?
  z.ZodPipe<z.ZodType<string, string>, z.ZodString> :
  T extends number ?
    z.ZodPipe<z.ZodType<number, number>, z.ZodNumber> :
    never {
  let t: z.ZodString | z.ZodNumber | undefined
  const r: Record<string, T> = {}
  let c = ""

  const errs: Error[] = []

  if (u.options.length === 0) {
    errs.push(new Error("Union has no options"))
  } else {
    for (const o of u.options) {
      if (o.values.size !== 1) {
        errs.push(new Error("Union option must have exactly one literal value"))
      } else {
        const [v] = o.values

        if (t) {
          if (typeof v !== t.type) {
            errs.push(new Error("Union options must have consistent types"))
          }
        } else {
          switch (typeof v) {
          case "string":
            t = z.string()
            break
          case "number":
            t = z.number()
            break
          default:
            errs.push(new Error("Union option type must be string or number"))
            break
          }
        }

        const k = `_${v}`

        if (k in r) {
          errs.push(new Error("Duplicate value in union options"))
        } else {
          r[k] = v

          if (o.description) {
            c += `${v} - ${o.description}\n`
          }
        }
      }
    }
  }

  if (errs.length !== 0) {
    throw new Error("Converting union to enum", {cause: errs})
  }

  if (!t) {
    throw new Error("Could not determine union type")
  }

  if (c !== "") {
    c = c.slice(0, -1)
  }

  if (d !== "" && c !== "") {
    c = `${d}\n\n${c}`
  } else if (d !== "") {
    c = d
  }

  let e: z.ZodType = z.enum(r)

  if (c !== "") {
    e = e.describe(c)
  }

  if (c !== "") {
    t = t.describe(c)
  }

  // The input JSON Schema lists the allowed values, while the output JSON
  // Schema does not, so that clients do not reject values added to the API
  // later.
  const p = e.pipe(t)

  // It is hard to write the return type without using any.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return p as any
}

export function envOptionalBoolean(): (v: string | undefined, c: z.RefinementCtx) => boolean | undefined | never {
  return (v, c) => {
    if (v === undefined) {
      return
    }
    return envBoolean()(v, c)
  }
}

export function envBoolean(): (v: string, c: z.RefinementCtx) => boolean | never {
  return (v, c) => {
    const t = v.trim().toLowerCase()
    if (!t) {
      return false
    }

    if (t === "yes" || t === "y" || t === "true" || t === "1") {
      return true
    }

    if (t === "no" || t === "n" || t === "false" || t === "0") {
      return false
    }

    c.addIssue({
      code: "custom",
      message: `Expected one of: yes, y, true, 1, no, n, false, 0, but got ${v}`,
      fatal: true,
    })

    return z.NEVER
  }
}

export function envNumber(): (v: string, c: z.RefinementCtx) => number | never {
  return (v, c) => {
    const t = v.trim()
    if (!t) {
      return 0
    }

    const n = Number.parseInt(t, 10)
    if (Number.isNaN(n)) {
      c.addIssue({
        code: "custom",
        message: `Expected a number, but got ${v}`,
        fatal: true,
      })
      return z.NEVER
    }

    return n
  }
}

export function envUrl(): (v: string, c: z.RefinementCtx) => string | never {
  return (v, c) => {
    const t = v.trim()
    if (!t) {
      return ""
    }

    const r = result.safeNew(URL, t)
    if (r.err) {
      c.addIssue({
        code: "custom",
        message: `Expected a valid URL, but got ${v}`,
        fatal: true,
      })
      return z.NEVER
    }

    return r.v.toString()
  }
}

export function envOptionalBaseUrl(): (v: string | undefined, c: z.RefinementCtx) => string | undefined | never {
  return (v, c) => {
    if (v === undefined) {
      return
    }
    return envBaseUrl()(v, c)
  }
}

export function envBaseUrl(): (v: string, c: z.RefinementCtx) => string | never {
  return (v, c) => {
    const t = v.trim()
    if (!t) {
      return ""
    }

    const r = result.safeNew(URL, t)
    if (r.err) {
      c.addIssue({
        code: "custom",
        message: `Expected a valid URL, but got ${v}`,
        fatal: true,
      })
      return z.NEVER
    }

    if (r.v.protocol !== "http:" && r.v.protocol !== "https:") {
      c.addIssue({
        code: "custom",
        message: `Expected a URL with HTTP or HTTPS scheme, but got ${v}`,
      })
    }

    if (r.v.search) {
      c.addIssue({
        code: "custom",
        message: `Expected a URL without search parameters, but got ${v}`,
      })
    }

    if (r.v.hash) {
      c.addIssue({
        code: "custom",
        message: `Expected a URL without hash, but got ${v}`,
      })
    }

    if (!r.v.pathname.endsWith("/")) {
      r.v.pathname += "/"
    }

    return r.v.toString()
  }
}

export function envHostnameList(): (v: string, c: z.RefinementCtx) => string[] | never {
  return (v, c) => {
    const a: string[] = []

    for (const e of v.split(",")) {
      const t = e.trim()
      if (!t) {
        continue
      }

      let u = result.safeNew(URL, t)
      if (!u.err) {
        c.addIssue({
          code: "custom",
          message: `Expected a hostname, but got a URL: ${e}`,
        })
        continue
      }

      u = result.safeNew(URL, `http://${t}`)
      if (u.err) {
        c.addIssue({
          code: "custom",
          message: `Expected a valid hostname, but got ${e}`,
        })
        continue
      }

      if (u.v.port) {
        c.addIssue({
          code: "custom",
          message: `Expected a hostname without port, but got ${e}`,
        })
        continue
      }

      if (u.v.pathname !== "/") {
        c.addIssue({
          code: "custom",
          message: `Expected a hostname without path, but got ${e}`,
        })
        continue
      }

      if (u.v.search) {
        c.addIssue({
          code: "custom",
          message: `Expected a hostname without search parameters, but got ${e}`,
        })
        continue
      }

      if (u.v.hash) {
        c.addIssue({
          code: "custom",
          message: `Expected a hostname without hash, but got ${e}`,
        })
        continue
      }

      if (!a.includes(u.v.hostname)) {
        a.push(u.v.hostname)
      }
    }

    return a
  }
}

export function envOriginHostnameList(): (v: string, c: z.RefinementCtx) => string[] | never {
  const hl = envHostnameList()

  return (v, c) => {
    const a: string[] = []
    const h: string[] = []

    for (const e of v.split(",")) {
      const t = e.trim()
      if (!t) {
        continue
      }

      const m = /^([a-z][a-z0-9+.-]*):\/\/\*$/.exec(t)
      if (!m) {
        h.push(t)
        continue
      }

      if (m[1] === "http" || m[1] === "https") {
        c.addIssue({
          code: "custom",
          message: `Expected a hostname or a wildcard for a scheme other than http and https, but got ${e}`,
        })
        continue
      }

      if (!a.includes(t)) {
        a.push(t)
      }
    }

    for (const e of hl(h.join(","), c)) {
      if (!a.includes(e)) {
        a.push(e)
      }
    }

    return a
  }
}

export function envUrlList(): (v: string, c: z.RefinementCtx) => string[] | never {
  return (v, c) => {
    const a: string[] = []

    for (const u of v.split(",")) {
      const t = u.trim()
      if (!t) {
        continue
      }

      const r = result.safeNew(URL, t)
      if (r.err) {
        c.addIssue({
          code: "custom",
          message: `Expected a valid URL, but got ${u}`,
        })
        continue
      }

      const s = r.v.toString()
      if (!a.includes(s)) {
        a.push(s)
      }
    }

    return a
  }
}

export function envUnion<T extends string>(a: T[]): (v: string, c: z.RefinementCtx) => T | never {
  return (v, c) => {
    for (const e of a) {
      if (e === v) {
        return e
      }
    }

    c.addIssue({
      code: "custom",
      message: `Expected one of: ${a.join(", ")}, but got ${v}`,
      fatal: true,
    })

    return z.NEVER
  }
}

export function envOptionalOptions(a: string[]): (v: string | undefined, c: z.RefinementCtx) => string[] | undefined | never {
  return (v, c) => {
    if (v === undefined) {
      return
    }
    return envOptions(a)(v, c)
  }
}

export function envOptions(a: string[]): (v: string, c: z.RefinementCtx) => string[] | never {
  return (v, c) => {
    const e: string[] = []
    const f: string[] = []
    const g: string[] = []

    for (const u of v.split(",")) {
      const t = u.trim().toLowerCase()
      if (!t) {
        continue
      }

      let h = false
      for (const n of a) {
        if (n === t) {
          h = true
          break
        }
      }

      if (!h && !f.includes(t)) {
        f.push(t)
        g.push(u)
      }
      if (h && !e.includes(t)) {
        e.push(t)
      }
    }

    if (g.length !== 0) {
      for (const u of g) {
        c.addIssue({
          code: "custom",
          message: `Unknown value: ${u}`,
        })
      }
      return z.NEVER
    }

    return e
  }
}

export function envList(): (v: string, c: z.RefinementCtx) => string[] {
  return (v) => {
    const a: string[] = []

    for (const u of v.split(",")) {
      const t = u.trim()
      if (!t) {
        continue
      }

      if (!a.includes(t)) {
        a.push(t)
      }
    }

    return a
  }
}
