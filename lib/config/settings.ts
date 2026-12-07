/**
 * @module
 * @mergeModuleWith config
 */

import type express from "express"
import * as z from "zod"
import * as r from "../util/result.ts"
import * as zod from "../util/zod.ts"
import * as spec from "./spec.ts"
import type {ResolveToolsOptions} from "./tools.ts"
import {availableTools, resolveTools} from "./tools.ts"

export type Settings = {
  dynamic: boolean
  toolsets: string[]
  tools: string[]
}

type SettingsQuery = z.infer<Exclude<SettingsParser["querySchema"], undefined>>

type SettingsHeader = z.infer<Exclude<SettingsParser["headerSchema"], undefined>>

export type SettingsParserConfig = {
  defaultDynamic: boolean
  defaultToolsets: string[]
  defaultTools: string[]
  queryEnabled: boolean
  headerPrefix: string
}

export class SettingsParser {
  private defaultDynamic: boolean
  private defaultToolsets: string[]
  private defaultTools: string[]

  requestHeaders: string[]

  private querySchema
  private headerSchema

  constructor(config: SettingsParserConfig) {
    this.defaultDynamic = config.defaultDynamic
    this.defaultToolsets = config.defaultToolsets
    this.defaultTools = config.defaultTools

    this.requestHeaders = []

    const toolsetChoices = ["all", ...config.defaultToolsets]

    if (config.queryEnabled) {
      this.querySchema = z.
        object({
          [spec.dynamic.query]: z.string().optional().transform(zod.envOptionalBoolean()),
          [spec.toolsets.query]: z.string().optional().transform(zod.envOptionalOptions(toolsetChoices)),
          [spec.enabledTools.query]: z.string().optional().transform(zod.envOptionalOptions(config.defaultTools)),
          [spec.disabledTools.query]: z.string().optional().transform(zod.envOptionalOptions(config.defaultTools)),
        }).
        transform((o) => ({
          dynamic: o[spec.dynamic.query] as boolean | undefined,
          toolsets: o[spec.toolsets.query] as string[] | undefined,
          enabledTools: o[spec.enabledTools.query] as string[] | undefined,
          disabledTools: o[spec.disabledTools.query] as string[] | undefined,
        }))
    }

    if (config.headerPrefix) {
      const dynamic = `${config.headerPrefix}${spec.dynamic.header}`.toLowerCase()
      const toolsets = `${config.headerPrefix}${spec.toolsets.header}`.toLowerCase()
      const enabledTools = `${config.headerPrefix}${spec.enabledTools.header}`.toLowerCase()
      const disabledTools = `${config.headerPrefix}${spec.disabledTools.header}`.toLowerCase()

      this.requestHeaders.push(
        dynamic,
        toolsets,
        enabledTools,
        disabledTools,
      )

      this.headerSchema = z.
        object({
          [dynamic]: z.string().optional().transform(zod.envOptionalBoolean()),
          [toolsets]: z.string().optional().transform(zod.envOptionalOptions(toolsetChoices)),
          [enabledTools]: z.string().optional().transform(zod.envOptionalOptions(config.defaultTools)),
          [disabledTools]: z.string().optional().transform(zod.envOptionalOptions(config.defaultTools)),
        }).
        transform((o) => ({
          dynamic: o[dynamic] as boolean | undefined,
          toolsets: o[toolsets] as string[] | undefined,
          enabledTools: o[enabledTools] as string[] | undefined,
          disabledTools: o[disabledTools] as string[] | undefined,
        }))
    }
  }

  parse(req: express.Request): r.Result<Settings, Error> {
    let q: SettingsQuery | undefined

    if (this.querySchema) {
      const p = this.querySchema.safeParse(req.query)
      if (!p.success) {
        return r.error(new Error("Parsing query", {cause: p.error}))
      }
      q = p.data
    }

    let h: SettingsHeader | undefined

    if (this.headerSchema) {
      const p = this.headerSchema.safeParse(req.headers)
      if (!p.success) {
        return r.error(new Error("Parsing header", {cause: p.error}))
      }
      h = p.data
    }

    const errs: Error[] = []

    // todo: do not register errors if value in query and in header are equal

    if (q && q.dynamic !== undefined && h && h.dynamic !== undefined) {
      errs.push(new Error("Both query and header specify dynamic"))
    }

    if (q && q.toolsets !== undefined && h && h.toolsets !== undefined) {
      errs.push(new Error("Both query and header specify toolsets"))
    }

    if (q && q.enabledTools !== undefined && h && h.enabledTools !== undefined) {
      errs.push(new Error("Both query and header specify enabled tools"))
    }

    if (q && q.disabledTools !== undefined && h && h.disabledTools !== undefined) {
      errs.push(new Error("Both query and header specify disabled tools"))
    }

    if (errs.length !== 0) {
      return r.error(new AggregateError(errs, "Parsing settings"))
    }

    let dynamic: boolean | undefined

    if (q && q.dynamic !== undefined) {
      dynamic = q.dynamic
    } else if (h && h.dynamic !== undefined) {
      dynamic = h.dynamic
    } else {
      dynamic = this.defaultDynamic
    }

    const o: ResolveToolsOptions = {
      toolsets: [],
      enabledTools: [],
      disabledTools: [],
    }

    if (q && q.toolsets !== undefined) {
      o.toolsets = q.toolsets
    } else if (h && h.toolsets !== undefined) {
      o.toolsets = h.toolsets
    } else {
      o.toolsets = this.defaultToolsets
    }

    if (q && q.enabledTools !== undefined) {
      o.enabledTools = q.enabledTools
    } else if (h && h.enabledTools !== undefined) {
      o.enabledTools = h.enabledTools
    } else {
      o.enabledTools = []
    }

    if (q && q.disabledTools !== undefined) {
      o.disabledTools = q.disabledTools
    } else if (h && h.disabledTools !== undefined) {
      o.disabledTools = h.disabledTools
    } else {
      o.disabledTools = []
    }

    // A request toolset brings all its tools, including those that the global
    // configuration disabled.
    for (const n of availableTools) {
      if (!this.defaultTools.includes(n)) {
        o.disabledTools.push(n)
      }
    }

    const t = resolveTools(o)

    if (t.toolsets.length === 0) {
      errs.push(new Error("No toolsets left"))
    }

    if (t.tools.length === 0) {
      errs.push(new Error("No tools left"))
    }

    if (errs.length !== 0) {
      return r.error(new AggregateError(errs, "Validating settings"))
    }

    const s: Settings = {
      dynamic,
      toolsets: t.toolsets,
      tools: t.tools,
    }

    return r.ok(s)
  }
}
