/**
 * @module
 * @mergeModuleWith oauth
 */

import * as r from "../util/result.ts"

const resourcePaths = ["/", "/mcp", "/sse"]

export function resourceIdentifier(baseUrl: string): r.Result<string, Error> {
  const u = r.safeNew(URL, "/", baseUrl)
  if (u.err) {
    return r.error(new Error("Creating resource URL", {cause: u.err}))
  }
  return r.ok(u.v.origin)
}

/**
 * {@link https://www.rfc-editor.org/rfc/rfc8707#section-2 | RFC 8707 Reference}
 */
export function checkResource(identifier: string, resource: string): r.Result<void, Error> {
  const u = r.safeNew(URL, resource)
  if (u.err) {
    return r.error(new Error("Parsing resource", {cause: u.err}))
  }

  // The hash property is also empty for a URL that ends with a bare "#".
  if (resource.includes("#")) {
    return r.error(new Error("Resource contains fragment"))
  }

  // Express matches the paths of the endpoints case-insensitively.
  let p = u.v.pathname.toLowerCase()
  if (p !== "/" && p.endsWith("/")) {
    p = p.slice(0, -1)
  }

  // The query is ignored because clients may pass the server settings in it.
  if (u.v.origin !== identifier || !resourcePaths.includes(p)) {
    return r.error(new Error("Resource is not served by this server"))
  }

  return r.ok()
}

/**
 * {@link https://www.rfc-editor.org/rfc/rfc6749#section-3.1.2 | RFC 6749 Reference}
 * {@link https://www.rfc-editor.org/rfc/rfc8252#section-7 | RFC 8252 Reference}
 */
export function checkRedirectUri(uri: string): r.Result<void, Error> {
  const u = r.safeNew(URL, uri)
  if (u.err) {
    return r.error(new Error("Parsing redirect URI", {cause: u.err}))
  }

  // The hash property is also empty for a URL that ends with a bare "#".
  if (uri.includes("#")) {
    return r.error(new Error("Redirect URI contains fragment"))
  }

  switch (u.v.protocol) {
  case "javascript:":
  case "data:":
  case "vbscript:":
  case "file:":
  case "blob:":
  case "ftp:":
  case "ws:":
  case "wss:":
    return r.error(new Error("Redirect URI scheme is not allowed"))

  case "http:":
    if (!isLoopback(u.v.hostname)) {
      return r.error(new Error("Redirect URI must use HTTPS unless it is a loopback address"))
    }
    break
  }

  return r.ok()
}

export function isLoopback(h: string): boolean {
  return h === "localhost" || h === "[::1]" || /^127\.\d+\.\d+\.\d+$/.test(h)
}
