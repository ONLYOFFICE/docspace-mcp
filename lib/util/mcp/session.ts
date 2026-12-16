/**
 * @module
 * @mergeModuleWith util/mcp
 */

import crypto from "node:crypto"

/**
 * Identifies a session in logs and errors without disclosing its ID.
 */
export function maskSessionId(id: string): string {
  return crypto.createHash("sha256").update(id).digest("hex").slice(0, 12)
}
