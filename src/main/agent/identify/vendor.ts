import { createRequire } from 'node:module'

const requireCjs = createRequire(import.meta.url)
let db: Record<string, string> | null = null

function load(): Record<string, string> {
  if (!db) {
    try {
      db = requireCjs('oui-data') as Record<string, string>
    } catch {
      db = {}
    }
  }
  return db
}

export type OuiTable = Record<string, string>

/**
 * Longest-prefix IEEE registry lookup: MA-S (36-bit, 9 hex) → MA-M (28-bit, 7 hex) →
 * MA-L (24-bit, 6 hex). Returns the organization name (first line of the record). Pure
 * given the table.
 */
export function lookupVendorIn(table: OuiTable, mac: string): string | null {
  const hex = mac.replace(/[^0-9a-f]/gi, '').toUpperCase()
  if (hex.length < 6) return null
  const rec = table[hex.slice(0, 9)] ?? table[hex.slice(0, 7)] ?? table[hex.slice(0, 6)]
  if (!rec) return null
  const name = rec.split('\n')[0]!.trim()
  return name.length > 0 ? tidyVendor(name) : null
}

/** "SAMSUNG ELECTRO-MECHANICS(THAILAND)" → "Samsung Electro-Mechanics (Thailand)"; strips corp suffixes. */
export function tidyVendor(name: string): string {
  let n = name.replace(/\s*\(([^)]*)\)/g, ' ($1)').replace(/\s+/g, ' ').trim()
  const SUFFIX = /[\s,.]+(inc|corp|corporation|co|ltd|llc|limited|gmbh|ag|s\.?a|b\.?v|oy|ab|pte|plc|kg)\.?$/i
  for (let prev = ''; prev !== n; ) {
    prev = n
    n = n.replace(SUFFIX, '').replace(/[,.\s]+$/, '').trim()
  }
  if (n === n.toUpperCase() && /[A-Z]{4,}/.test(n)) {
    n = n
      .toLowerCase()
      .replace(/\b([a-z])/g, (c) => c.toUpperCase())
      // short tokens are almost always acronyms: TP-Link, LG, HP
      .replace(/\b([A-Z][a-z])\b/g, (w) => w.toUpperCase())
  }
  return n
}

export function lookupVendor(mac: string): string | null {
  return lookupVendorIn(load(), mac)
}
