// CISA Known Exploited Vulnerabilities: parse, enrich findings, match router models. Pure.
import type { Finding, KevMatch, RouterIdentity } from '@shared/types'

export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

export interface KevCatalog {
  version: string | null
  released: string | null
  entries: Record<string, KevMatch>
}

const CVE_RE = /^CVE-\d{4}-\d{4,7}$/

function str(v: unknown, max = 300): string {
  return typeof v === 'string' ? v.slice(0, max) : ''
}

/** Parse the CISA JSON feed. Throws on a document that is not the catalog. */
export function parseKev(json: unknown): KevCatalog {
  if (typeof json !== 'object' || json === null || !Array.isArray((json as { vulnerabilities?: unknown }).vulnerabilities)) {
    throw new Error('not a KEV catalog (no "vulnerabilities" array)')
  }
  const doc = json as { catalogVersion?: unknown; dateReleased?: unknown; vulnerabilities: unknown[] }
  const entries: Record<string, KevMatch> = {}
  for (const raw of doc.vulnerabilities) {
    if (typeof raw !== 'object' || raw === null) continue
    const v = raw as Record<string, unknown>
    const cve = str(v.cveID, 20).toUpperCase()
    if (!CVE_RE.test(cve)) continue
    entries[cve] = {
      cve,
      name: str(v.vulnerabilityName, 200),
      vendorProject: str(v.vendorProject, 80),
      product: str(v.product, 120),
      dateAdded: str(v.dateAdded, 10),
      dueDate: str(v.dueDate, 10),
      ransomware: str(v.knownRansomwareCampaignUse, 20).toLowerCase() === 'known',
      requiredAction: str(v.requiredAction, 400)
    }
  }
  if (Object.keys(entries).length === 0) throw new Error('KEV catalog contained no entries')
  return { version: str(doc.catalogVersion, 40) || null, released: str(doc.dateReleased, 40) || null, entries }
}

/** Attach KEV data to CVE findings. Findings without a match get `exploited: null`. */
export function enrichFindings(findings: Finding[], kev: KevCatalog | null): Finding[] {
  if (!kev) return findings
  return findings.map((f) => (f.category === 'cve' ? { ...f, exploited: kev.entries[f.id.toUpperCase()] ?? null } : f))
}

const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '')

/** Product words that say nothing about the model ("Multiple Routers", "Firmware"). */
const GENERIC = /^(multiple|various|routers?|firmware|devices?|products?|modems?|gateways?|access points?|wireless|wifi|nas|cameras?|series|and|\s)+$/i

/**
 * Router advisories: KEV entries whose vendor matches the router's manufacturer AND whose product
 * names a model token found in the router's model name or number. Conservative on purpose: a
 * vendor-only match would list every CVE for e.g. "Cisco".
 */
export function matchRouterAdvisories(router: RouterIdentity | null, kev: KevCatalog | null): KevMatch[] {
  if (!router || !kev || !router.manufacturer) return []
  const vendor = norm(router.manufacturer)
  const model = norm(`${router.modelName ?? ''} ${router.modelNumber ?? ''} ${router.friendlyName ?? ''}`)
  if (vendor.length < 3 || model.length < 3) return []
  const out: KevMatch[] = []
  for (const e of Object.values(kev.entries)) {
    const v = norm(e.vendorProject)
    if (v.length < 3 || !(vendor.includes(v) || v.includes(vendor))) continue
    // Model tokens: alphanumeric runs with a digit, e.g. "DIR-859", "AX21", "RV320".
    const tokens = e.product
      .split(/[\s,/()]+/)
      .filter((t) => !GENERIC.test(t))
      .map(norm)
      .filter((t) => t.length >= 3 && /\d/.test(t))
    if (tokens.some((t) => model.includes(t))) out.push(e)
  }
  return out.sort((a, b) => b.dateAdded.localeCompare(a.dateAdded)).slice(0, 25)
}
