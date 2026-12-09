import type { Finding, FindingCategory, OpenPort, Severity } from '@shared/types'
import { SEVERITIES, SEVERITY_RANK } from '@shared/types'
import { PORT_RISKS } from './ports'
import { BACKPORT_CAVEAT, cvssSeverity, isEolPhp, matchCves } from './cveRules'
import type { ProbeFlags } from './probes'

export interface FindingTarget {
  mac: string
  ip: string
  /** Display name of the host. */
  system: string
}

const DAY = 86_400_000

interface Draft {
  id: string
  category: FindingCategory
  title: string
  severity: Severity
  score: number
  patch: string
  port: number | null
  description: string
  remediation: string
  evidence: string
  references?: string[]
}

/** Exposure ids made redundant by a more specific probe-confirmed finding on the same port. */
const SUPERSEDES: Record<string, number> = {
  'VANTA-DOCKER-API': 2375,
  'VANTA-REDIS-NOAUTH': 6379,
  'VANTA-ES-NOAUTH': 9200,
  'VANTA-MQTT-ANON': 1883,
  'VANTA-FTP-ANON': 21
}

function portLabel(p: OpenPort): string {
  const what = [p.product, p.version].filter(Boolean).join(' ') || p.service || 'service'
  return `${p.port}/tcp ${what}`
}

/** Derive all findings for one scanned host. Pure: same input → same output. */
export function buildFindings(
  target: FindingTarget,
  ports: OpenPort[],
  flags: Map<number, ProbeFlags>,
  now: number
): Finding[] {
  const drafts: Draft[] = []

  for (const p of ports) {
    const f = flags.get(p.port) ?? {}

    // --- exposures
    const risk = PORT_RISKS[p.port]
    if (risk) {
      drafts.push({
        id: `EXPOSURE-${p.port}`, category: 'exposure', title: risk.title, severity: risk.severity, score: risk.score,
        patch: 'Harden', port: p.port, description: risk.description, remediation: risk.remediation,
        evidence: `TCP ${p.port} accepted a connection${p.banner ? ` — banner: ${p.banner}` : ''}`
      })
    }

    // --- probe-confirmed misconfigurations
    if (f.dockerVersion) {
      drafts.push({
        id: 'VANTA-DOCKER-API', category: 'misconfig', title: 'Unauthenticated Docker Engine API', severity: 'Critical', score: 10,
        patch: 'Config', port: p.port,
        description: 'The Docker API answered without authentication. Anyone on the LAN can start a privileged container and take full control of the host.',
        remediation: 'Stop exposing dockerd on TCP (remove -H tcp://0.0.0.0:2375) or require TLS client certificates on 2376.',
        evidence: `GET /version → Docker ${f.dockerVersion}`,
        references: ['https://docs.docker.com/engine/security/protect-access/']
      })
    }
    if (f.redis === 'open') {
      drafts.push({
        id: 'VANTA-REDIS-NOAUTH', category: 'misconfig', title: 'Redis accepts commands without authentication', severity: 'Critical', score: 9.8,
        patch: 'Config', port: p.port,
        description: 'Redis replied to PING without credentials. Unauthenticated Redis can be abused to write files (SSH keys, cron jobs) and execute code.',
        remediation: 'Bind Redis to 127.0.0.1, enable protected-mode, and set a password or ACL users.',
        evidence: 'PING → +PONG',
        references: ['https://redis.io/docs/latest/operate/oss_and_stack/management/security/']
      })
    }
    if (f.elasticVersion) {
      drafts.push({
        id: 'VANTA-ES-NOAUTH', category: 'misconfig', title: 'Elasticsearch readable without authentication', severity: 'High', score: 7.5,
        patch: 'Config', port: p.port,
        description: 'The cluster root endpoint answered without credentials; indices can likely be read, modified or deleted by any LAN host.',
        remediation: 'Enable Elasticsearch security (xpack.security.enabled: true) and bind to localhost or a trusted network.',
        evidence: `GET / → Elasticsearch ${f.elasticVersion}`
      })
    }
    if (f.mqtt === 'anonymous') {
      drafts.push({
        id: 'VANTA-MQTT-ANON', category: 'misconfig', title: 'MQTT broker allows anonymous clients', severity: 'High', score: 7.3,
        patch: 'Config', port: p.port,
        description: 'The broker accepted a CONNECT without credentials. Any LAN device can read sensor data and publish commands to IoT devices.',
        remediation: 'Set allow_anonymous false and configure a password file / ACLs; prefer TLS on 8883.',
        evidence: 'CONNECT (no credentials) → CONNACK 0 (accepted)'
      })
    }
    if (f.ftpAnonymous) {
      drafts.push({
        id: 'VANTA-FTP-ANON', category: 'misconfig', title: 'Anonymous FTP login allowed', severity: 'Medium', score: 5.3,
        patch: 'Config', port: p.port,
        description: 'The FTP server accepted the "anonymous" account. Files on the share are readable (and possibly writable) by anyone on the LAN.',
        remediation: 'Disable anonymous access unless intentionally publishing files; prefer SFTP.',
        evidence: 'USER anonymous → 230 Login successful'
      })
    }
    if (f.memcachedVersion && !risk) {
      // memcached on a non-standard port
      drafts.push({
        id: `EXPOSURE-${p.port}`, category: 'exposure', title: 'Memcached exposed', severity: 'Medium', score: 5,
        patch: 'Harden', port: p.port, description: PORT_RISKS[11211]!.description, remediation: PORT_RISKS[11211]!.remediation,
        evidence: `version → ${f.memcachedVersion}`
      })
    }

    // --- known-vulnerable versions
    const products = [{ product: p.product, version: p.version }, ...(f.components ?? [])]
    for (const pv of products) {
      for (const rule of matchCves(pv.product, pv.version)) {
        drafts.push({
          id: rule.id, category: 'cve', title: rule.title, severity: cvssSeverity(rule.cvss), score: rule.cvss,
          patch: 'Available', port: p.port, description: `${rule.description}\n\n${BACKPORT_CAVEAT}`, remediation: rule.remediation,
          evidence: `${portLabel(p)} reports ${pv.product} ${pv.version}`,
          references: [`https://nvd.nist.gov/vuln/detail/${rule.id}`]
        })
      }
      if (pv.product && /^php$/i.test(pv.product) && isEolPhp(pv.version)) {
        drafts.push({
          id: 'VANTA-PHP-EOL', category: 'misconfig', title: `End-of-life PHP ${pv.version}`, severity: 'Medium', score: 5.0,
          patch: 'Available', port: p.port,
          description: 'This PHP branch no longer receives security fixes, and the version is disclosed in the X-Powered-By header.',
          remediation: 'Upgrade to a supported PHP branch and set expose_php = Off.',
          evidence: `${portLabel(p)} advertises PHP/${pv.version}`,
          references: ['https://www.php.net/supported-versions.php']
        })
      }
    }

    // --- TLS hygiene
    const t = p.tls
    if (t) {
      if (t.validTo !== null && t.validTo < now) {
        drafts.push({
          id: 'VANTA-TLS-EXPIRED', category: 'tls', title: 'TLS certificate expired', severity: 'Medium', score: 5.3, patch: 'Renew', port: p.port,
          description: 'Clients will show warnings, which trains users to click through real man-in-the-middle warnings.',
          remediation: 'Renew or replace the certificate.',
          evidence: `${t.subject ?? 'certificate'} expired ${new Date(t.validTo).toISOString().slice(0, 10)}`
        })
      } else if (t.validTo !== null && t.validTo - now < 14 * DAY) {
        drafts.push({
          id: 'VANTA-TLS-EXPIRING', category: 'tls', title: 'TLS certificate expires within 14 days', severity: 'Low', score: 2.0, patch: 'Renew', port: p.port,
          description: 'The certificate is about to expire.',
          remediation: 'Renew the certificate before it lapses.',
          evidence: `${t.subject ?? 'certificate'} valid until ${new Date(t.validTo).toISOString().slice(0, 10)}`
        })
      }
      if (t.selfSigned) {
        drafts.push({
          id: 'VANTA-TLS-SELFSIGNED', category: 'tls', title: 'Self-signed TLS certificate', severity: 'Low', score: 2.6, patch: 'Config', port: p.port,
          description: 'Common on LAN appliances. Connections are encrypted but the server identity cannot be verified, so a LAN attacker could impersonate it.',
          remediation: 'Install a certificate from a trusted (or your own internal) CA, or pin this certificate in clients.',
          evidence: `subject=${t.subject ?? '?'} issuer=${t.issuer ?? '?'}`
        })
      }
      if (t.legacyAccepted) {
        drafts.push({
          id: 'VANTA-TLS-LEGACY', category: 'tls', title: 'Deprecated TLS 1.0/1.1 accepted', severity: 'Medium', score: 4.3, patch: 'Config', port: p.port,
          description: 'TLS 1.0 and 1.1 are deprecated (RFC 8996) and vulnerable to downgrade and cipher attacks.',
          remediation: 'Configure the service to accept TLS 1.2 and 1.3 only.',
          evidence: 'Handshake with max version TLS 1.1 succeeded'
        })
      }
    }
  }

  // drop exposures superseded by confirmed misconfigs on the same port
  const confirmed = new Set(drafts.filter((d) => d.id in SUPERSEDES).map((d) => d.port))
  const filtered = drafts.filter((d) => !(d.category === 'exposure' && confirmed.has(d.port)))

  const byKey = new Map<string, Finding>()
  for (const d of filtered) {
    const key = `${target.mac}|${d.id}|${d.port ?? '-'}`
    if (byKey.has(key)) continue
    byKey.set(key, {
      key, id: d.id, category: d.category, title: d.title, severity: d.severity, score: d.score, system: target.system,
      patch: d.patch, mac: target.mac, ip: target.ip, port: d.port, description: d.description, remediation: d.remediation,
      evidence: d.evidence, references: d.references ?? [], firstSeen: now, lastSeen: now
    })
  }
  return sortFindings([...byKey.values()])
}

export function sortFindings(fs: Finding[]): Finding[] {
  return [...fs].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.score - a.score || a.key.localeCompare(b.key))
}

const PENALTY: Record<Severity, number> = { Critical: 40, High: 20, Medium: 8, Low: 2 }

/** 0–100 (100 = clean). Each finding subtracts by severity; floor at 0. */
export function hostSecurityScore(findings: Pick<Finding, 'severity'>[]): number {
  const p = findings.reduce((s, f) => s + PENALTY[f.severity], 0)
  return Math.max(0, 100 - p)
}

export function worstSeverity(findings: Pick<Finding, 'severity'>[]): Severity | null {
  for (const s of SEVERITIES) if (findings.some((f) => f.severity === s)) return s
  return null
}

export function countBySeverity(findings: Pick<Finding, 'severity'>[]): Record<Severity, number> {
  const c: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 }
  for (const f of findings) c[f.severity]++
  return c
}
