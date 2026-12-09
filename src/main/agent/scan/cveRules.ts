// Curated, offline CVE rules for software commonly found on home/small-office LANs.
// Version-based detection cannot see distribution backports, so every match carries that caveat.
import type { Severity } from '@shared/types'
import { inRange, compareVersions, type VersionRange } from '../util/version'

export interface CveRule {
  id: string
  product: RegExp
  ranges: VersionRange[]
  cvss: number
  title: string
  description: string
  remediation: string
}

export const BACKPORT_CAVEAT =
  'Detected from the advertised version string. Linux distributions often backport security fixes without changing the upstream version — verify against your vendor\'s advisory before acting.'

export const CVE_RULES: CveRule[] = [
  {
    id: 'CVE-2024-6387', product: /^openssh$/i, ranges: [{ gte: '8.5p1', lt: '9.8p1' }], cvss: 8.1,
    title: 'OpenSSH "regreSSHion" unauthenticated RCE',
    description: 'A signal-handler race in sshd allows unauthenticated remote code execution as root on glibc-based Linux systems.',
    remediation: 'Upgrade OpenSSH to 9.8p1 or later (or your distribution\'s patched package). As a stop-gap set LoginGraceTime 0.'
  },
  {
    id: 'CVE-2023-48795', product: /^openssh$/i, ranges: [{ lt: '9.6' }], cvss: 5.9,
    title: 'SSH "Terrapin" prefix truncation',
    description: 'A man-in-the-middle can drop handshake messages to downgrade connection security when ChaCha20-Poly1305 or CBC-EtM ciphers are used.',
    remediation: 'Upgrade OpenSSH to 9.6 or later, or disable chacha20-poly1305@openssh.com and *-etm@openssh.com MACs.'
  },
  {
    id: 'CVE-2018-15473', product: /^openssh$/i, ranges: [{ lt: '7.8' }], cvss: 5.3,
    title: 'OpenSSH username enumeration',
    description: 'Response timing differences let an attacker determine which usernames exist on the system.',
    remediation: 'Upgrade OpenSSH to 7.8 or later.'
  },
  {
    id: 'CVE-2016-7406', product: /^dropbear/i, ranges: [{ lt: '2016.74' }], cvss: 9.8,
    title: 'Dropbear SSH format-string RCE',
    description: 'A format-string flaw in Dropbear before 2016.74 allows remote code execution via crafted usernames or host arguments.',
    remediation: 'Update the device firmware so it ships Dropbear 2016.74 or later.'
  },
  {
    id: 'CVE-2011-2523', product: /^vsftpd$/i, ranges: [{ eq: '2.3.4' }], cvss: 9.8,
    title: 'vsftpd 2.3.4 backdoor',
    description: 'This vsftpd release was distributed with a backdoor that opens a root shell on port 6200.',
    remediation: 'Replace vsftpd immediately with a current release from a trusted source.'
  },
  {
    id: 'CVE-2015-3306', product: /^proftpd$/i, ranges: [{ gte: '1.3.5', lt: '1.3.5a' }], cvss: 9.8,
    title: 'ProFTPD mod_copy arbitrary file copy',
    description: 'mod_copy allows unauthenticated SITE CPFR/CPTO commands to copy arbitrary files, leading to code execution.',
    remediation: 'Upgrade ProFTPD to 1.3.5a or later, or disable mod_copy.'
  },
  {
    id: 'CVE-2021-41773', product: /^apache httpd$/i, ranges: [{ eq: '2.4.49' }], cvss: 7.5,
    title: 'Apache HTTP Server path traversal',
    description: 'A path-normalisation flaw allows reading files outside the document root and, with mod_cgi, remote code execution.',
    remediation: 'Upgrade Apache httpd to 2.4.51 or later.'
  },
  {
    id: 'CVE-2021-42013', product: /^apache httpd$/i, ranges: [{ eq: '2.4.49' }, { eq: '2.4.50' }], cvss: 9.8,
    title: 'Apache HTTP Server path traversal / RCE (incomplete fix)',
    description: 'The fix for CVE-2021-41773 was incomplete; double-encoded paths still allow traversal and RCE with mod_cgi.',
    remediation: 'Upgrade Apache httpd to 2.4.51 or later.'
  },
  {
    id: 'CVE-2021-23017', product: /^nginx$/i, ranges: [{ gte: '0.6.18', lt: '1.20.1' }], cvss: 7.7,
    title: 'nginx resolver off-by-one',
    description: 'A 1-byte memory overwrite in the DNS resolver may allow a spoofed DNS response to crash or compromise the worker.',
    remediation: 'Upgrade nginx to 1.20.1 / 1.21.0 or later.'
  },
  {
    id: 'CVE-2019-10149', product: /^exim/i, ranges: [{ gte: '4.87', lt: '4.92' }], cvss: 9.8,
    title: 'Exim "Return of the WIZard" RCE',
    description: 'Improper validation of recipient addresses allows remote command execution as root.',
    remediation: 'Upgrade Exim to 4.92 or later.'
  },
  {
    id: 'CVE-2017-7494', product: /^samba/i, ranges: [{ gte: '3.5.0', lt: '4.4.14' }, { gte: '4.5.0', lt: '4.5.10' }, { gte: '4.6.0', lt: '4.6.4' }], cvss: 9.8,
    title: 'Samba "SambaCry" remote code execution',
    description: 'A writable share lets an attacker upload and load a shared library, executing code on the server (common on older NAS firmware).',
    remediation: 'Upgrade Samba, or set "nt pipe support = no" in smb.conf.'
  },
  {
    id: 'CVE-2017-7269', product: /^microsoft iis/i, ranges: [{ eq: '6.0' }], cvss: 9.8,
    title: 'IIS 6.0 WebDAV buffer overflow',
    description: 'A buffer overflow in the WebDAV ScStoragePathFromUrl function allows remote code execution; IIS 6.0 is end-of-life.',
    remediation: 'Retire Windows Server 2003 / IIS 6.0.'
  },
  {
    id: 'CVE-2014-0160', product: /^openssl$/i, ranges: [{ gte: '1.0.1', lt: '1.0.1g' }], cvss: 7.5,
    title: 'OpenSSL "Heartbleed" memory disclosure',
    description: 'The TLS heartbeat extension leaks up to 64 KB of server memory per request, including private keys and credentials.',
    remediation: 'Upgrade OpenSSL to 1.0.1g or later and rotate keys and certificates.'
  }
]

export function cvssSeverity(score: number): Severity {
  if (score >= 9) return 'Critical'
  if (score >= 7) return 'High'
  if (score >= 4) return 'Medium'
  return 'Low'
}

/** A version string precise enough for range matching ("8.9p1", "2.4.49"); rejects "3.X - 4.X" and empties. */
export function isPreciseVersion(v: string | null | undefined): v is string {
  return !!v && /^\d+(\.\d+)+[a-z0-9.]*$/i.test(v) && !/\.x\b/i.test(v)
}

export function matchCves(product: string | null, version: string | null): CveRule[] {
  if (!product || !isPreciseVersion(version)) return []
  return CVE_RULES.filter((r) => r.product.test(product.trim()) && r.ranges.some((rg) => inRange(version, rg)))
}

/** PHP branches without upstream security support as of 2026-12 (8.1 reached EOL 2025-12-31). */
export function isEolPhp(version: string | null): boolean {
  return isPreciseVersion(version) && compareVersions(version, '8.2') < 0
}
