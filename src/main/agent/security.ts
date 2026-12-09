/**
 * IPC sender check: only the bundled renderer (file://…/renderer/index.html) or, in development,
 * the electron-vite dev-server origin may call the agent.
 */
export function isTrustedSender(url: string, devUrl: string | undefined): boolean {
  if (devUrl) {
    try {
      if (new URL(url).origin === new URL(devUrl).origin) return true
    } catch {
      return false
    }
  }
  return url.startsWith('file://') && /\/renderer\/index\.html(?:[?#].*)?$/.test(url)
}

/** Hosts whose pages the app links to (finding references). Anything else is never opened. */
export const EXTERNAL_LINK_HOSTS: ReadonlySet<string> = new Set(['nvd.nist.gov', 'docs.docker.com', 'redis.io', 'www.php.net'])

/** True only for https links to a known documentation host (no credentials, default port). */
export function isAllowedExternalUrl(url: string): boolean {
  try {
    const u = new URL(url)
    return u.protocol === 'https:' && !u.username && !u.password && u.port === '' && EXTERNAL_LINK_HOSTS.has(u.hostname)
  } catch {
    return false
  }
}

/** Dev only: in-app navigation is allowed solely within the dev server's exact origin. */
export function isDevServerUrl(url: string, devUrl: string | undefined): boolean {
  if (!devUrl) return false
  try {
    return new URL(url).origin === new URL(devUrl).origin
  } catch {
    return false
  }
}
