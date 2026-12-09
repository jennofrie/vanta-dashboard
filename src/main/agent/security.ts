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
