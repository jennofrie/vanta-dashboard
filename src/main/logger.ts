import { appendFileSync, existsSync, mkdirSync, renameSync, statSync, unlinkSync } from 'node:fs'
import { join } from 'node:path'

export interface Logger {
  info(msg: string, extra?: unknown): void
  warn(msg: string, extra?: unknown): void
  error(msg: string, extra?: unknown): void
}

const MAX_BYTES = 1024 * 1024
const KEEP = 3

function fmt(extra: unknown): string {
  if (extra === undefined) return ''
  if (extra instanceof Error) return ` ${extra.name}: ${extra.message}${extra.stack ? `\n${extra.stack}` : ''}`
  try {
    return ` ${JSON.stringify(extra)}`
  } catch {
    return ` ${String(extra)}`
  }
}

/** Local, size-rotated log file (vanta.log, vanta.1.log … vanta.3.log). Never throws. */
export function createFileLogger(dir: string, mirror = true): Logger & { path: string } {
  const path = join(dir, 'vanta.log')
  try {
    mkdirSync(dir, { recursive: true })
  } catch {
    // fall through: writes will fail silently
  }
  const rotate = () => {
    try {
      if (!existsSync(path) || statSync(path).size < MAX_BYTES) return
      const oldest = join(dir, `vanta.${KEEP}.log`)
      if (existsSync(oldest)) unlinkSync(oldest)
      for (let i = KEEP - 1; i >= 1; i--) {
        const p = join(dir, `vanta.${i}.log`)
        if (existsSync(p)) renameSync(p, join(dir, `vanta.${i + 1}.log`))
      }
      renameSync(path, join(dir, 'vanta.1.log'))
    } catch {
      // ignore
    }
  }
  const write = (level: string, msg: string, extra?: unknown) => {
    const line = `${new Date().toISOString()} ${level.padEnd(5)} ${msg}${fmt(extra)}\n`
    if (mirror) (level === 'ERROR' ? console.error : level === 'WARN' ? console.warn : console.log)(line.trimEnd())
    try {
      rotate()
      appendFileSync(path, line)
    } catch {
      // ignore
    }
  }
  return {
    path,
    info: (m, e) => write('INFO', m, e),
    warn: (m, e) => write('WARN', m, e),
    error: (m, e) => write('ERROR', m, e)
  }
}

export const nullLogger: Logger = { info: () => {}, warn: () => {}, error: () => {} }
