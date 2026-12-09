import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import tls from 'node:tls'
import { inspectTls } from './tls'

function haveOpenssl(): boolean {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' })
    return true
  } catch {
    return false
  }
}

describe.skipIf(!haveOpenssl())('inspectTls (loopback, self-signed)', () => {
  let dir: string
  let server: tls.Server
  let port: number
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), 'vanta-tls-'))
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem'),
      '-days', '5', '-subj', '/CN=vanta-test'], { stdio: 'ignore' })
    server = tls.createServer({ key: readFileSync(join(dir, 'k.pem')), cert: readFileSync(join(dir, 'c.pem')), minVersion: 'TLSv1.2' }, (s) => s.end())
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()))
    port = (server.address() as { port: number }).port
  })
  afterAll(() => {
    server?.close()
    rmSync(dir, { recursive: true, force: true })
  })

  it('reads subject, validity, self-signed and refuses legacy', async () => {
    const info = (await inspectTls('127.0.0.1', port, 2000))!
    expect(info.subject).toBe('vanta-test')
    expect(info.selfSigned).toBe(true)
    expect(info.legacyAccepted).toBe(false)
    expect(info.protocol).toMatch(/TLSv1\.[23]/)
    expect(info.validTo! - Date.now()).toBeLessThan(6 * 86_400_000)
  })

  it('returns null for a non-TLS port', async () => {
    expect(await inspectTls('127.0.0.1', 1, 500)).toBeNull()
  })
})
