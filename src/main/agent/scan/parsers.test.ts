import { describe, it, expect } from 'vitest'
import {
  parseSshBanner, parseFtpBanner, parseSmtpBanner, parseHttpResponse, parseServerHeader, parseMysqlHandshake,
  parseRedisPing, parseMemcachedVersion, parseMqttConnack, mqttConnectPacket, parseDockerVersion, parseElasticRoot,
  parseRtspServer, parseMailGreeting, decodeEntities
} from './banners'
import { parseNmapXml, nmapArgs } from './nmap'
import { matchCves, isPreciseVersion, cvssSeverity, isEolPhp } from './cveRules'
import { PROFILE_PORTS } from './ports'

describe('banner parsers', () => {
  it('ssh', () => {
    expect(parseSshBanner('SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n')).toMatchObject({ product: 'OpenSSH', version: '8.9p1' })
    expect(parseSshBanner('SSH-2.0-dropbear_2015.71\r\n')).toMatchObject({ product: 'Dropbear sshd', version: '2015.71' })
    expect(parseSshBanner('SSH-2.0-ROSSSH\r\n')).toMatchObject({ product: 'MikroTik RouterOS sshd', version: null })
    expect(parseSshBanner('HTTP/1.1 400')).toBeNull()
  })
  it('ftp / smtp / mail', () => {
    expect(parseFtpBanner('220 (vsFTPd 2.3.4)\r\n')).toEqual({ product: 'vsftpd', version: '2.3.4' })
    expect(parseFtpBanner('220 ProFTPD 1.3.5 Server (Debian)')).toEqual({ product: 'ProFTPD', version: '1.3.5' })
    expect(parseFtpBanner('530 nope')).toBeNull()
    expect(parseSmtpBanner('220 mx.local ESMTP Exim 4.89 Mon, 1 Jan')).toEqual({ product: 'Exim smtpd', version: '4.89' })
    expect(parseSmtpBanner('220 mail ESMTP Postfix (Ubuntu)')).toEqual({ product: 'Postfix smtpd', version: null })
    expect(parseMailGreeting('* OK [CAPABILITY IMAP4rev1] Dovecot ready.')).toEqual({ product: 'Dovecot', version: null })
  })
  it('http response + server header', () => {
    const raw = 'HTTP/1.1 401 Unauthorized\r\nServer: Apache/2.4.49 (Unix) OpenSSL/1.0.1f\r\nX-Powered-By: PHP/7.4.3\r\nWWW-Authenticate: Basic realm="x"\r\n\r\n<html><title>Router &amp; Admin</title>'
    const h = parseHttpResponse(raw)!
    expect(h).toMatchObject({ status: 401, server: 'Apache/2.4.49 (Unix) OpenSSL/1.0.1f', poweredBy: 'PHP/7.4.3', title: 'Router & Admin' })
    expect(parseServerHeader(h.server!)).toEqual([{ product: 'Apache httpd', version: '2.4.49' }, { product: 'OpenSSL', version: '1.0.1f' }])
    expect(parseServerHeader('nginx')).toEqual([{ product: 'nginx', version: null }])
    expect(parseServerHeader('Microsoft-IIS/6.0')).toEqual([{ product: 'Microsoft IIS httpd', version: '6.0' }])
    expect(parseHttpResponse('SSH-2.0-x')).toBeNull()
    expect(decodeEntities('&#x41;&#66;&lt;&bogus;')).toBe('AB<&bogus;')
  })
  it('mysql handshake', () => {
    const ver = Buffer.from('5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1\0', 'latin1')
    const pkt = Buffer.concat([Buffer.from([ver.length + 1, 0, 0, 0, 10]), ver, Buffer.alloc(20)])
    expect(parseMysqlHandshake(pkt)).toEqual({ product: 'MariaDB', version: '10.6.12' })
    const my = Buffer.from('8.0.36\0', 'latin1')
    expect(parseMysqlHandshake(Buffer.concat([Buffer.from([my.length + 1, 0, 0, 0, 10]), my]))).toEqual({ product: 'MySQL', version: '8.0.36' })
    expect(parseMysqlHandshake(Buffer.from([1, 0]))).toBeNull()
  })
  it('redis / memcached / mqtt', () => {
    expect(parseRedisPing('+PONG\r\n')).toBe('open')
    expect(parseRedisPing('-NOAUTH Authentication required.\r\n')).toBe('auth-required')
    expect(parseRedisPing('')).toBe('unknown')
    expect(parseMemcachedVersion('VERSION 1.6.21\r\n')).toBe('1.6.21')
    expect(parseMqttConnack(Buffer.from([0x20, 0x02, 0x00, 0x00]))).toBe('anonymous')
    expect(parseMqttConnack(Buffer.from([0x20, 0x02, 0x00, 0x05]))).toBe('auth-required')
    expect(parseMqttConnack(Buffer.from([0x30]))).toBe('unknown')
    const c = mqttConnectPacket()
    expect(c[0]).toBe(0x10)
    expect(c[1]).toBe(c.length - 2)
  })
  it('docker / elastic / rtsp', () => {
    expect(parseDockerVersion('{"Version":"24.0.7","ApiVersion":"1.43","Os":"linux"}')).toEqual({ version: '24.0.7', apiVersion: '1.43', os: 'linux' })
    expect(parseDockerVersion('not json')).toBeNull()
    expect(parseElasticRoot('{"version":{"number":"7.17.9"},"tagline":"You Know, for Search"}')).toBe('7.17.9')
    expect(parseElasticRoot('{"version":{"number":"7"}}')).toBeNull()
    expect(parseRtspServer('RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Hikvision-Webs/1.0\r\n\r\n')).toBe('Hikvision-Webs/1.0')
    expect(parseRtspServer('HTTP/1.1 200')).toBeNull()
  })
})

describe('nmap', () => {
  const xml = `<?xml version="1.0"?><nmaprun><host><ports>
    <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="8.9p1 Ubuntu 3ubuntu0.6" extrainfo="Ubuntu Linux; protocol 2.0" method="probed" conf="10"><cpe>cpe:/a:openbsd:openssh:8.9p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port>
    <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.18.0"/></port>
    <port protocol="tcp" portid="81"><state state="closed"/><service name="hosts2-ns"/></port>
    <port protocol="udp" portid="53"><state state="open"/><service name="domain"/></port>
  </ports></host></nmaprun>`
  it('parses open tcp ports with product/version/cpe', () => {
    const ports = parseNmapXml(xml)
    expect(ports.map((p) => p.port)).toEqual([22, 80])
    expect(ports[0]).toMatchObject({ service: 'ssh', product: 'OpenSSH', version: '8.9p1', cpe: ['cpe:/a:openbsd:openssh:8.9p1', 'cpe:/o:linux:linux_kernel'] })
    expect(ports[1]).toMatchObject({ product: 'nginx', version: '1.18.0', cpe: [] })
  })
  it('builds unprivileged, targeted args (no scripts, no DNS)', () => {
    const a = nmapArgs('192.168.1.5', [22, 80])
    expect(a).toContain('-sV')
    expect(a).toContain('-n')
    expect(a).not.toContain('-sS')
    expect(a).not.toContain('--script')
    expect(a.slice(-1)).toEqual(['192.168.1.5'])
    expect(a[a.indexOf('-p') + 1]).toBe('22,80')
  })
})

describe('CVE rules', () => {
  const ids = (p: string, v: string | null) => matchCves(p, v).map((r) => r.id)
  it('OpenSSH ranges', () => {
    expect(ids('OpenSSH', '8.9p1')).toEqual(['CVE-2024-6387', 'CVE-2023-48795'])
    expect(ids('OpenSSH', '9.8p1')).toEqual([])
    expect(ids('OpenSSH', '9.6p1')).toEqual(['CVE-2024-6387'])
    expect(ids('OpenSSH', '7.4')).toEqual(['CVE-2023-48795', 'CVE-2018-15473'])
    expect(ids('OpenSSH', '8.4p1')).toEqual(['CVE-2023-48795'])
  })
  it('appliance software', () => {
    expect(ids('Dropbear sshd', '2015.71')).toEqual(['CVE-2016-7406'])
    expect(ids('Dropbear sshd', '2022.83')).toEqual([])
    expect(ids('vsftpd', '2.3.4')).toEqual(['CVE-2011-2523'])
    expect(ids('vsftpd', '3.0.3')).toEqual([])
    expect(ids('ProFTPD', '1.3.5')).toEqual(['CVE-2015-3306'])
    expect(ids('ProFTPD', '1.3.5a')).toEqual([])
    expect(ids('Apache httpd', '2.4.49')).toEqual(['CVE-2021-41773', 'CVE-2021-42013'])
    expect(ids('Apache httpd', '2.4.50')).toEqual(['CVE-2021-42013'])
    expect(ids('nginx', '1.18.0')).toEqual(['CVE-2021-23017'])
    expect(ids('nginx', '1.24.0')).toEqual([])
    expect(ids('Exim smtpd', '4.89')).toEqual(['CVE-2019-10149'])
    expect(ids('Samba smbd', '4.5.9')).toEqual(['CVE-2017-7494'])
    expect(ids('Samba smbd', '4.6.4')).toEqual([])
    expect(ids('Samba smbd', '3.X - 4.X')).toEqual([])
    expect(ids('Microsoft IIS httpd', '6.0')).toEqual(['CVE-2017-7269'])
    expect(ids('OpenSSL', '1.0.1f')).toEqual(['CVE-2014-0160'])
    expect(ids('OpenSSL', '1.0.1g')).toEqual([])
  })
  it('helpers', () => {
    expect(isPreciseVersion('8.9p1')).toBe(true)
    expect(isPreciseVersion('7')).toBe(false)
    expect(isPreciseVersion(null)).toBe(false)
    expect(cvssSeverity(9.8)).toBe('Critical')
    expect(cvssSeverity(7.5)).toBe('High')
    expect(cvssSeverity(5.3)).toBe('Medium')
    expect(cvssSeverity(2)).toBe('Low')
    expect(isEolPhp('7.4.3')).toBe(true)
    expect(isEolPhp('8.3.1')).toBe(false)
  })
})

describe('port profiles', () => {
  it('are sorted, unique, valid and nested', () => {
    for (const ps of Object.values(PROFILE_PORTS)) {
      expect([...ps]).toEqual([...new Set(ps)].sort((a, b) => a - b))
      expect(ps.every((p) => p >= 1 && p <= 65535)).toBe(true)
    }
    expect(PROFILE_PORTS.standard.length).toBeGreaterThan(PROFILE_PORTS.quick.length)
    expect(PROFILE_PORTS.extended.length).toBeGreaterThan(1024)
    expect(PROFILE_PORTS.quick.every((p) => PROFILE_PORTS.standard.includes(p))).toBe(true)
  })
})
