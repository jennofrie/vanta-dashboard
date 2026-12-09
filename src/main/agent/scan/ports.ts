import type { ScanProfile, Severity } from '@shared/types'

/** Most common LAN service ports (TCP). Ordered roughly by prevalence. */
const QUICK = [
  21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 548, 554, 631, 993, 995, 1883, 2375, 3306,
  3389, 5000, 5432, 5555, 5900, 6379, 8000, 8080, 8443, 9100, 9200, 11211, 27017, 62078
]

const STANDARD_EXTRA = [
  20, 26, 37, 49, 79, 81, 88, 106, 111, 113, 119, 161, 179, 199, 389, 427, 465, 513, 514, 515, 587,
  593, 636, 873, 902, 990, 1080, 1099, 1433, 1521, 1723, 1900, 2000, 2049, 2121, 2323, 2376, 2379,
  3000, 3128, 3260, 3283, 3689, 4000, 4443, 4840, 5001, 5060, 5061, 5353, 5357, 5672, 5800, 5984,
  5985, 5986, 6000, 6443, 6668, 7000, 7001, 7070, 7547, 8001, 8008, 8009, 8060, 8081, 8088, 8123,
  8200, 8291, 8333, 8554, 8728, 8883, 8888, 8889, 9000, 9001, 9090, 9091, 9443, 9999, 10000, 10001,
  10250, 32400, 49152, 49153, 50000
]

function range(a: number, b: number): number[] {
  return Array.from({ length: b - a + 1 }, (_, i) => a + i)
}

const uniq = (xs: number[]) => [...new Set(xs)].sort((a, b) => a - b)

export const PROFILE_PORTS: Record<ScanProfile, readonly number[]> = {
  quick: uniq(QUICK),
  standard: uniq([...QUICK, ...STANDARD_EXTRA]),
  extended: uniq([...QUICK, ...STANDARD_EXTRA, ...range(1, 1024), 1433, 1521, 2375, 2376, 3000, 3306,
    5432, 5900, 5901, 6379, 8000, 8080, 8086, 8443, 9042, 9200, 9300, 11211, 15672, 27017, 27018, 50070])
}

/** Per-profile connect timeout and concurrency (per host). */
export const PROFILE_TIMING: Record<ScanProfile, { timeoutMs: number; concurrency: number }> = {
  quick: { timeoutMs: 600, concurrency: 48 },
  standard: { timeoutMs: 700, concurrency: 48 },
  extended: { timeoutMs: 800, concurrency: 64 }
}

export const WELL_KNOWN: Record<number, string> = {
  20: 'ftp-data', 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 79: 'finger', 80: 'http', 81: 'http',
  88: 'kerberos', 110: 'pop3', 111: 'rpcbind', 135: 'msrpc', 139: 'netbios-ssn', 143: 'imap', 161: 'snmp', 389: 'ldap',
  443: 'https', 445: 'smb', 465: 'smtps', 513: 'rlogin', 514: 'rsh', 515: 'lpd', 548: 'afp', 554: 'rtsp', 587: 'submission',
  631: 'ipp', 636: 'ldaps', 873: 'rsync', 993: 'imaps', 995: 'pop3s', 1433: 'mssql', 1521: 'oracle', 1883: 'mqtt',
  1900: 'upnp', 2049: 'nfs', 2323: 'telnet', 2375: 'docker', 2376: 'docker-tls', 2379: 'etcd', 3000: 'http', 3128: 'http-proxy',
  3260: 'iscsi', 3306: 'mysql', 3389: 'rdp', 3689: 'daap', 4840: 'opc-ua', 5000: 'http', 5001: 'https', 5060: 'sip',
  5353: 'mdns', 5357: 'wsd', 5432: 'postgresql', 5555: 'adb', 5672: 'amqp', 5800: 'vnc-http', 5900: 'vnc', 5901: 'vnc',
  5984: 'couchdb', 5985: 'winrm', 5986: 'winrm-tls', 6000: 'x11', 6379: 'redis', 6443: 'kube-api', 7000: 'airplay',
  7547: 'cwmp', 8000: 'http', 8008: 'http', 8009: 'ajp', 8080: 'http-proxy', 8081: 'http', 8086: 'influxdb', 8088: 'http',
  8123: 'home-assistant', 8291: 'winbox', 8443: 'https', 8554: 'rtsp', 8728: 'routeros-api', 8883: 'mqtts', 8888: 'http',
  9000: 'http', 9042: 'cassandra', 9090: 'http', 9100: 'jetdirect', 9200: 'elasticsearch', 9300: 'elasticsearch',
  9443: 'https', 10000: 'webmin', 10250: 'kubelet', 11211: 'memcached', 15672: 'rabbitmq', 27017: 'mongodb',
  32400: 'plex', 62078: 'iphone-sync'
}

export const TLS_PORTS = new Set([443, 465, 636, 993, 995, 2376, 5001, 5986, 6443, 8443, 8883, 9443, 10250])

export interface PortRisk {
  severity: Severity
  score: number
  title: string
  description: string
  remediation: string
}

/**
 * Exposure findings: services that are risky to have reachable from the LAN at all.
 * Severity reflects a LAN-local attacker (compromised IoT device, guest on Wi-Fi), not the internet.
 */
export const PORT_RISKS: Record<number, PortRisk> = {
  23: { severity: 'High', score: 8.0, title: 'Telnet service exposed', description: 'Telnet sends credentials and sessions in cleartext and is a primary target for IoT botnets (Mirai and descendants).', remediation: 'Disable Telnet on the device and use SSH, or block the port.' },
  2323: { severity: 'High', score: 8.0, title: 'Telnet service exposed (alt port)', description: 'Alternate Telnet port commonly used by IoT firmware; cleartext and frequently left with default credentials.', remediation: 'Disable Telnet in the device firmware or isolate the device on a separate VLAN.' },
  513: { severity: 'High', score: 7.5, title: 'rlogin service exposed', description: 'Legacy r-services trust host addresses and transmit in cleartext.', remediation: 'Disable rlogin/rsh and use SSH.' },
  514: { severity: 'High', score: 7.5, title: 'rsh service exposed', description: 'Legacy r-services trust host addresses and transmit in cleartext.', remediation: 'Disable rlogin/rsh and use SSH.' },
  21: { severity: 'Medium', score: 5.3, title: 'FTP service exposed', description: 'FTP transmits credentials and data in cleartext.', remediation: 'Use SFTP/FTPS, or disable FTP if unused.' },
  5555: { severity: 'Critical', score: 9.8, title: 'Android Debug Bridge (ADB) exposed', description: 'Network ADB grants an unauthenticated shell on many devices (TV boxes, phones) and is actively exploited by worms.', remediation: 'Disable "ADB over network" / developer options on the device.' },
  2375: { severity: 'High', score: 8.0, title: 'Docker API port open (plaintext)', description: 'Port 2375 is the unencrypted Docker Engine API. If unauthenticated it grants root on the host.', remediation: 'Bind the Docker socket to localhost or use TLS client-auth on 2376.' },
  5900: { severity: 'Medium', score: 6.5, title: 'VNC remote desktop exposed', description: 'VNC is frequently configured with weak or no passwords and weak encryption.', remediation: 'Disable VNC or tunnel it over SSH/VPN; require strong authentication.' },
  5901: { severity: 'Medium', score: 6.5, title: 'VNC remote desktop exposed', description: 'VNC is frequently configured with weak or no passwords and weak encryption.', remediation: 'Disable VNC or tunnel it over SSH/VPN; require strong authentication.' },
  3389: { severity: 'Medium', score: 6.0, title: 'RDP remote desktop exposed', description: 'RDP is a frequent ransomware entry point; ensure Network Level Authentication and patching.', remediation: 'Restrict RDP to trusted hosts, require NLA, keep Windows patched.' },
  6000: { severity: 'High', score: 7.5, title: 'X11 display server exposed', description: 'An open X11 server can allow keystroke capture and screen access.', remediation: 'Start X with -nolisten tcp.' },
  10250: { severity: 'High', score: 7.5, title: 'Kubernetes kubelet API exposed', description: 'An exposed kubelet can allow command execution in pods if anonymous auth is enabled.', remediation: 'Disable anonymous kubelet auth and restrict access.' },
  2379: { severity: 'High', score: 7.5, title: 'etcd API exposed', description: 'etcd stores cluster secrets; unauthenticated access exposes all of them.', remediation: 'Enable client certificate auth and restrict the port.' },
  8888: { severity: 'Low', score: 3.5, title: 'Development web server exposed', description: 'Port 8888 commonly hosts Jupyter or dev servers which may execute code if unauthenticated.', remediation: 'Confirm the service requires authentication or bind it to localhost.' },
  6379: { severity: 'Medium', score: 5.0, title: 'Redis exposed', description: 'Redis is designed for trusted networks; exposed instances are often unauthenticated.', remediation: 'Bind Redis to localhost or set requirepass / ACLs.' },
  11211: { severity: 'Medium', score: 5.0, title: 'Memcached exposed', description: 'Memcached has no authentication by default; any LAN host can read and alter cached data.', remediation: 'Bind Memcached to localhost or enable SASL.' },
  9200: { severity: 'Medium', score: 5.0, title: 'Elasticsearch HTTP API exposed', description: 'Elasticsearch without security enabled allows anyone to read and delete indices.', remediation: 'Enable xpack security or bind to localhost.' },
  27017: { severity: 'Medium', score: 5.0, title: 'MongoDB exposed', description: 'MongoDB instances without authentication have been mass-wiped by ransom bots.', remediation: 'Enable authentication and bind to localhost.' },
  3306: { severity: 'Low', score: 3.7, title: 'MySQL server exposed', description: 'Database servers should not normally be reachable from every LAN device.', remediation: 'Bind to localhost or firewall to the application hosts.' },
  5432: { severity: 'Low', score: 3.7, title: 'PostgreSQL server exposed', description: 'Database servers should not normally be reachable from every LAN device.', remediation: 'Restrict listen_addresses / pg_hba.conf.' },
  1433: { severity: 'Low', score: 3.7, title: 'MS SQL Server exposed', description: 'Database servers should not normally be reachable from every LAN device.', remediation: 'Firewall the port to application hosts.' },
  1883: { severity: 'Medium', score: 5.3, title: 'MQTT broker without TLS', description: 'Plain MQTT carries IoT telemetry and commands in cleartext.', remediation: 'Use MQTT over TLS (8883) with authentication.' },
  161: { severity: 'Low', score: 3.1, title: 'SNMP port open', description: 'SNMP v1/v2c community strings are cleartext and often default ("public").', remediation: 'Use SNMPv3 or disable SNMP.' },
  7547: { severity: 'Medium', score: 6.1, title: 'TR-069 (CWMP) management port exposed', description: 'ISP remote-management port; historically exploited (e.g. Misfortune Cookie, Mirai TR-064).', remediation: 'Disable remote management if your ISP does not require it.' },
  8291: { severity: 'Low', score: 3.5, title: 'MikroTik Winbox exposed', description: 'Winbox has had critical pre-auth vulnerabilities (CVE-2018-14847).', remediation: 'Restrict Winbox to a management VLAN and keep RouterOS updated.' },
  2049: { severity: 'Low', score: 3.7, title: 'NFS export service exposed', description: 'NFS exports are often world-readable on the LAN.', remediation: 'Restrict exports to specific hosts.' },
  445: { severity: 'Low', score: 2.5, title: 'SMB file sharing exposed', description: 'SMB is expected on file servers but is a common lateral-movement path; SMBv1 is especially dangerous.', remediation: 'Disable SMBv1 and restrict shares; disable file sharing on hosts that do not need it.' }
}
