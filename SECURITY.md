# Security Policy

## Responsible use

VANTA is a defensive monitoring tool for networks **you own or are explicitly
authorized to monitor**. Scanning networks without authorization may be illegal in
your jurisdiction. By using VANTA you accept responsibility for ensuring you have the
right to scan the target network.

## Built-in safeguards

- **Scope lock:** VANTA derives the subnet from the active interface's own IP and
  netmask and scans **only that local subnet**, capped at the 1,024 addresses around
  its own IP. Every scan target is re-checked against the subnet before any connection.
  It does not scan internet hosts or any network beyond the local LAN.
- **No VPN or tunnel subnets:** VPN, tunnel, container and VM interfaces are never
  monitored. On a full-tunnel VPN VANTA still watches the physical LAN, not the remote
  network.
- **Scope re-checked at scan time:** before a scan, and before each host, VANTA confirms
  that the interface, address and gateway MAC are still those of the network it
  discovered. If you changed networks it re-discovers instead of scanning.
- **LAN-only lookups:** reverse DNS is sent only to a resolver inside your network, and
  UPnP descriptions are fetched only from the device that advertised them.
- **Read-only probes:** service checks read banners or send harmless protocol
  greetings (for example Redis `PING` or an MQTT CONNECT followed by DISCONNECT). They
  never write data, guess passwords or exploit anything.
- **Least privilege:** the app runs unprivileged by default. Elevated privileges are
  requested only when you explicitly opt into deep scans that require them.
- **No exfiltration:** VANTA makes no telemetry calls, and all discovery, scan and event
  data stays in the local store on your machine. The only internet traffic happens when
  you ask for it:
  - **"Download" Known Exploited Vulnerabilities:** one HTTPS GET to a fixed
    www.cisa.gov URL that sends nothing about your network;
  - **a webhook or ntfy URL you enter:** your own alerts are sent to that endpoint.
- **Router audit is read-only:** VANTA sends only `GetExternalIPAddress` and
  `GetGenericPortMappingEntry` UPnP actions, plus the NAT-PMP address query, and only
  to the gateway's own address. It never creates or deletes port mappings.
- **Tripwires are inert:** decoy listeners bind only to the LAN interface address,
  accept a connection, record its source and close it immediately. Nothing is ever
  sent back.
- **Renderer isolation:** the UI runs sandboxed (`sandbox`, `contextIsolation: true`,
  `nodeIntegration: false`, CSP `connect-src 'none'`). It can reach the agent only
  through a minimal typed bridge. Every IPC call is checked for its sender origin and
  validated in the agent.
- **Window lockdown:** single instance. Navigation, redirects, webviews and permission
  requests are denied. Only allowlisted documentation links (NVD, vendor
  advisories) open, and they open in the system browser.

## Scope of detection

VANTA performs **detection and classification only**. It does not exploit
vulnerabilities, alter target devices, or perform any offensive action.

## Reporting a vulnerability

If you discover a security issue in VANTA itself, please report it privately to
**JD Digital Systems** rather than opening a public issue. Include reproduction steps
and affected versions. We aim to acknowledge reports promptly and coordinate a fix.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | ✅ |
| < 1.0 | ❌ |

---

Maintained by **JD Digital Systems**.
