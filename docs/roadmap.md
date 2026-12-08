# Roadmap

Vigil's goal is an open source vulnerability manager that does more than OpenVAS: as
fast to set up as a single binary, ranked by real-world exploitation, and with the
tracking that turns findings into fixed systems. It starts narrower than OpenVAS and
grows in the order below.

## Done in 0.1

- Scope allowlist enforced before any packet; skip list; /16 and IPv6 /112 limits
- TCP connect discovery with rate limits and a gentle mode; banner and TLS grabs
- Fingerprints for common services, named in CPE form; distribution builds marked
- Safe checks: Telnet, plain FTP, expired and old TLS, Docker API, Redis without a password, HTTP TRACE
- NVD CVE matching (shared with Signalith), CISA KEV and EPSS ranking, caching
- Text and JSON reports; results sent to Signalith over HEC

## Done in 0.2

- Web interface inside the binary: findings, hosts, scans, scope, logins, status
- HTTPS on first start, a generated admin password that must be changed, sign-in limits
- Findings tracked across scans: fixed, reopened, accepted, false positive
- Credentialed scans over SSH and WinRM with encrypted logins, no agent
- Local vulnerability database: NVD, KEV, EPSS, OSV distribution advisories, Microsoft updates; offline mirrors

## Done in 0.3

- Scanners: `vigil join` and `vigil scanner`, added with a one-time join token from the
  Scanners page and installed as a service on Linux (systemd) and Windows
- Scans split into parts: each scanner its zone's networks, the rest shared by the server
  and the scanners without networks; parts go back to the queue when a scanner goes quiet
- Scanners only collect; the server matches results to vulnerabilities with its database
- Rapid7's Recog fingerprints (about 3,700, BSD 2-Clause), translated to Go and checked
  against their own examples, including favicon hashes
- Fingerprints as YAML data: about 220 rules naming over 200 products, components (the
  OpenSSL and PHP behind a web server), web applications and appliances, version probes
  for web applications; operators add their own with `--fingerprints`
- Protocol probes for services that wait for the client: SMB (with the Windows build
  from NTLM), SQL Server, MongoDB, RDP, AMQP, MQTT, X11, PostgreSQL, ZooKeeper, memcached, Redis
- UDP discovery: DNS, NTP, NetBIOS, SNMP (v3 engine discovery; communities only when
  listed), IPMI, SSDP, SIP, memcached
- A YAML check format (read-only GET, HEAD or OPTIONS, or one raw message) and about 80
  checks; operators add their own with `--checks`
- End of support for software and operating systems; host OS detection without a login
- Debian and Ubuntu SSH banners matched against distribution advisories
- About 140 TCP ports by default

## Next

1. **Scheduling and users:** scheduled scans; more than one user with roles; passkeys;
   moving the server's background work to a standby server.
2. **More coverage:** a benchmark against OpenVAS on a lab network of known-vulnerable
   containers; more fingerprints and checks (community contributions are now YAML only);
   STARTTLS for SMTP, IMAP and POP3 certificates; a built-in KEV snapshot; macOS and
   Windows application advisories.
3. **Signalith:** a change in Signalith that files `vigil:scan` events under
   Vulnerabilities, and Vigil as a scanner choice next to Nmap and OpenVAS.
4. **Releases:** signed release files with an SBOM and build provenance, packages for
   Linux and Windows, a container image.
