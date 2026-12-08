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

## Next

1. **Scheduling and users:** scheduled scans; more than one user with roles; passkeys;
   moving the server's background work to a standby server.
2. **More coverage:** a YAML check format with many more safe checks, UDP discovery,
   more fingerprints, a built-in KEV snapshot, macOS and Windows application advisories.
3. **Signalith:** a change in Signalith that files `vigil:scan` events under
   Vulnerabilities, and Vigil as a scanner choice next to Nmap and OpenVAS.
4. **Releases:** signed release files with an SBOM and build provenance, packages for
   Linux and Windows, a container image.
