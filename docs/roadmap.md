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

## Next

1. **Management:** an embedded store, scan history and diffs, finding states (open,
   fixed, accepted, false positive) that rescans close and reopen, and the web interface
   in plain JavaScript inside the binary, as Signalith's is.
2. **Scheduling and zones:** scheduled scans; `vigil scanner` inside a network zone
   reporting to one server.
3. **Authenticated checks:** installed packages over SSH and WinRM matched to
   distribution advisories from OSV.dev (the method Signalith uses for osquery hosts),
   which settles `version_only` matches.
4. **More coverage:** a YAML check format with many more safe checks, UDP discovery,
   more fingerprints, offline feed files and a built-in KEV snapshot.
5. **Signalith:** a change in Signalith that files `vigil:scan` events under
   Vulnerabilities, and Vigil as a scanner choice next to Nmap and OpenVAS.
6. **Releases:** signed release files with an SBOM and build provenance, packages for
   Linux and Windows, a container image.
