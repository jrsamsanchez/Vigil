# Vigil

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

**A free, open-source vulnerability scanner and manager: one binary, fast scans, and the
findings that matter first.**

Vigil finds the hosts and services on networks you are authorized to scan, identifies the
software on each port, matches versions to known vulnerabilities (CVEs) from the U.S.
[National Vulnerability Database](https://nvd.nist.gov), runs safe checks for common
weaknesses, and ranks everything so the few findings attackers actually use come first.

- **One program.** A single Go binary for Linux, Windows and macOS. No feed sync before
  the first scan, no database to set up, no packet capture driver or administrator rights.
- **Ranked by real-world risk.** CVEs in CISA's
  [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
  catalog come first, then those FIRST's [EPSS](https://www.first.org/epss/) rates likely
  to be exploited (10% or more), then by CVSS.
- **Honest about what it knows.** A CVE matched only by a version that a Linux
  distribution built is marked `version_only`, since the distribution may have fixed it
  without changing the version.
- **Safe by design.** Vigil refuses any target outside your scope file, checks never
  change anything on the target, guess passwords or exploit anything, and scans are rate
  limited (`--gentle` for fragile devices).
- **Works with [Signalith](https://github.com/jrsamsanchez/Signalith).** Vigil is a
  standalone tool, and it can send its results to a Signalith server in Signalith's own
  Vulnerabilities fields ([how](docs/signalith.md)).

- **A web interface built in.** Findings ranked by risk, hosts, scans with live progress,
  the scope, saved logins and data sources, in plain JavaScript inside the binary. Findings
  are tracked across scans: fixed when a scan no longer finds them, reopened if they come
  back, or marked accepted or false positive with a note.
- **Signed-in scans without an agent.** With a saved login, Vigil signs in over SSH (Linux,
  macOS) or WinRM over HTTPS (Windows), runs only read-only commands to list installed
  packages and updates, and matches them to the distribution's or Microsoft's advisories
  ([how](docs/credentialed-scans.md)).
- **Scanners when you need them.** One server scans alone by default. Add a scanner inside
  a network behind a firewall, or more of them to share big scans, with one line from the
  Scanners page: the same program joins as a service on Linux or Windows, asks the server
  for work over HTTPS and needs no internet access ([how](docs/scanners.md)).
- **A local vulnerability database.** NVD, CISA KEV, EPSS, OSV distribution advisories
  (Debian, Ubuntu, Red Hat, AlmaLinux, Rocky Linux, Alpine) and Microsoft's security updates
  are kept in the data folder and updated daily, so scans match offline
  ([how](docs/vulnerability-database.md)).

> Vigil is a personal project by Samuel Sanchez Jr., written with Claude Code, and it is
> early software that has not been tried against many real networks yet. The
> [roadmap](docs/roadmap.md) says what comes next. Issues and feedback are welcome.

## Quick start

It needs the Go version in [`go.mod`](go.mod) or newer.

```sh
git clone https://github.com/jrsamsanchez/vigil.git
cd vigil
go build -o vigil ./cmd/vigil
./vigil serve
```

Open <https://localhost:8443> and sign in as `vigiladmin` with the password the first
start prints (`./vigil initial-password` shows it again); you then choose your own. The
browser warns about the certificate Vigil made for itself until you trust it, or start it
with `--cert` and `--key` of your own. `--listen :8443` lets other computers reach it, and
`--data` picks the data folder (default: your user's config folder, or `VIGIL_DATA`).

On the **Scope** page, list the networks and domains you are authorized to scan, then
start a scan on **Scans**.

### From the command line

List what you are authorized to scan in a scope file (see
[examples/scope.yaml](examples/scope.yaml)), then scan:

```sh
./vigil scan --scope scope.yaml 192.0.2.0/24
```

The answer looks like this (an illustration, not a real network):

```text
Scanned 1 target(s) in 41.2s: 12 host(s) with open ports, 31 open port(s), 9 finding(s) (1 known exploited, 2 likely exploited).

RISK  SEVERITY  HOST:PORT        FINDING                                        EXPLOITED           CONFIDENCE
92.5  high      192.0.2.20:80    CVE-2021-41773 in Apache HTTP Server 2.4.49    known (ransomware)  version
64.3  high      192.0.2.31:22    CVE-2024-6387 in OpenSSH 9.6p1                 likely (EPSS 37%)   version
30.0  high      192.0.2.45:6379  Redis server without a password                -                   confirmed
```

Only scan networks you own or have permission to scan. Scanning other people's networks
can be against the law.

## What a scan does

1. **Checks the scope.** Every target (an address, a network up to a /16 or an IPv6 /112,
   or a host name) must be inside the scope file. Host names must match an allowed domain
   and every address they resolve to must be inside the listed networks, so a scope always
   lists networks (a scope of domains alone is refused). The file may hold only `networks:`
   and `domains:`: a misspelt key is an error, not silently ignored. Nothing is sent before this.
2. **Finds open ports** with TCP connect scans of about 140 common ports, or the ports
   you list (`--ports 22,80,8000-8100`), at most 500 new connections a second (`--rate`).
   It also asks eight UDP services in their own protocol (DNS, NTP, NetBIOS, SNMP, IPMI,
   SSDP, SIP and memcached; `--udp off` skips them). Raw printer ports (9100 to 9107) are
   only connected to, never sent data, and industrial control ports are left out unless
   you list them.
3. **Identifies software** from what each port answers: banners, web page headers and
   content, the TLS certificate, and the opening handshake of protocols that wait for the
   client (SMB, SQL Server, MongoDB, RDP, AMQP, MQTT, X11, PostgreSQL, ZooKeeper,
   memcached, Redis). About 220 [fingerprint rules](docs/fingerprints.md) of Vigil's own,
   written as YAML data, plus about 3,700 from Rapid7's open Recog database (including
   web favicons), name thousands of products and devices in CPE form, including the libraries a server names (the
   OpenSSL and PHP behind Apache) and web applications (Confluence, Jenkins, Grafana,
   Exchange, GitLab, Citrix, Fortinet and more). Each host's operating system is named
   when a service reveals it (Windows builds from SMB, Ubuntu and Debian releases from
   SSH, Windows Server from IIS).
4. **Runs safe checks**: about 80 of them, in Go or as [YAML rules](docs/checks.md) you can
   add to. They cover SSH (weak algorithms, Terrapin), TLS (old versions accepted, RC4 and
   3DES, self-signed, untrusted, weak signatures and keys, expiry), SMB 1 and signing, RDP
   without NLA, VNC and X11 open to anyone, databases and services that answer without a
   login (MongoDB, Redis, Elasticsearch, memcached, CouchDB, Solr, Kubernetes kubelets and
   API, etcd, Consul, Hadoop YARN, Docker), exposed `.git`, `.env` and debug pages,
   reflection-prone UDP services, IPMI, and software past its end of support (PHP,
   OpenSSL, Tomcat, MySQL, SQL Server, Exchange, Windows, Ubuntu, Debian and more).
   `--passive` skips the checks that send a request.
5. **Matches CVEs.** For each product with a version, Vigil asks the NVD's CVE API (or its
   local database) for the product's CVEs and compares the version with each CVE's
   affected ranges. When a Debian or Ubuntu SSH banner names its package build, Vigil
   matches that package against the distribution's own advisories instead, so fixes the
   distribution backported are not reported. Only product
   names are sent (`openbsd openssh`), never addresses or host names. Answers are cached
   for a day.
6. **Ranks** with the CISA KEV catalog and EPSS scores, which are downloaded whole or for
   the CVEs found, so nothing about your network is sent.

| Option | What it does |
| --- | --- |
| `--scope FILE` | The networks and domains you may scan (required) |
| `--ports top\|LIST` | Ports to scan |
| `--udp default\|off\|LIST` | UDP services to ask |
| `--snmp-community LIST` | SNMP communities to try (none by default) |
| `--fingerprints DIR`, `--checks DIR` | Add your own fingerprint rules and checks |
| `--skip LIST` | Addresses or networks never to scan |
| `--rate N`, `--gentle` | Speed; gentle scans one probe at a time, 20 a second |
| `--passive` | Only read what ports show; no extra requests |
| `--no-cve` | No NVD lookups |
| `--format text\|json`, `-o FILE` | Output |
| `--signalith URL`, `--network NAME` | Send results to Signalith ([how](docs/signalith.md)) |

An NVD API key makes lookups about ten times faster: get one free at
<https://nvd.nist.gov/developers/request-an-api-key> and set `VIGIL_NVD_API_KEY`. For a
network with no internet, point `--nvd-url`, `--kev-url` and `--epss-url` (or
`VIGIL_NVD_URL`, `VIGIL_KEV_URL`, `VIGIL_EPSS_URL`) at mirrors on your own network, or turn
KEV and EPSS off with `off`.

*This product uses the NVD API but is not endorsed or certified by the NVD.*

## How it compares with OpenVAS

[OpenVAS](https://www.openvas.org) (Greenbone Community Edition) runs far more tests
today: well over 100,000, many of them one per CVE per product. Vigil closes much of that
gap differently: it identifies the product and version once, then matches every CVE the
NVD lists for it, so one fingerprint covers what OpenVAS needs hundreds of version tests
for, and with Recog it recognizes thousands of products and devices. Its own checks cover the misconfigurations OpenVAS is most often run to find (weak
SSH and TLS, SMB, RDP, open databases and admin pages, end of support). What OpenVAS still
does that Vigil does not: authenticated patch checks for every distribution and many
Windows applications (Vigil covers Debian, Ubuntu, Red Hat, AlmaLinux, Rocky, Alpine and
Windows updates), and thousands of single-product web and appliance tests. Where Vigil is
ahead: one binary with nothing to sync before the first scan, a /24 in minutes, findings
ranked by real-world exploitation (KEV and EPSS), checks and fingerprints you can read and
extend as YAML, and distribution package matching from SSH banners without a login. The
[roadmap](docs/roadmap.md) says what comes next.

## Building and contributing

```sh
go build -o vigil ./cmd/vigil
go test ./...
```

The project website is in [`site/`](site), plain HTML, CSS and JavaScript in the same
style as Signalith's, published to GitHub Pages by the Website workflow.

[CONTRIBUTING.md](CONTRIBUTING.md) has the tests, code style and how to send changes;
[GOVERNANCE.md](GOVERNANCE.md) says who maintains the project, and
[SECURITY.md](SECURITY.md) how to report a weakness privately.

## License

[Apache 2.0](LICENSE). See [NOTICE](NOTICE) for third-party data.
