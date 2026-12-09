# Fingerprints

Vigil names the software on each port with fingerprint rules: YAML files in
`internal/fingerprint/data` (built into the binary) and any folder you add with
`--fingerprints DIR` (or `VIGIL_FINGERPRINTS`) on `vigil scan` and `vigil serve`, plus
Rapid7's Recog database (below). Your rules are tried before the built-in ones. `vigil
checks` counts the rules in use.

## A rule

```yaml
- product: Grafana                 # the name people see
  cpe: a:grafana:grafana           # CPE part:vendor:product, exactly as the NVD names it
  match: '(?i)<title>Grafana</title>'
  in: body                         # banner (default), body, title, cert or any
  confidence: 0.85                 # 0 to 1
  probe:                           # optional: one GET that tells the version
    path: /api/health
    version: '"version"\s*:\s*"(\d+\.\d+\.\d+)'
```

`match` is a [Go regular expression](https://pkg.go.dev/regexp/syntax). Its first capture
group that matched is the version; a version must start with a digit and hold only
letters, digits and `. _ + ~ - :`, or it is dropped (banners are untrusted).

| Field | Meaning |
| --- | --- |
| `in` | What the pattern reads. `banner` is the service's first answer (for web servers, the status line and headers of `GET /`); `body` the first 32 KB of the page; `title` the page title; `cert` the TLS certificate's subject and issuer; `any` all of them. |
| `component` | The software runs inside or beside the service (OpenSSL, PHP): it is listed and matched against CVEs, but is never the port's main product while another rule matches. |
| `ports` | Only on these ports. |
| `os` | The operating system a match reveals (`Windows`). A banner's own detail (Ubuntu 22.04) wins. |
| `cve: false` | The NVD does not name this product by version (SQL Server and Exchange are named by year and update): identify it, check its end of support, but do not match version ranges. |
| `fallback: true` | A generic name ("DNS server") used only when no other rule matched. |
| `probe` | For web applications whose page shows no version: one read-only GET to `path`, whose answer `version` reads. Skipped in `--passive` scans. |

Every rule that matches adds a product, so one port can carry Apache, OpenSSL and PHP.
Two rules for the same CPE product merge, keeping the version either found.

## Protocol answers

Some services say nothing until the client speaks. Vigil sends their protocol's opening
message (see `internal/discovery/probes.go` and `udp.go`) and writes the answer as a line
that rules can match:

| Service | Line |
| --- | --- |
| SQL Server | `MSSQL prelogin version=15.0.2000 encryption=off` |
| MongoDB | `MongoDB buildInfo version=6.0.5` |
| SMB | `SMB dialect=3.0.2 signing=required` and `NTLM os=10.0.17763 name=FS01 domain=CORP` |
| RDP | `RDP negotiation selected=1` or `RDP negotiation failure=hybrid-required` |
| AMQP | `AMQP product=RabbitMQ version=3.12.1` |
| MQTT | `MQTT CONNACK return=0` |
| X11 | `X11 vendor=The X.Org Foundation release=12101004 open` |
| PostgreSQL | `PostgreSQL SSLRequest answer=S` |
| Redis | `Redis +PONG` |
| DNS (UDP) | `DNS version.bind: 9.18.24-1-Debian` |
| NTP (UDP) | `NTP version="ntpd 4.2.8p15@1.3728-o" system="Linux/5.15.0"` |
| SNMP (UDP) | `SNMPv3 engine enterprise=9 vendor=Cisco` or `SNMP sysDescr: ...` |
| SSDP (UDP) | `SSDP SERVER: Linux/3.14 UPnP/1.0 MiniUPnPd/2.1` |
| SIP (UDP) | `SIP User-Agent: Asterisk PBX 18.2.0` |
| IPMI (UDP) | `IPMI version=2.0` |
| NetBIOS (UDP) | `NetBIOS name=WS01 group=WORKGROUP` |
| memcached (UDP) | `memcached UDP version=1.6.9` |

Probes also record facts (`smb.signing=not-required`, `rdp.nla=not-required`) that
checks read. Every probe is an opening handshake: none logs in, writes or runs anything.

## Recog

Vigil also reads [Recog](https://github.com/rapid7/recog), Rapid7's open fingerprint
database (BSD 2-Clause), from `internal/fingerprint/recog`: about 3,700 fingerprints for
SSH, FTP, SMTP, POP3, IMAP and Telnet banners, HTTP Server, cookie, authentication and
X-Powered-By headers, page titles, favicons, TLS certificate names, DNS version.bind, NTP,
SNMP sysDescr, SIP, RTSP, X11 and MySQL. Recog writes its patterns for Ruby; Vigil
translates each to Go and keeps it only if it still matches every example Recog ships
with it (a handful use Ruby features Go lacks and are left out). Vigil's own rules run
first, and Recog adds products they did not name, with CPE names where Recog gives them.
In active scans, Vigil reads each web service's `/favicon.ico` once and looks its MD5 up
in Recog's favicon list.

The XML files are unmodified copies of the commit in `recog/VERSION`.
`.github/scripts/update-recog.sh [COMMIT]` refreshes them.

## Testing a rule

Add a case to `internal/fingerprint/data_test.go` with a real banner, and run
`go test ./internal/fingerprint/`. A rule that does not parse stops Vigil at start, with
the file and rule named.
