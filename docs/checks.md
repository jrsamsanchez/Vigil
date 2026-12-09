# Checks

A check looks at one service and reports a weakness. Vigil's checks are either Go code
(`internal/checks`) for protocols that need it, or YAML rules (`internal/checks/rules`,
built in) that anyone can read and write. Add your own folder of rules with
`--checks DIR` (or `VIGIL_CHECKS`) on `vigil scan` and `vigil serve`; `vigil checks`
lists every check.

## Safety rules

Checks follow Vigil's rules, and the YAML format enforces them:

- The scope is checked before any packet, and every request goes to the scanned
  address and port only. Redirects are never followed.
- HTTP rules may only use `GET`, `HEAD` or `OPTIONS`, and may not set `Host`.
- A raw rule sends at most one message of up to 1 KB.
- No check guesses passwords. The only logins are the ones a protocol offers to anyone
  by design (anonymous FTP, an MQTT connection without credentials), and SNMP
  communities only when you list them with `--snmp-community`.
- Evidence says what was found, never what a file contained: `.env` findings do not copy
  the secrets.
- `--passive` scans run only rules without a request.

## A rule

```yaml
- id: vigil-http-git-exposed       # lowercase letters, digits and dashes; unique
  title: Git repository exposed on the web server
  severity: medium                 # critical, high, medium, low or info
  cvss: 5.3                        # optional
  cve: CVE-2020-1938               # optional
  confidence: confirmed            # confirmed (default), version or version_only
  when: {http: true}               # which services it applies to
  request: {method: GET, path: '/.git/HEAD'}
  match: {status: [200], body: '^ref: refs/'}
  evidence: the file is a Git HEAD reference
  remediation: Remove the .git folder from the web root.
  references: [https://example.com/advisory]
```

`when` (every field set must hold):

| Field | Meaning |
| --- | --- |
| `http`, `tls` | The service answered HTTP; it speaks TLS |
| `protocol` | `tcp` or `udp` |
| `ports` | One of these ports |
| `product` | Regular expression on the product or any component |
| `banner`, `body`, `title` | Regular expressions on what discovery saw |
| `fact` | `name=value` a probe recorded, such as `smb.signing=not-required` (value is a regular expression) |

`request` is either HTTP (`method`, `path`, `headers`) or raw (`send`, a YAML string;
use double quotes for `\x00` escapes). Without a request, the rule is passive and `match`
reads what discovery saw.

`match` (every field set must hold): `status` (list of codes), `body`, `not_body`,
`header`, `not_header` (regular expressions on the headers, one per line), and for raw
requests `response` and `not_response`.

## End of support

`internal/checks/eol` lists end of support dates for software and operating systems, each
with its source. A product in a listed series gets a high finding once the date has
passed. Keep dates sourced from the vendor.

## Testing

Add a test next to the rule's kind in `internal/checks/engine_test.go` (an `httptest`
server is enough for HTTP rules) and run `go test ./internal/checks/`.
