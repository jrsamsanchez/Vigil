# Vigil and Signalith

Vigil is a standalone scanner. It also works with
[Signalith](https://github.com/jrsamsanchez/Signalith), the open source SIEM from the same
maintainer, and follows the same rules: one Go binary, Linux and Windows treated the same,
the standard library first, plain messages, privacy by default and Apache 2.0.

## Sending results to Signalith

Vigil sends one event per open port and one per finding to Signalith's
[HEC intake](https://signalith.io/docs/hec/):

1. In Signalith, turn on HEC and make an [agent token](https://signalith.io/docs/agent-tokens/)
   that may use it.
2. Run the scan with the server's address, the token in `VIGIL_SIGNALITH_TOKEN`, and a
   name for the network:

    ```sh
    VIGIL_SIGNALITH_TOKEN=... ./vigil scan --scope scope.yaml \
      --signalith https://signalith.example.com:9000 --network "Office LAN" 192.0.2.0/24
    ```

Vigil refuses a plain `http://` address except for `localhost`, sends the events gzip
compressed in batches of 5,000, and sends a batch again when Signalith answers 503.

## The fields

Events use the field names and values of Signalith's **Vulnerabilities** data model, so
the searches, dashboards and detections written for Signalith's own scans read Vigil's
too:

| Field | Value |
| --- | --- |
| `sourcetype` | `vigil:scan` |
| `vendor_product` | `Vigil scan` |
| `category` | `open_port` or `vulnerability` |
| `dest`, `dest_ip`, `dest_port`, `transport` | The host as given, its address, the port, `tcp` |
| `product`, `product_version`, `cpe` | The software Vigil identified |
| `cve`, `cvss`, `severity`, `url` | The CVE, its CVSS base score, severity and NVD page |
| `known_exploited`, `known_ransomware`, `kev_due` | From CISA's KEV catalog (`"true"` or `"false"`) |
| `epss`, `epss_percentile` | From FIRST's EPSS, 0 to 1 |
| `vuln_confidence`, `vuln_distro` | `version_only` and the distribution when the banner names a distribution build |
| `vuln_source` | `vigil` |
| `scan_id`, `scan_network` | The scan, and the name given with `--network` |
| `signature`, `signature_id`, `solution`, `evidence`, `risk_score` | The finding's title, a stable ID, how to fix it, what Vigil saw, and Vigil's 0 to 100 rank |

CVE matching uses the same code as Signalith's (adapted from its
`internal/vulnscan/nvd.go`), so both name the same CVEs for the same version, and the
order of findings is the same: known exploited, then likely exploited (EPSS 10% or more),
then CVSS.

## Known gap

Signalith files HEC events whose sourcetype it has no parser for under the **Other** data
model. Until Signalith maps `vigil:scan` to **Vulnerabilities**, Vigil's events are found
with `sourcetype=vigil:scan` rather than on the Vulnerabilities page. That change belongs
in Signalith and is tracked on the [roadmap](roadmap.md).
