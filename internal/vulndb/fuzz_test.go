// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package vulndb

import (
	"bytes"
	"context"
	"testing"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// The parsers below read data downloaded from the internet or copied from
// a mirror: none may panic or hang on anything.

func FuzzNVDPage(f *testing.F) {
	f.Add(readFixture(f, "nvd-full.json"))
	f.Add(readFixture(f, "nvd-incremental.json"))
	f.Add([]byte(`{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-1","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:x\\:y:z:1"}]}]}]}}]}`))
	f.Add([]byte(`{"a":[[[[{}]]]],"vulnerabilities":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		n := 0
		_, seen, err := parseNVD(bytes.NewReader(b), func(it nvdItem) error {
			n++
			for _, k := range it.Keys {
				if len(it.Products[k]) == 0 {
					t.Fatalf("product %q with no criteria", k)
				}
			}
			return nil
		})
		if err == nil && n > seen {
			t.Fatalf("%d items from %d records", n, seen)
		}
	})
}

func FuzzEPSS(f *testing.F) {
	f.Add(readFixture(f, "epss.csv"))
	f.Add(gz(f, readFixture(f, "epss.csv")))
	f.Add([]byte("#score_date:\ncve,epss\nCVE-2024-0001,NaN,0.5\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		rows, _, err := parseEPSS(bytes.NewReader(b))
		if err != nil {
			return
		}
		for i, r := range rows {
			if i > 0 && rows[i-1].key >= r.key {
				t.Fatal("rows not sorted and unique")
			}
			if !(r.score >= 0 && r.score <= 1 && r.pct >= 0 && r.pct <= 1) {
				t.Fatalf("score out of range: %+v", r)
			}
		}
	})
}

func FuzzOSVRecord(f *testing.F) {
	for _, feed := range []string{"Debian:12", "Ubuntu:22.04:LTS", "Red Hat", "Alpine:v3.19"} {
		f.Add(feed, []byte(`{"id":"CVE-2024-6387","affected":[{"package":{"name":"openssh","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.2p1-2+deb12u3"},{"last_affected":"1:9.0"}]}]}]}`), "1:9.2p1-2")
	}
	f.Add("Alpine:v3.19", []byte(`{"id":"ALPINE-CVE-2024-6387","affected":[{"package":{"name":"openssh","ecosystem":"Alpine:v3.19"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9.6_p1-r0"}]}]}]}`), "9.5_p1-r0")
	f.Fuzz(func(t *testing.T, feed string, rec []byte, version string) {
		ids := map[string][2]string{"Debian:12": {"debian", "12"}, "Ubuntu:22.04:LTS": {"ubuntu", "22.04"}, "Red Hat": {"rhel", "9"}, "Alpine:v3.19": {"alpine", "3.19"}}
		id, ok := ids[feed]
		if !ok {
			id = ids["Debian:12"]
		}
		e, _ := EcosystemFor(id[0], id[1])
		x := NewOSVIndex(e)
		if x.Add(rec) != nil {
			return
		}
		for _, v := range x.Match([]model.Package{{Name: "openssh", Source: "openssh", Version: version, Format: e.Kind}}) {
			if v.Fixed == "" || e.Compare(version, v.Fixed) >= 0 {
				t.Fatalf("reported %+v for installed %q", v, version)
			}
		}
	})
}

func FuzzCVRF(f *testing.F) {
	f.Add(readFixture(f, "msrc/2024-Oct.json"))
	f.Add(readFixture(f, "msrc/2024-Nov.json"))
	f.Add([]byte(`{"ProductTree":{"Branch":[{"Items":[{"Items":[{"Items":[]}]}]}]},"Vulnerability":[{"CVE":"CVE-2024-0001","Threats":[{"Type":"x"}],"Remediations":[{"Type":2,"Description":{"Value":"KB1234567"},"FixedBuild":"1.2.3.4","ProductID":["1"]}]}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		rows, _, err := parseCVRF(b, "2024-Nov")
		if err != nil {
			return
		}
		for name, rs := range rows {
			for _, r := range rs {
				if r.KB == "" || (r.Build != "" && !buildRe.MatchString(r.Build)) || name == "" {
					t.Fatalf("bad row %q %+v", name, r)
				}
			}
		}
	})
}

func FuzzOSVZip(f *testing.F) {
	f.Add(osvZip(f, "Debian:12"))
	f.Add([]byte("PK\x05\x06" + string(make([]byte, 18))))
	f.Fuzz(func(t *testing.T, b []byte) {
		e, _ := EcosystemFor("debian", "12")
		_, _ = ReadOSVZipAll(context.Background(), bytes.NewReader(b), int64(len(b)), []Ecosystem{e})
	})
}
