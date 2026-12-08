// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/jrsamsanchez/vigil/internal/scope"
)

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return f[host], nil
}

func addrs(t *testing.T, ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestCompress(t *testing.T) {
	var all []netip.Addr
	for a := netip.MustParseAddr("10.0.0.0"); a.Compare(netip.MustParseAddr("10.0.1.255")) <= 0; a = a.Next() {
		all = append(all, a)
	}
	cases := []struct {
		in   []netip.Addr
		want string
	}{
		{all, "10.0.0.0/23"},
		{all[1:], "10.0.0.1 10.0.0.2/31 10.0.0.4/30 10.0.0.8/29 10.0.0.16/28 10.0.0.32/27 10.0.0.64/26 10.0.0.128/25 10.0.1.0/24"},
		{addrs(t, "10.0.0.5", "10.0.0.9"), "10.0.0.5 10.0.0.9"},
		{addrs(t, "10.0.0.6", "10.0.0.7", "10.0.0.8"), "10.0.0.6/31 10.0.0.8"},
		{addrs(t, "255.255.255.254", "255.255.255.255"), "255.255.255.254/31"},
		{addrs(t, "2001:db8::", "2001:db8::1", "2001:db8::2", "2001:db8::3"), "2001:db8::/126"},
		{nil, ""},
	}
	for _, c := range cases {
		if got := strings.Join(Compress(c.in), " "); got != c.want {
			t.Errorf("Compress(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestCompressCoversExactly(t *testing.T) {
	in := addrs(t, "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.9", "192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.200")
	allow, _ := scope.New(Compress(in), nil)
	ts, err := allow.Expand(context.Background(), nil, Compress(in))
	if err != nil {
		t.Fatal(err)
	}
	var got []netip.Addr
	for _, x := range ts {
		got = append(got, x.Addr)
	}
	if !slices.Equal(got, in) {
		t.Fatalf("got %v, want %v", got, in)
	}
}

func mustPrefixes(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestPlanAlone(t *testing.T) {
	allow, _ := scope.New([]string{"10.0.0.0/16"}, []string{"example.com"})
	// No scanners: one part, the targets as given, run by the server.
	got, err := Plan(context.Background(), allow, fakeResolver{}, []string{"10.0.0.0/24", "host.example.com"}, Auto, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !slices.Equal(got[0].Workers, []string{Local}) || !slices.Equal(got[0].Targets, []string{"10.0.0.0/24", "host.example.com"}) {
		t.Fatalf("got %+v", got)
	}
	// A scanner picked by hand gets everything.
	got, _ = Plan(context.Background(), allow, nil, []string{"10.0.0.0/24"}, "s1", []Worker{{ID: "s1"}}, true)
	if len(got) != 1 || got[0].Workers[0] != "s1" {
		t.Fatalf("got %+v", got)
	}
	if _, err := Plan(context.Background(), allow, nil, []string{"10.0.0.0/24"}, "gone", []Worker{{ID: "s1"}}, true); err == nil {
		t.Fatal("a removed scanner was accepted")
	}
}

func TestPlanZonesAndPool(t *testing.T) {
	allow, _ := scope.New([]string{"10.0.0.0/16", "192.168.0.0/24"}, []string{"*.example.com"})
	workers := []Worker{
		{ID: "plant", Networks: mustPrefixes("10.0.5.0/24")},
		{ID: "plant2", Networks: mustPrefixes("10.0.5.0/24")},
		{ID: "lab", Networks: mustPrefixes("10.0.0.0/16")}, // less specific than plant's
		{ID: "pool1"},
	}
	r := fakeResolver{"hmi.example.com": addrs(t, "10.0.5.20"), "web.example.com": addrs(t, "192.168.0.10")}
	got, err := Plan(context.Background(), allow, r, []string{"10.0.5.0/24", "10.0.6.1", "192.168.0.0/24", "hmi.example.com", "web.example.com"}, Auto, workers, true)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string][]string{}
	for _, p := range got {
		k := strings.Join(p.Workers, ",")
		by[k] = append(by[k], p.Targets...)
	}
	if want := []string{"10.0.5.0/26", "10.0.5.64/26", "10.0.5.128/26", "10.0.5.192/26", "hmi.example.com"}; !sameSet(by["plant,plant2"], want) {
		t.Errorf("plant zone: %v", by["plant,plant2"])
	}
	if !sameSet(by["lab"], []string{"10.0.6.1"}) {
		t.Errorf("lab zone: %v", by["lab"])
	}
	if want := []string{"192.168.0.0/26", "192.168.0.64/26", "192.168.0.128/26", "192.168.0.192/26", "web.example.com"}; !sameSet(by["local,pool1"], want) {
		t.Errorf("pool: %v", by["local,pool1"])
	}
	if len(by) != 3 {
		t.Errorf("groups: %v", by)
	}
}

func TestPlanNobodyForAddress(t *testing.T) {
	allow, _ := scope.New([]string{"10.0.0.0/16"}, nil)
	workers := []Worker{{ID: "z", Networks: mustPrefixes("10.0.5.0/24")}}
	if _, err := Plan(context.Background(), allow, nil, []string{"10.0.5.1"}, Auto, workers, false); err != nil {
		t.Fatalf("zone address: %v", err)
	}
	_, err := Plan(context.Background(), allow, nil, []string{"10.0.6.1"}, Auto, workers, false)
	if err == nil || !strings.Contains(err.Error(), "outside every scanner") {
		t.Fatalf("got %v", err)
	}
	if _, err := Plan(context.Background(), allow, nil, []string{"10.1.0.1"}, Auto, workers, true); err == nil {
		t.Fatal("out of scope accepted")
	}
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}
