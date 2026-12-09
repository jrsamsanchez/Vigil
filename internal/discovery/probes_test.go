// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/jrsamsanchez/vigil/internal/model"
	"github.com/jrsamsanchez/vigil/internal/scope"
)

// serve runs probe against a fake server that reads the request and
// writes reply.
func serve(t *testing.T, probe protocolProbe, reply []byte, check func(req []byte)) (string, *model.Service) {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		_ = server.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		n, _ := server.Read(buf)
		if check != nil {
			check(buf[:n])
		}
		_, _ = server.Write(reply)
		_, _ = io.Copy(io.Discard, server)
	}()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	svc := &model.Service{}
	line := probe(client, svc)
	client.Close()
	return line, svc
}

func TestProbeMemcachedAndZooKeeper(t *testing.T) {
	if line, _ := serve(t, probeMemcached, []byte("VERSION 1.6.21\r\n"), nil); line != "VERSION 1.6.21" {
		t.Errorf("memcached: %q", line)
	}
	if line, _ := serve(t, probeZooKeeper, []byte("Zookeeper version: 3.8.1-74db005, built on 2023-01-25\nMode: standalone\n"), nil); !strings.HasPrefix(line, "Zookeeper version: 3.8.1") {
		t.Errorf("zookeeper: %q", line)
	}
}

func TestProbePostgres(t *testing.T) {
	line, _ := serve(t, probePostgres, []byte("N"), func(req []byte) {
		if binary.BigEndian.Uint32(req[4:]) != 80877103 {
			t.Errorf("not an SSLRequest: %x", req)
		}
	})
	if line != "PostgreSQL SSLRequest answer=N" {
		t.Errorf("%q", line)
	}
}

func TestProbeMSSQL(t *testing.T) {
	// VERSION 15.0.2000.5, ENCRYPTION off.
	payload := []byte{0x00, 0x00, 0x0b, 0x00, 0x06, 0x01, 0x00, 0x11, 0x00, 0x01, 0xff, 15, 0, 0x07, 0xd0, 0, 5, 0}
	pkt := append([]byte{0x04, 0x01, 0, byte(8 + len(payload)), 0, 0, 1, 0}, payload...)
	line, svc := serve(t, probeMSSQL, pkt, nil)
	if line != "MSSQL prelogin version=15.0.2000 encryption=off" || svc.Fact("mssql.encryption") != "off" {
		t.Errorf("%q", line)
	}
}

func TestProbeRDP(t *testing.T) {
	cc := []byte{0x03, 0, 0, 0x13, 0x0e, 0xd0, 0, 0, 0x12, 0x34, 0}
	ok := append(append([]byte{}, cc...), 0x02, 0, 0x08, 0, 0x01, 0, 0, 0)  // selected TLS
	nla := append(append([]byte{}, cc...), 0x03, 0, 0x08, 0, 0x05, 0, 0, 0) // HYBRID_REQUIRED
	if line, svc := serve(t, probeRDP, ok, nil); line != "RDP negotiation selected=1" || svc.Fact("rdp.nla") != "not-required" {
		t.Errorf("tls: %q %v", line, svc.Facts)
	}
	if line, svc := serve(t, probeRDP, nla, nil); line != "RDP negotiation failure=hybrid-required" || svc.Fact("rdp.nla") != "required" {
		t.Errorf("nla: %q %v", line, svc.Facts)
	}
}

func TestProbeAMQP(t *testing.T) {
	table := []byte{}
	add := func(k, v string) {
		table = append(table, byte(len(k)))
		table = append(table, k...)
		table = append(table, 'S')
		table = binary.BigEndian.AppendUint32(table, uint32(len(v)))
		table = append(table, v...)
	}
	table = append(table, 12)
	table = append(table, "capabilities"...)
	table = append(table, 'F', 0, 0, 0, 0)
	add("product", "RabbitMQ")
	add("version", "3.12.1")
	p := []byte{0, 10, 0, 10, 0, 9}
	p = binary.BigEndian.AppendUint32(p, uint32(len(table)))
	p = append(p, table...)
	frame := []byte{1, 0, 0}
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(p)))
	frame = append(append(frame, p...), 0xce)
	if line, _ := serve(t, probeAMQP, frame, nil); line != "AMQP product=RabbitMQ version=3.12.1" {
		t.Errorf("%q", line)
	}
}

func TestProbeMQTT(t *testing.T) {
	if line, svc := serve(t, probeMQTT, []byte{0x20, 0x02, 0x00, 0x00}, nil); line != "MQTT CONNACK return=0" || svc.Fact("mqtt.connack") != "0" {
		t.Errorf("%q", line)
	}
}

func TestProbeX11(t *testing.T) {
	vendor := "The X.Org Foundation"
	more := make([]byte, 32)
	binary.LittleEndian.PutUint32(more, 12101004)
	binary.LittleEndian.PutUint16(more[16:], uint16(len(vendor)))
	more = append(more, vendor...)
	for len(more)%4 != 0 {
		more = append(more, 0)
	}
	head := []byte{1, 0, 11, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint16(head[6:], uint16(len(more)/4))
	line, svc := serve(t, probeX11, append(head, more...), nil)
	if line != "X11 vendor=The X.Org Foundation release=12101004 open" || svc.Fact("x11.access") != "open" {
		t.Errorf("%q", line)
	}
}

func TestProbeMongo(t *testing.T) {
	doc := bsonDoc(bsonString("version", "6.0.5"), bsonInt("ok", 1))
	msg := make([]byte, 16)
	binary.LittleEndian.PutUint32(msg[12:], 2013)
	msg = append(msg, 0, 0, 0, 0, 0)
	msg = append(msg, doc...)
	binary.LittleEndian.PutUint32(msg, uint32(len(msg)))
	line, _ := serve(t, probeMongo, msg, func(req []byte) {
		if !strings.Contains(string(req), "buildInfo") {
			t.Errorf("not buildInfo: %q", req)
		}
	})
	if line != "MongoDB buildInfo version=6.0.5" {
		t.Errorf("%q", line)
	}
	if v, ok := BSONNumber(doc, "ok"); !ok || v != 1 {
		t.Errorf("ok: %v %v", v, ok)
	}
}

func utf16le(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// ntlmChallenge builds a CHALLENGE message as Windows Server 2019 sends it.
func ntlmChallenge() []byte {
	var av []byte
	for _, p := range []struct {
		id uint16
		v  string
	}{{2, "CORP"}, {1, "FS01"}, {4, "corp.example"}, {3, "fs01.corp.example"}} {
		v := utf16le(p.v)
		av = binary.LittleEndian.AppendUint16(av, p.id)
		av = binary.LittleEndian.AppendUint16(av, uint16(len(v)))
		av = append(av, v...)
	}
	av = append(av, 0, 0, 0, 0)
	m := make([]byte, 56)
	copy(m, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(m[8:], 2)
	binary.LittleEndian.PutUint32(m[20:], 0x02000000|0x00800000)
	binary.LittleEndian.PutUint16(m[40:], uint16(len(av)))
	binary.LittleEndian.PutUint16(m[42:], uint16(len(av)))
	binary.LittleEndian.PutUint32(m[44:], 56)
	m[48], m[49] = 10, 0
	binary.LittleEndian.PutUint16(m[50:], 17763)
	return append(m, av...)
}

func TestProbeSMB(t *testing.T) {
	neg := make([]byte, 64+65)
	copy(neg, "\xfeSMB")
	binary.LittleEndian.PutUint16(neg[64:], 65)
	binary.LittleEndian.PutUint16(neg[66:], 0x01) // signing enabled, not required
	binary.LittleEndian.PutUint16(neg[68:], 0x0302)
	setup := make([]byte, 64+8)
	copy(setup, "\xfeSMB")
	binary.LittleEndian.PutUint32(setup[8:], 0xc0000016)
	setup = append(setup, spnegoNTLM(ntlmChallenge())...) // framing differs; the parser searches
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		buf := make([]byte, 4096)
		_, _ = server.Read(buf)
		_, _ = server.Write(netbios(neg))
		n, _ := server.Read(buf)
		if !strings.Contains(string(buf[:n]), "NTLMSSP\x00\x01") {
			t.Errorf("no NTLM NEGOTIATE in session setup")
		}
		_, _ = server.Write(netbios(setup))
	}()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	svc := &model.Service{}
	line := probeSMB(client, svc)
	want := "SMB dialect=3.0.2 signing=not-required\nNTLM os=10.0.17763 name=FS01 domain=CORP dns_name=fs01.corp.example dns_domain=corp.example"
	if line != want {
		t.Errorf("got  %q\nwant %q", line, want)
	}
	if svc.OS != "Windows 10 1809 or Server 2019" || svc.Fact("windows.build") != "10.0.17763" || svc.Fact("smb.signing") != "not-required" {
		t.Errorf("facts: %q %v", svc.OS, svc.Facts)
	}
}

func TestUDPParsers(t *testing.T) {
	// DNS: version.bind answered, recursion available.
	q, parse := udpDNS(scope.Target{}, 53, Options{})
	resp := append([]byte{}, q...)
	resp[2], resp[3] = 0x85, 0x80 // QR AA RD, RA
	resp[7] = 1                   // one answer
	resp = append(resp, 0xc0, 0x0c, 0, 16, 0, 3, 0, 0, 0, 0)
	txt := "9.18.24-1-Debian"
	resp = append(resp, 0, byte(len(txt)+1), byte(len(txt)))
	resp = append(resp, txt...)
	svc := &model.Service{}
	if line := parse(resp, svc); line != "DNS version.bind: 9.18.24-1-Debian" || svc.Fact("dns.recursion") != "available" {
		t.Errorf("dns: %q %v", line, svc.Facts)
	}

	// SNMPv3 report with a Cisco engine ID.
	engine := []byte{0x80, 0, 0, 9, 3, 0, 1, 2, 3, 4, 5, 6}
	usm := ber(0x30, ber(0x04, engine), berInt(1), berInt(2), ber(0x04, nil), ber(0x04, nil), ber(0x04, nil))
	msg := ber(0x30, berInt(3), ber(0x30, berInt(1), berInt(65507), ber(0x04, []byte{0}), berInt(3)), ber(0x04, usm), ber(0x30))
	svc = &model.Service{}
	if line := parseSNMPv3(msg, svc); line != "SNMPv3 engine enterprise=9 vendor=Cisco" {
		t.Errorf("snmp: %q", line)
	}

	// SNMPv2c sysDescr.
	vb := ber(0x30, ber(0x30, ber(0x06, []byte{0x2b, 6, 1, 2, 1, 1, 1, 0}), ber(0x04, []byte("Linux nas 5.10.0 Net-SNMP 5.9"))))
	v2 := ber(0x30, berInt(1), ber(0x04, []byte("public")), ber(0xa2, berInt(1), berInt(0), berInt(0), vb))
	if line := parseSNMPv2(v2, &model.Service{}); line != "SNMP sysDescr: Linux nas 5.10.0 Net-SNMP 5.9" {
		t.Errorf("snmp v2: %q", line)
	}

	// IPMI 2.0 with anonymous login.
	ipmi := []byte{0x06, 0x00, 0xff, 0x07, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
		0x81, 0x1c, 0x63, 0x20, 0x00, 0x38, 0x00, 0x01, 0x97, 0x05, 0x02, 0, 0, 0, 0, 0x00}
	svc = &model.Service{}
	if line := parseIPMI(ipmi, svc); line != "IPMI version=2.0" || svc.Fact("ipmi.anonymous") != "enabled" {
		t.Errorf("ipmi: %q %v", line, svc.Facts)
	}

	// NTP mode 6 READVAR answer.
	data := `version="ntpd 4.2.8p15@1.3728-o", processor="x86_64", system="Linux/5.15.0"`
	ntp := []byte{0x16, 0x82, 0, 1, 0, 0, 0, 0, 0, 0, 0, byte(len(data))}
	ntp = append(ntp, data...)
	svc = &model.Service{}
	if line := parseNTP(ntp, svc); line != `NTP version="ntpd 4.2.8p15@1.3728-o" system="Linux/5.15.0"` || svc.Fact("ntp.mode6") != "answered" {
		t.Errorf("ntp: %q", line)
	}

	// NetBIOS node status with a workstation name and a group.
	nb := []byte{0x56, 0x49, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0x20}
	for i := 0; i < 32; i++ {
		nb = append(nb, 'A')
	}
	nb = append(nb, 0, 0, 0x21, 0, 1, 0, 0, 0, 0, 0, 0x41, 2)
	name := func(n string, flags uint16) {
		b := []byte(n + strings.Repeat(" ", 15-len(n)))
		nb = append(nb, b...)
		nb = append(nb, 0)
		nb = binary.BigEndian.AppendUint16(nb, flags)
	}
	name("WS01", 0x0400)
	name("WORKGROUP", 0x8400)
	svc = &model.Service{}
	if line := parseNetBIOS(nb, svc); line != "NetBIOS name=WS01 group=WORKGROUP" {
		t.Errorf("netbios: %q", line)
	}
}

func TestProbeUDPEndToEnd(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil || !strings.Contains(string(buf[:n]), "version") {
			return
		}
		_, _ = pc.WriteTo([]byte("\x56\x49\x00\x00\x00\x01\x00\x00VERSION 1.6.9\r\n"), addr)
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	udpProbes[port] = udpMemcached
	defer delete(udpProbes, port)
	opt := testOptions()
	opt.Pace = NewPacer(opt)
	svc, ok := probeUDP(context.Background(), scope.Target{Addr: netip.MustParseAddr("127.0.0.1")}, port, opt)
	if !ok || svc.Protocol != "udp" || svc.Banner != "memcached UDP version=1.6.9" || svc.Fact("memcached.udp") != "answered" {
		t.Fatalf("got %v %+v", ok, svc)
	}
}

func TestParseUDPPorts(t *testing.T) {
	if p, err := ParseUDPPorts("off"); err != nil || p != nil {
		t.Error("off")
	}
	if _, err := ParseUDPPorts("53,9999"); err == nil {
		t.Error("accepted a UDP port without a probe")
	}
}

func TestHTTPBodyAndTitle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.25.3")
		_, _ = io.WriteString(w, "<html><head><title> Grafana &amp; Co </title></head><body>hi</body></html>")
	}))
	defer srv.Close()
	tg, port := target(t, srv.Listener.Addr().String())
	opt := testOptions()
	opt.Pace = NewPacer(opt)
	svc, ok := probe(context.Background(), tg, port, opt)
	if !ok || !strings.Contains(svc.Banner, "Server: nginx/1.25.3") || !strings.Contains(svc.Body, "<body>hi") || svc.Title != "Grafana & Co" {
		t.Fatalf("got %+v", svc)
	}
}

func TestPrinterPortsGetNoBytes(t *testing.T) {
	if !silentPort(9100) || silentPort(8080) {
		t.Fatal("silentPort")
	}
}

func FuzzParsers(f *testing.F) {
	f.Add(ntlmChallenge())
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x03})
	f.Fuzz(func(t *testing.T, b []byte) {
		svc := &model.Service{}
		ParseNTLMChallenge(b)
		parseDNS(b, svc)
		parseSNMPv3(b, svc)
		parseSNMPv2(b, svc)
		parseNetBIOS(b, svc)
		parseIPMI(b, svc)
		parseNTP(b, svc)
		parsePrelogin(b)
		parseRDP(b)
		parseAMQPStart(b)
		parseSMB2Negotiate(b)
		bsonLookupString(b, "version")
		BSONNumber(b, "ok")
	})
}
