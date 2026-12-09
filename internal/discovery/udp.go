// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
	"github.com/jrsamsanchez/vigil/internal/scope"
)

// UDP has no handshake, so a port only counts as open when the service
// answers a request in its own protocol. Each probe below is a single
// read-only question that the protocol expects from any client; none is an
// amplification request (such as NTP monlist), and none sends credentials
// unless the operator listed SNMP communities to try.
type udpProbe func(t scope.Target, port int, opt Options) (req []byte, parse func([]byte, *model.Service) string)

var udpProbes = map[int]udpProbe{
	53:    udpDNS,
	123:   udpNTP,
	137:   udpNetBIOS,
	161:   udpSNMP,
	623:   udpIPMI,
	1900:  udpSSDP,
	5060:  udpSIP,
	11211: udpMemcached,
}

// UDPPorts are the UDP services Vigil asks by default.
var UDPPorts = []int{53, 123, 137, 161, 623, 1900, 5060, 11211}

// ParseUDPPorts reads "default", "off" or a list of ports that have a
// UDP probe.
func ParseUDPPorts(s string) ([]int, error) {
	switch strings.TrimSpace(s) {
	case "", "default", "top":
		return UDPPorts, nil
	case "off", "none":
		return nil, nil
	}
	ps, err := ParsePorts(s)
	if err != nil {
		return nil, err
	}
	for _, p := range ps {
		if _, ok := udpProbes[p]; !ok {
			return nil, fmt.Errorf("UDP port %d: Vigil has no probe for it (it knows %v)", p, UDPPorts)
		}
	}
	return ps, nil
}

// probeUDP asks one UDP service and reports it when it answers.
func probeUDP(ctx context.Context, t scope.Target, port int, opt Options) (model.Service, bool) {
	p, ok := udpProbes[port]
	if !ok {
		return model.Service{}, false
	}
	svc := model.Service{Host: hostLabel(t), IP: t.Addr.String(), Port: port, Protocol: "udp"}
	addr := netip.AddrPortFrom(t.Addr, uint16(port)).String()
	reqs := [][]byte{}
	parses := []func([]byte, *model.Service) string{}
	if port == 161 {
		for _, c := range opt.SNMPCommunities {
			reqs = append(reqs, snmpV2Get(c))
			parses = append(parses, parseSNMPv2)
		}
	}
	req, parse := p(t, port, opt)
	reqs, parses = append(reqs, req), append(parses, parse)
	for i, req := range reqs {
		conn, err := opt.Pace.DialContext(ctx, "udp", addr)
		if err != nil {
			return model.Service{}, false
		}
		_ = conn.SetDeadline(time.Now().Add(opt.BannerTimeout))
		_, _ = conn.Write(req)
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		conn.Close()
		if err != nil || n == 0 {
			continue
		}
		if line := parses[i](buf[:n], &svc); line != "" {
			svc.Banner = line
			if i < len(opt.SNMPCommunities) {
				// The community worked: the version 3 question adds nothing.
				svc.SetFact("snmp.community", opt.SNMPCommunities[i])
			}
			return svc, true
		}
	}
	return model.Service{}, false
}

// DNS: ask version.bind (CHAOS TXT) with recursion desired, which also
// shows whether the server offers recursion to this scanner.
func udpDNS(scope.Target, int, Options) ([]byte, func([]byte, *model.Service) string) {
	q := []byte{0x56, 0x49, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	q = append(q, 7)
	q = append(q, "version"...)
	q = append(q, 4)
	q = append(q, "bind"...)
	q = append(q, 0, 0, 16, 0, 3) // TXT, CHAOS
	return q, parseDNS
}

func parseDNS(b []byte, svc *model.Service) string {
	if len(b) < 12 || b[0] != 0x56 || b[1] != 0x49 || b[2]&0x80 == 0 {
		return ""
	}
	if b[3]&0x80 != 0 {
		svc.SetFact("dns.recursion", "available")
	}
	ancount := binary.BigEndian.Uint16(b[6:])
	i := 12
	i = skipName(b, i) + 4 // question
	for a := 0; a < int(ancount) && i > 0 && i+10 <= len(b); a++ {
		i = skipName(b, i)
		if i < 0 || i+10 > len(b) {
			break
		}
		typ := binary.BigEndian.Uint16(b[i:])
		rdlen := int(binary.BigEndian.Uint16(b[i+8:]))
		i += 10
		if i+rdlen > len(b) {
			break
		}
		if typ == 16 && rdlen > 1 {
			l := int(b[i])
			if 1+l <= rdlen {
				return "DNS version.bind: " + clean(b[i+1:i+1+l])
			}
		}
		i += rdlen
	}
	return "DNS rcode=" + strconv.Itoa(int(b[3]&0x0f))
}

func skipName(b []byte, i int) int {
	for i >= 0 && i < len(b) {
		l := int(b[i])
		switch {
		case l == 0:
			return i + 1
		case l&0xc0 == 0xc0:
			return i + 2
		}
		i += l + 1
	}
	return -1
}

// NTP: a mode 6 READVAR asks the server to describe itself (version and
// system). Servers that answer it to anyone can be misused for small
// reflection, which a check reports.
func udpNTP(scope.Target, int, Options) ([]byte, func([]byte, *model.Service) string) {
	return []byte{0x16, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0}, parseNTP
}

func parseNTP(b []byte, svc *model.Service) string {
	if len(b) < 12 || b[0]&0x07 != 6 || b[1]&0x80 == 0 {
		return ""
	}
	svc.SetFact("ntp.mode6", "answered")
	n := int(binary.BigEndian.Uint16(b[10:]))
	data := b[12:]
	if n < len(data) {
		data = data[:n]
	}
	vars := clean(data)
	if len(vars) > 1000 {
		vars = vars[:1000]
	}
	svc.SetFact("ntp.readvar", vars)
	var out []string
	for _, kv := range strings.Split(vars, ",") {
		kv = strings.TrimSpace(kv)
		if strings.HasPrefix(kv, "version=") || strings.HasPrefix(kv, "system=") {
			out = append(out, kv)
		}
	}
	if len(out) == 0 {
		return "NTP mode6"
	}
	return "NTP " + strings.Join(out, " ")
}

// NetBIOS: a node status request for "*", which Windows and Samba answer
// with the machine's names.
func udpNetBIOS(scope.Target, int, Options) ([]byte, func([]byte, *model.Service) string) {
	q := []byte{0x56, 0x49, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20}
	name := []byte("*\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	for _, c := range name {
		q = append(q, 'A'+c>>4, 'A'+c&0x0f)
	}
	q = append(q, 0, 0, 0x21, 0, 1)
	return q, parseNetBIOS
}

func parseNetBIOS(b []byte, svc *model.Service) string {
	if len(b) < 57 || b[0] != 0x56 || b[1] != 0x49 {
		return ""
	}
	i := skipName(b, 12)
	if i < 0 || i+11 > len(b) {
		return ""
	}
	i += 10 // type, class, ttl, rdlength
	count := int(b[i])
	i++
	var name, group string
	for k := 0; k < count && i+18 <= len(b); k++ {
		n := strings.TrimSpace(clean(b[i : i+15]))
		suffix, flags := b[i+15], binary.BigEndian.Uint16(b[i+16:])
		if suffix == 0 {
			if flags&0x8000 != 0 {
				if group == "" {
					group = n
				}
			} else if name == "" {
				name = n
			}
		}
		i += 18
	}
	if name == "" && group == "" {
		return ""
	}
	if name != "" {
		svc.SetFact("netbios.name", name)
	}
	if group != "" {
		svc.SetFact("netbios.domain", group)
	}
	return "NetBIOS name=" + name + " group=" + group
}

// SNMP: an SNMPv3 engine discovery request, which agents answer without
// credentials with their engine ID (naming the vendor).
func udpSNMP(scope.Target, int, Options) ([]byte, func([]byte, *model.Service) string) {
	usm := ber(0x30, ber(0x04, nil), berInt(0), berInt(0), ber(0x04, nil), ber(0x04, nil), ber(0x04, nil))
	header := ber(0x30, berInt(0x5649), berInt(65507), ber(0x04, []byte{0x04}), berInt(3))
	pdu := ber(0xa0, berInt(0x5649), berInt(0), berInt(0), ber(0x30))
	scoped := ber(0x30, ber(0x04, nil), ber(0x04, nil), pdu)
	return ber(0x30, berInt(3), header, ber(0x04, usm), scoped), parseSNMPv3
}

func parseSNMPv3(b []byte, svc *model.Service) string {
	msg, ok := berChildren(b)
	if !ok || len(msg) < 3 || msg[0].tag != 0x02 || berIntVal(msg[0].val) != 3 || msg[2].tag != 0x04 {
		return ""
	}
	usm, ok := berList(msg[2].val)
	if !ok || len(usm) != 1 {
		return ""
	}
	fields, ok := berList(usm[0].val)
	if !ok || len(fields) < 1 || fields[0].tag != 0x04 || len(fields[0].val) < 5 {
		return ""
	}
	id := fields[0].val
	ent := binary.BigEndian.Uint32(id) &^ 0x80000000
	svc.SetFact("snmp.v3", "answered")
	line := fmt.Sprintf("SNMPv3 engine enterprise=%d", ent)
	if v, ok := snmpVendors[ent]; ok {
		line += " vendor=" + v
	}
	return line
}

var snmpVendors = map[uint32]string{
	9: "Cisco", 11: "HP", 311: "Microsoft", 674: "Dell", 2011: "Huawei", 2636: "Juniper",
	4526: "Netgear", 6876: "VMware", 8072: "Net-SNMP", 12356: "Fortinet", 14988: "MikroTik",
	25461: "Palo Alto Networks", 41112: "Ubiquiti", 3375: "F5", 6574: "Synology", 24681: "QNAP",
}

// snmpV2Get asks sysDescr.0 with a community the operator listed.
func snmpV2Get(community string) []byte {
	oid := []byte{0x2b, 6, 1, 2, 1, 1, 1, 0} // 1.3.6.1.2.1.1.1.0
	vb := ber(0x30, ber(0x30, ber(0x06, oid), []byte{0x05, 0x00}))
	pdu := ber(0xa0, berInt(0x5649), berInt(0), berInt(0), vb)
	return ber(0x30, berInt(1), ber(0x04, []byte(community)), pdu)
}

func parseSNMPv2(b []byte, svc *model.Service) string {
	msg, ok := berChildren(b)
	if !ok || len(msg) < 3 || msg[2].tag != 0xa2 {
		return ""
	}
	pdu, ok := berList(msg[2].val)
	if !ok || len(pdu) < 4 || berIntVal(pdu[1].val) != 0 {
		return ""
	}
	vbl, ok := berList(pdu[3].val)
	if !ok || len(vbl) < 1 {
		return ""
	}
	vb, ok := berList(vbl[0].val)
	if !ok || len(vb) < 2 || vb[1].tag != 0x04 {
		return ""
	}
	d := clean(vb[1].val)
	if len(d) > 300 {
		d = d[:300]
	}
	return "SNMP sysDescr: " + strings.ReplaceAll(d, "\n", " ")
}

type berTLV struct {
	tag byte
	val []byte
}

func ber(tag byte, parts ...[]byte) []byte {
	var v []byte
	for _, p := range parts {
		v = append(v, p...)
	}
	out := []byte{tag}
	switch n := len(v); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, v...)
}

func berInt(v int) []byte {
	b := []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	for len(b) > 1 && b[0] == 0 && b[1]&0x80 == 0 {
		b = b[1:]
	}
	return ber(0x02, b)
}

func berIntVal(b []byte) int {
	v := 0
	for _, c := range b {
		v = v<<8 | int(c)
	}
	return v
}

// berChildren reads the TLVs inside the first TLV of b.
func berChildren(b []byte) ([]berTLV, bool) {
	top, _, ok := berRead(b)
	if !ok {
		return nil, false
	}
	return berList(top.val)
}

// berList reads consecutive TLVs.
func berList(v []byte) ([]berTLV, bool) {
	var out []berTLV
	for len(v) > 0 {
		t, n, ok := berRead(v)
		if !ok {
			return nil, false
		}
		out = append(out, t)
		v = v[n:]
	}
	return out, true
}

func berRead(b []byte) (berTLV, int, bool) {
	if len(b) < 2 {
		return berTLV{}, 0, false
	}
	l, h := int(b[1]), 2
	if l&0x80 != 0 {
		k := l & 0x7f
		if k == 0 || k > 3 || len(b) < 2+k {
			return berTLV{}, 0, false
		}
		l = 0
		for _, c := range b[2 : 2+k] {
			l = l<<8 | int(c)
		}
		h += k
	}
	if h+l > len(b) {
		return berTLV{}, 0, false
	}
	return berTLV{tag: b[0], val: b[h : h+l]}, h + l, true
}

// IPMI: Get Channel Authentication Capabilities over RMCP, the first
// message of every IPMI session. The answer says which logins the BMC
// allows and whether it speaks IPMI 2.0.
func udpIPMI(scope.Target, int, Options) ([]byte, func([]byte, *model.Service) string) {
	return []byte{0x06, 0x00, 0xff, 0x07, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x09,
		0x20, 0x18, 0xc8, 0x81, 0x00, 0x38, 0x8e, 0x04, 0xb5}, parseIPMI
}

func parseIPMI(b []byte, svc *model.Service) string {
	if len(b) < 28 || b[0] != 0x06 || b[3] != 0x07 || b[19] != 0x38 || b[20] != 0 {
		return ""
	}
	auth, status, ext := b[22], b[23], b[24]
	v := "1.5"
	if auth&0x80 != 0 && ext&0x02 != 0 {
		v = "2.0"
	}
	svc.SetFact("ipmi.version", v)
	if status&0x01 != 0 {
		svc.SetFact("ipmi.anonymous", "enabled")
	}
	if status&0x02 != 0 {
		svc.SetFact("ipmi.null_user", "enabled")
	}
	if auth&0x01 != 0 {
		svc.SetFact("ipmi.auth_none", "enabled")
	}
	return "IPMI version=" + v
}

// SSDP: a unicast M-SEARCH, which UPnP devices answer with their server
// string.
func udpSSDP(t scope.Target, port int, _ Options) ([]byte, func([]byte, *model.Service) string) {
	req := "M-SEARCH * HTTP/1.1\r\nHOST: " + net.JoinHostPort(t.Addr.String(), strconv.Itoa(port)) +
		"\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n"
	return []byte(req), func(b []byte, svc *model.Service) string {
		s := clean(b)
		if !strings.HasPrefix(s, "HTTP/1.1 200") {
			return ""
		}
		svc.SetFact("ssdp", "answered")
		return "SSDP SERVER: " + header(s, "server")
	}
}

// SIP: an OPTIONS request, which SIP servers answer with their name.
func udpSIP(t scope.Target, port int, _ Options) ([]byte, func([]byte, *model.Service) string) {
	host := net.JoinHostPort(t.Addr.String(), strconv.Itoa(port))
	req := "OPTIONS sip:vigil@" + host + " SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP vigil.invalid;branch=z9hG4bK-vigil\r\n" +
		"Max-Forwards: 70\r\nFrom: <sip:vigil@vigil.invalid>;tag=vigil\r\nTo: <sip:vigil@" + host + ">\r\n" +
		"Call-ID: vigil-scan@vigil.invalid\r\nCSeq: 1 OPTIONS\r\nAccept: application/sdp\r\nContent-Length: 0\r\n\r\n"
	return []byte(req), func(b []byte, _ *model.Service) string {
		s := clean(b)
		if !strings.HasPrefix(s, "SIP/2.0 ") {
			return ""
		}
		if ua := header(s, "user-agent"); ua != "" {
			return "SIP User-Agent: " + ua
		}
		if sv := header(s, "server"); sv != "" {
			return "SIP Server: " + sv
		}
		return "SIP " + firstLine(s)
	}
}

// memcached: "version" over UDP. A server that answers UDP can be misused
// for large reflection attacks, which a check reports.
func udpMemcached(scope.Target, int, Options) ([]byte, func([]byte, *model.Service) string) {
	return []byte("\x56\x49\x00\x00\x00\x01\x00\x00version\r\n"), func(b []byte, svc *model.Service) string {
		if len(b) < 8 || !bytes.HasPrefix(b[8:], []byte("VERSION ")) {
			return ""
		}
		svc.SetFact("memcached.udp", "answered")
		return "memcached UDP version=" + strings.TrimPrefix(clean(b[8:]), "VERSION ")
	}
}

func header(s, name string) string {
	for _, l := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}
