// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/jrsamsanchez/vigil/internal/fingerprint"
	"github.com/jrsamsanchez/vigil/internal/model"
)

// A protocol probe speaks first to a service that waits for its client,
// using the protocol's own opening message, and describes the answer as a
// line of text that fingerprint rules read (see the data folder of
// internal/fingerprint). Every probe is an opening handshake only: none
// logs in, writes or runs anything, and each closes the connection after
// the server's first answer.
type protocolProbe func(c net.Conn, svc *model.Service) string

var portProbes = map[int]protocolProbe{
	445:   probeSMB,
	1433:  probeMSSQL,
	1883:  probeMQTT,
	2181:  probeZooKeeper,
	3389:  probeRDP,
	5432:  probePostgres,
	5672:  probeAMQP,
	6379:  probeRedis,
	6000:  probeX11,
	6001:  probeX11,
	11211: probeMemcached,
	27017: probeMongo,
	27018: probeMongo,
}

func readSome(c net.Conn, max int) []byte {
	buf := make([]byte, max)
	n, _ := io.ReadAtLeast(c, buf, 1)
	return buf[:n]
}

// readFull reads exactly n bytes, or returns nil.
func readFull(c net.Conn, n int) []byte {
	if n <= 0 || n > 1<<20 {
		return nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil
	}
	return buf
}

func probeMemcached(c net.Conn, _ *model.Service) string {
	if _, err := c.Write([]byte("version\r\n")); err != nil {
		return ""
	}
	return clean(readSome(c, 256))
}

// probeRedis sends PING. Redis closes, without answering, connections
// that look like HTTP, so the generic GET request learns nothing.
func probeRedis(c net.Conn, _ *model.Service) string {
	if _, err := c.Write([]byte("PING\r\n")); err != nil {
		return ""
	}
	line := clean(readSome(c, 256))
	if strings.HasPrefix(line, "+PONG") || strings.HasPrefix(line, "-NOAUTH") || strings.HasPrefix(line, "-DENIED") {
		return "Redis " + line
	}
	return line
}

func probeZooKeeper(c net.Conn, _ *model.Service) string {
	// srvr is the one four-letter command ZooKeeper allows by default.
	if _, err := c.Write([]byte("srvr")); err != nil {
		return ""
	}
	return clean(readSome(c, 1024))
}

func probePostgres(c net.Conn, _ *model.Service) string {
	// SSLRequest: length 8, code 80877103. The server answers S or N.
	if _, err := c.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
		return ""
	}
	b := readSome(c, 1)
	if len(b) == 1 && (b[0] == 'S' || b[0] == 'N') {
		return "PostgreSQL SSLRequest answer=" + string(b)
	}
	return ""
}

// probeMSSQL sends a TDS pre-login packet. SQL Server answers with its
// version before any login.
func probeMSSQL(c net.Conn, svc *model.Service) string {
	// Options: VERSION (offset 11, 6 bytes), ENCRYPTION (offset 17, 1 byte), end.
	payload := []byte{
		0x00, 0x00, 0x0b, 0x00, 0x06,
		0x01, 0x00, 0x11, 0x00, 0x01,
		0xff,
		0, 0, 0, 0, 0, 0,
		0x02, // encryption not supported by this client
	}
	pkt := []byte{0x12, 0x01, 0, 0, 0, 0, 0x01, 0}
	binary.BigEndian.PutUint16(pkt[2:], uint16(8+len(payload)))
	if _, err := c.Write(append(pkt, payload...)); err != nil {
		return ""
	}
	head := readFull(c, 8)
	if head == nil || head[0] != 0x04 {
		return ""
	}
	body := readFull(c, int(binary.BigEndian.Uint16(head[2:]))-8)
	ver, enc, ok := parsePrelogin(body)
	if !ok {
		return ""
	}
	svc.SetFact("mssql.encryption", enc)
	return "MSSQL prelogin version=" + ver + " encryption=" + enc
}

func parsePrelogin(b []byte) (version, encryption string, ok bool) {
	for i := 0; i+5 <= len(b) && b[i] != 0xff; i += 5 {
		off, n := int(binary.BigEndian.Uint16(b[i+1:])), int(binary.BigEndian.Uint16(b[i+3:]))
		if off+n > len(b) {
			return "", "", false
		}
		v := b[off : off+n]
		switch b[i] {
		case 0x00:
			if n >= 4 {
				version = fmt.Sprintf("%d.%d.%d", v[0], v[1], binary.BigEndian.Uint16(v[2:]))
			}
		case 0x01:
			if n >= 1 {
				encryption = map[byte]string{0: "off", 1: "on", 2: "not-supported", 3: "required"}[v[0]]
			}
		}
	}
	return version, encryption, version != ""
}

// probeRDP sends an X.224 connection request asking for TLS without
// Network Level Authentication. The answer says whether the server allows
// that (no NLA) or insists on NLA.
func probeRDP(c net.Conn, svc *model.Service) string {
	req := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x08, 0x00, 0x01, 0, 0, 0}
	if _, err := c.Write(req); err != nil {
		return ""
	}
	head := readFull(c, 4)
	if head == nil || head[0] != 0x03 {
		return ""
	}
	body := readFull(c, int(binary.BigEndian.Uint16(head[2:]))-4)
	line, nla := parseRDP(body)
	if line != "" && nla != "" {
		svc.SetFact("rdp.nla", nla)
	}
	return line
}

func parseRDP(b []byte) (line, nla string) {
	if len(b) < 7 || b[1]&0xf0 != 0xd0 { // X.224 connection confirm
		return "", ""
	}
	if len(b) < 15 {
		// No negotiation answer: an old server with standard RDP security only.
		return "RDP negotiation legacy", "not-required"
	}
	neg := b[7:]
	v := binary.LittleEndian.Uint32(neg[4:8])
	switch neg[0] {
	case 0x02:
		return "RDP negotiation selected=" + strconv.Itoa(int(v)), "not-required"
	case 0x03:
		switch v {
		case 5:
			return "RDP negotiation failure=hybrid-required", "required"
		}
		return "RDP negotiation failure=" + strconv.Itoa(int(v)), ""
	}
	return "RDP negotiation unknown", ""
}

// probeAMQP sends the AMQP 0-9-1 protocol header. Brokers answer with
// Connection.Start, which names the product and version.
func probeAMQP(c net.Conn, _ *model.Service) string {
	if _, err := c.Write([]byte("AMQP\x00\x00\x09\x01")); err != nil {
		return ""
	}
	head := readFull(c, 7)
	if head == nil || head[0] != 1 {
		return ""
	}
	size := int(binary.BigEndian.Uint32(head[3:]))
	if size > 64<<10 {
		return ""
	}
	payload := readFull(c, size)
	props := parseAMQPStart(payload)
	if props == nil {
		return ""
	}
	return "AMQP product=" + strings.ReplaceAll(props["product"], " ", "_") + " version=" + props["version"]
}

func parseAMQPStart(p []byte) map[string]string {
	// class 10, method 10, version-major, version-minor, then a field table.
	if len(p) < 10 || binary.BigEndian.Uint16(p) != 10 || binary.BigEndian.Uint16(p[2:]) != 10 {
		return nil
	}
	n := int(binary.BigEndian.Uint32(p[6:]))
	t := p[10:]
	if n > len(t) {
		return nil
	}
	t = t[:n]
	out := map[string]string{}
	for len(t) > 0 {
		kl := int(t[0])
		if 1+kl+1 > len(t) {
			break
		}
		key := string(t[1 : 1+kl])
		typ := t[1+kl]
		t = t[2+kl:]
		switch typ {
		case 'S':
			if len(t) < 4 {
				return out
			}
			vl := int(binary.BigEndian.Uint32(t))
			if 4+vl > len(t) {
				return out
			}
			out[key] = string(t[4 : 4+vl])
			t = t[4+vl:]
		case 'F':
			if len(t) < 4 {
				return out
			}
			vl := int(binary.BigEndian.Uint32(t))
			if 4+vl > len(t) {
				return out
			}
			t = t[4+vl:]
		case 't', 'b', 'B':
			if len(t) < 1 {
				return out
			}
			t = t[1:]
		case 'I', 'i':
			if len(t) < 4 {
				return out
			}
			t = t[4:]
		default:
			return out // a type this reader does not need
		}
	}
	return out
}

// probeMQTT connects without a user name or password, as any client may,
// and reads whether the broker accepts anonymous clients. It disconnects
// at once without subscribing or publishing.
func probeMQTT(c net.Conn, svc *model.Service) string {
	id := "vigil-scan"
	vh := []byte{0, 4, 'M', 'Q', 'T', 'T', 4, 0x02, 0, 30}
	body := append(vh, byte(len(id)>>8), byte(len(id)))
	body = append(body, id...)
	if _, err := c.Write(append([]byte{0x10, byte(len(body))}, body...)); err != nil {
		return ""
	}
	b := readFull(c, 4)
	if b == nil || b[0] != 0x20 || b[1] != 0x02 {
		return ""
	}
	_, _ = c.Write([]byte{0xe0, 0x00})
	svc.SetFact("mqtt.connack", strconv.Itoa(int(b[3])))
	return "MQTT CONNACK return=" + strconv.Itoa(int(b[3]))
}

// probeX11 sends the X11 connection setup without credentials. The server
// answers whether it lets anyone connect.
func probeX11(c net.Conn, svc *model.Service) string {
	if _, err := c.Write([]byte{'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0}); err != nil {
		return ""
	}
	head := readFull(c, 8)
	if head == nil || head[0] > 2 || binary.LittleEndian.Uint16(head[2:]) != 11 {
		return ""
	}
	more := readFull(c, int(binary.LittleEndian.Uint16(head[6:]))*4)
	switch head[0] {
	case 1:
		svc.SetFact("x11.access", "open")
		vendor := ""
		if len(more) >= 32 {
			vl := int(binary.LittleEndian.Uint16(more[16:]))
			if 32+vl <= len(more) {
				vendor = string(more[32 : 32+vl])
			}
			svc.SetFact("x11.vendor", clean([]byte(vendor)))
			return fmt.Sprintf("X11 vendor=%s release=%d open", clean([]byte(vendor)), binary.LittleEndian.Uint32(more[0:]))
		}
		return "X11 open"
	default:
		svc.SetFact("x11.access", "refused")
		return "X11 refused"
	}
}

// probeMongo asks buildInfo, which MongoDB answers before any login.
func probeMongo(c net.Conn, _ *model.Service) string {
	doc := bsonDoc(bsonInt("buildInfo", 1), bsonString("$db", "admin"))
	reply, ok := mongoCommand(c, doc)
	if !ok {
		return ""
	}
	if v := bsonLookupString(reply, "version"); v != "" {
		return "MongoDB buildInfo version=" + v
	}
	return "MongoDB"
}

// MongoCommand sends one OP_MSG command and returns the reply document.
// Checks use it for read-only commands.
func MongoCommand(c net.Conn, doc []byte) ([]byte, bool) { return mongoCommand(c, doc) }

func mongoCommand(c net.Conn, doc []byte) ([]byte, bool) {
	msg := make([]byte, 16+4+1)
	binary.LittleEndian.PutUint32(msg[4:], 1)     // request id
	binary.LittleEndian.PutUint32(msg[12:], 2013) // OP_MSG
	msg = append(msg, doc...)
	binary.LittleEndian.PutUint32(msg[0:], uint32(len(msg)))
	if _, err := c.Write(msg); err != nil {
		return nil, false
	}
	head := readFull(c, 16)
	if head == nil || binary.LittleEndian.Uint32(head[12:]) != 2013 {
		return nil, false
	}
	n := int(binary.LittleEndian.Uint32(head[0:])) - 16
	body := readFull(c, n)
	if len(body) < 5+5 || body[4] != 0 {
		return nil, false
	}
	return body[5:], true
}

// BSON helpers: just enough to write a command and read a reply.

func bsonDoc(elems ...[]byte) []byte {
	b := []byte{0, 0, 0, 0}
	for _, e := range elems {
		b = append(b, e...)
	}
	b = append(b, 0)
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	return b
}

func bsonInt(k string, v int32) []byte {
	b := append([]byte{0x10}, k...)
	b = append(b, 0)
	return binary.LittleEndian.AppendUint32(b, uint32(v))
}

func bsonString(k, v string) []byte {
	b := append([]byte{0x02}, k...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(v)+1))
	b = append(b, v...)
	return append(b, 0)
}

// BSONCommand builds {cmd: 1, $db: db}.
func BSONCommand(cmd, db string) []byte { return bsonDoc(bsonInt(cmd, 1), bsonString("$db", db)) }

// bsonWalk calls f for each top-level element of doc.
func bsonWalk(doc []byte, f func(typ byte, key string, val []byte)) {
	if len(doc) < 5 {
		return
	}
	n := int(binary.LittleEndian.Uint32(doc))
	if n > len(doc) || n < 5 {
		return
	}
	b := doc[4 : n-1]
	for len(b) > 0 {
		typ := b[0]
		end := bytes.IndexByte(b[1:], 0)
		if end < 0 {
			return
		}
		key := string(b[1 : 1+end])
		b = b[2+end:]
		size := -1
		switch typ {
		case 0x01, 0x09, 0x11, 0x12:
			size = 8
		case 0x02, 0x0d, 0x0e:
			if len(b) >= 4 {
				size = 4 + int(binary.LittleEndian.Uint32(b))
			}
		case 0x03, 0x04:
			if len(b) >= 4 {
				size = int(binary.LittleEndian.Uint32(b))
			}
		case 0x05:
			if len(b) >= 4 {
				size = 5 + int(binary.LittleEndian.Uint32(b))
			}
		case 0x07:
			size = 12
		case 0x08:
			size = 1
		case 0x0a, 0x06, 0xff, 0x7f:
			size = 0
		case 0x10:
			size = 4
		case 0x13:
			size = 16
		}
		if size < 0 || size > len(b) {
			return
		}
		f(typ, key, b[:size])
		b = b[size:]
	}
}

func bsonLookupString(doc []byte, key string) string {
	out := ""
	bsonWalk(doc, func(typ byte, k string, v []byte) {
		if k == key && typ == 0x02 && len(v) > 5 {
			out = clean(v[4 : len(v)-1])
		}
	})
	return out
}

// BSONNumber reads a top-level number (double, int32 or int64).
func BSONNumber(doc []byte, key string) (float64, bool) {
	var out float64
	ok := false
	bsonWalk(doc, func(typ byte, k string, v []byte) {
		if k != key {
			return
		}
		switch typ {
		case 0x01:
			out, ok = float64FromBits(binary.LittleEndian.Uint64(v)), true
		case 0x10:
			out, ok = float64(int32(binary.LittleEndian.Uint32(v))), true
		case 0x12:
			out, ok = float64(int64(binary.LittleEndian.Uint64(v))), true
		}
	})
	return out, ok
}

// probeSMB negotiates SMB 2 and starts an NTLM session setup, as every
// Windows client does before logging in. The server's NTLM challenge names
// its Windows version and computer name; Vigil stops there and never
// answers the challenge.
func probeSMB(c net.Conn, svc *model.Service) string {
	if _, err := c.Write(netbios(smb2Header(0, 0, smb2NegotiateBody()))); err != nil {
		return ""
	}
	resp := readNetBIOS(c)
	dialect, signing, ok := parseSMB2Negotiate(resp)
	if !ok {
		return ""
	}
	svc.SetFact("smb.dialect", dialect)
	svc.SetFact("smb.signing", signing)
	line := "SMB dialect=" + dialect + " signing=" + signing
	if _, err := c.Write(netbios(smb2Header(1, 1, smb2SessionSetupBody(spnegoNTLM(ntlmNegotiate()))))); err != nil {
		return line
	}
	if info, ok := ParseNTLMChallenge(readNetBIOS(c)); ok {
		line += "\nNTLM " + info.String()
		if info.Major > 0 {
			svc.OS = fingerprint.WindowsName(info.Major, info.Minor, info.Build)
			svc.SetFact("windows.build", fingerprint.WindowsBuild(info.Major, info.Minor, info.Build))
		}
		if info.Computer != "" {
			svc.SetFact("netbios.name", info.Computer)
		}
		if info.Domain != "" {
			svc.SetFact("netbios.domain", info.Domain)
		}
	}
	return line
}

func netbios(b []byte) []byte {
	h := []byte{0, byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))}
	return append(h, b...)
}

func readNetBIOS(c net.Conn) []byte {
	h := readFull(c, 4)
	if h == nil || h[0] != 0 {
		return nil
	}
	return readFull(c, int(h[1])<<16|int(h[2])<<8|int(h[3]))
}

func smb2Header(cmd uint16, msgID uint64, body []byte) []byte {
	h := make([]byte, 64)
	copy(h, "\xfeSMB")
	binary.LittleEndian.PutUint16(h[4:], 64)
	binary.LittleEndian.PutUint16(h[12:], cmd)
	binary.LittleEndian.PutUint16(h[14:], 1) // credits requested
	binary.LittleEndian.PutUint64(h[24:], msgID)
	return append(h, body...)
}

func smb2NegotiateBody() []byte {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	b := make([]byte, 36)
	binary.LittleEndian.PutUint16(b[0:], 36)
	binary.LittleEndian.PutUint16(b[2:], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(b[4:], 1) // signing enabled
	copy(b[12:28], "vigil-scanner-00")
	for _, d := range dialects {
		b = binary.LittleEndian.AppendUint16(b, d)
	}
	return b
}

func parseSMB2Negotiate(b []byte) (dialect, signing string, ok bool) {
	if len(b) < 64+8 || string(b[:4]) != "\xfeSMB" || binary.LittleEndian.Uint32(b[8:]) != 0 {
		return "", "", false
	}
	body := b[64:]
	if binary.LittleEndian.Uint16(body) != 65 {
		return "", "", false
	}
	mode := binary.LittleEndian.Uint16(body[2:])
	d := binary.LittleEndian.Uint16(body[4:])
	signing = "not-required"
	if mode&0x02 != 0 {
		signing = "required"
	}
	return fmt.Sprintf("%d.%d.%d", d>>8, (d>>4)&0xf, d&0xf), signing, true
}

func smb2SessionSetupBody(token []byte) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b[0:], 25)
	b[3] = 1 // signing enabled
	binary.LittleEndian.PutUint16(b[12:], 64+24)
	binary.LittleEndian.PutUint16(b[14:], uint16(len(token)))
	return append(b, token...)
}

func ntlmNegotiate() []byte {
	b := []byte("NTLMSSP\x00")
	b = binary.LittleEndian.AppendUint32(b, 1)
	// Unicode, request target, NTLM, always sign, extended session
	// security, target info, version, 128-bit, key exchange, 56-bit.
	b = binary.LittleEndian.AppendUint32(b, 0x00000001|0x00000004|0x00000200|0x00008000|0x00080000|0x00800000|0x02000000|0x20000000|0x40000000|0x80000000)
	b = append(b, make([]byte, 16)...) // empty domain and workstation
	return append(b, 6, 1, 0xb1, 0x1d, 0, 0, 0, 0x0f)
}

// spnegoNTLM wraps an NTLM token in a SPNEGO NegTokenInit (all lengths
// here are under 128, so DER short form).
func spnegoNTLM(tok []byte) []byte {
	der := func(tag byte, b []byte) []byte { return append([]byte{tag, byte(len(b))}, b...) }
	ntlmOID := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	mech := der(0xa0, der(0x30, ntlmOID))
	token := der(0xa2, der(0x04, tok))
	init := der(0xa0, der(0x30, append(mech, token...)))
	spnego := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	return der(0x60, append(spnego, init...))
}

// NTLMInfo is what an NTLM challenge tells about the server.
type NTLMInfo struct {
	Major, Minor, Build int
	Computer, Domain    string
	DNSComputer         string
	DNSDomain           string
}

func (i NTLMInfo) String() string {
	var b strings.Builder
	if i.Major > 0 {
		fmt.Fprintf(&b, "os=%d.%d.%d ", i.Major, i.Minor, i.Build)
	}
	for _, kv := range [][2]string{{"name", i.Computer}, {"domain", i.Domain}, {"dns_name", i.DNSComputer}, {"dns_domain", i.DNSDomain}} {
		if kv[1] != "" {
			b.WriteString(kv[0] + "=" + kv[1] + " ")
		}
	}
	return strings.TrimSpace(b.String())
}

// ParseNTLMChallenge finds an NTLM CHALLENGE message anywhere in b (inside
// SMB, SPNEGO or HTTP framing) and reads its version and names.
func ParseNTLMChallenge(b []byte) (NTLMInfo, bool) {
	i := bytes.Index(b, []byte("NTLMSSP\x00\x02\x00\x00\x00"))
	if i < 0 {
		return NTLMInfo{}, false
	}
	m := b[i:]
	if len(m) < 56 {
		return NTLMInfo{}, false
	}
	var info NTLMInfo
	flags := binary.LittleEndian.Uint32(m[20:])
	if flags&0x02000000 != 0 {
		info.Major, info.Minor, info.Build = int(m[48]), int(m[49]), int(binary.LittleEndian.Uint16(m[50:]))
	}
	tl, to := int(binary.LittleEndian.Uint16(m[40:])), int(binary.LittleEndian.Uint32(m[44:]))
	if to >= 0 && tl >= 0 && to+tl <= len(m) {
		av := m[to : to+tl]
		for len(av) >= 4 {
			id, n := binary.LittleEndian.Uint16(av), int(binary.LittleEndian.Uint16(av[2:]))
			if id == 0 || 4+n > len(av) {
				break
			}
			v := utf16String(av[4 : 4+n])
			switch id {
			case 1:
				info.Computer = v
			case 2:
				info.Domain = v
			case 3:
				info.DNSComputer = v
			case 4:
				info.DNSDomain = v
			}
			av = av[4+n:]
		}
	}
	return info, true
}

func utf16String(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return clean([]byte(string(utf16.Decode(u))))
}

func keyInfo(c *x509.Certificate) (string, int) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	}
	return "", 0
}

// verifyChain checks the server's chain against the system's roots, for
// name when the operator gave one.
func verifyChain(chain []*x509.Certificate, name string) error {
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{DNSName: name, Intermediates: inter, CurrentTime: time.Now()})
	return err
}

func float64FromBits(b uint64) float64 { return math.Float64frombits(b) }
