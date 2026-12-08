// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jrsamsanchez/vigil/internal/discovery"
	"github.com/jrsamsanchez/vigil/internal/model"
)

// protocolChecks speak a service's own protocol, as far as its opening
// handshake, or read what discovery's probes recorded. None logs in with
// a password, changes anything or exploits anything.
var protocolChecks = []Check{
	// SSH
	{ID: "vigil-ssh-v1", Title: "SSH protocol version 1 offered", Run: sshV1},
	{ID: "vigil-ssh-weak-kex", Title: "SSH server offers weak key exchange algorithms", Active: true, Run: sshWeak("kex")},
	{ID: "vigil-ssh-weak-cipher", Title: "SSH server offers weak encryption algorithms", Active: true, Run: sshWeak("cipher")},
	{ID: "vigil-ssh-weak-mac", Title: "SSH server offers weak MAC algorithms", Active: true, Run: sshWeak("mac")},
	{ID: "vigil-ssh-weak-hostkey", Title: "SSH server offers a DSA host key", Active: true, Run: sshWeak("hostkey")},
	{ID: "vigil-ssh-terrapin", Title: "SSH prefix truncation (Terrapin)", Active: true, Run: sshTerrapin},
	// TLS
	{ID: "vigil-tls-old-accepted", Title: "Server accepts TLS 1.0 or 1.1", Active: true, Run: tlsOldAccepted},
	{ID: "vigil-tls-weak-cipher", Title: "Server accepts RC4 or 3DES cipher suites", Active: true, Run: tlsWeakCipher},
	{ID: "vigil-tls-self-signed", Title: "Self-signed TLS certificate", Run: tlsSelfSigned},
	{ID: "vigil-tls-untrusted", Title: "TLS certificate not trusted", Run: tlsUntrusted},
	{ID: "vigil-tls-weak-signature", Title: "TLS certificate signed with SHA-1 or MD5", Run: tlsWeakSignature},
	{ID: "vigil-tls-weak-key", Title: "TLS certificate with a short RSA key", Run: tlsWeakKey},
	// Windows file sharing and remote desktop
	{ID: "vigil-smb-signing", Title: "SMB signing not required", Run: factIs("smb.signing", "not-required", model.SevMedium, 5.3,
		"the server's SMB 2 negotiation answer does not require signing",
		"Require SMB signing (Group Policy: Microsoft network server: Digitally sign communications (always)); without it, attackers on the network can relay NTLM logins to this host.")},
	{ID: "vigil-smbv1", Title: "SMB version 1 enabled", Active: true, Run: smbV1},
	{ID: "vigil-rdp-no-nla", Title: "Remote Desktop without Network Level Authentication", Run: factIs("rdp.nla", "not-required", model.SevMedium, 5.3,
		"the server accepted a Remote Desktop connection that does not use Network Level Authentication",
		"Require Network Level Authentication for Remote Desktop; without it, anyone can reach the Windows sign-in screen and pre-authentication flaws such as BlueKeep.")},
	{ID: "vigil-vnc-no-auth", Title: "VNC server without authentication", Active: true, Run: vncNoAuth},
	{ID: "vigil-x11-open", Title: "X11 server accepts anyone", Run: factIs("x11.access", "open", model.SevHigh, 7.5,
		"the X server accepted a connection without credentials",
		"Turn off TCP listening for X (-nolisten tcp) or restrict it with xhost; an open X server lets anyone read keystrokes and the screen.")},
	// Databases and brokers
	{ID: "vigil-mongodb-noauth", Title: "MongoDB without authentication", Active: true, Run: mongoNoAuth},
	{ID: "vigil-memcached-exposed", Title: "Memcached reachable without authentication", Run: memcachedExposed},
	{ID: "vigil-zookeeper-exposed", Title: "ZooKeeper answers without authentication", Run: zookeeperExposed},
	{ID: "vigil-mqtt-anonymous", Title: "MQTT broker accepts anonymous clients", Run: factIs("mqtt.connack", "0", model.SevMedium, 6.5,
		"the broker accepted a CONNECT without a user name or password",
		"Turn off anonymous access (Mosquitto: allow_anonymous false) and require passwords or client certificates.")},
	{ID: "vigil-rsync-modules", Title: "rsync lists modules to anyone", Active: true, Run: rsyncModules},
	{ID: "vigil-ftp-anonymous", Title: "Anonymous FTP login allowed", Active: true, Run: ftpAnonymous},
	{ID: "vigil-r-services", Title: "rexec, rlogin or rsh exposed", Run: rServices},
	// UDP services
	{ID: "vigil-dns-open-resolver", Title: "DNS server answers recursive queries from anywhere", Run: publicFact("dns.recursion", "available", model.SevMedium, 5.0,
		"the server offered recursion to the scanner from a public address",
		"Allow recursion only for your own networks (BIND: allow-recursion); open resolvers are used in reflection attacks.")},
	{ID: "vigil-ntp-mode6", Title: "NTP server answers mode 6 queries", Run: publicFact("ntp.mode6", "answered", model.SevMedium, 5.0,
		"the server answered a mode 6 READVAR query",
		"Restrict queries (ntpd: restrict default noquery) or move to chrony; mode 6 answers can be used in reflection attacks and reveal the server's version.")},
	{ID: "vigil-ssdp-exposed", Title: "UPnP SSDP answers from the internet", Run: publicFact("ssdp", "answered", model.SevMedium, 5.0,
		"the device answered a unicast SSDP M-SEARCH on a public address",
		"Block UDP 1900 from the internet and turn UPnP off on internet-facing interfaces; SSDP is used in reflection attacks.")},
	{ID: "vigil-memcached-udp", Title: "Memcached answers over UDP", CVE: "CVE-2018-1000115", Run: factIs("memcached.udp", "answered", model.SevHigh, 7.5,
		"memcached answered a request over UDP",
		"Turn UDP off (memcached -U 0, the default since 1.5.6) and never expose memcached to untrusted networks; UDP memcached amplifies attacks over 10,000 times.")},
	{ID: "vigil-snmp-community", Title: "SNMP agent accepts a known community", Run: snmpCommunity},
	{ID: "vigil-ipmi-v2-rakp", Title: "IPMI 2.0 password hash disclosure (RAKP)", CVE: "CVE-2013-4786", Run: factIs("ipmi.version", "2.0", model.SevHigh, 7.5,
		"the BMC speaks IPMI 2.0, whose RAKP handshake gives a salted password hash to anyone who names a valid user",
		"Do not expose IPMI to untrusted networks: put BMCs on an isolated management network, use long unique BMC passwords and turn IPMI over LAN off if unused.")},
	{ID: "vigil-ipmi-anonymous", Title: "IPMI allows anonymous or null-user logins", Run: ipmiAnonymous},
	// End of support
	{ID: "vigil-eol", Title: "Software past its end of support", Run: endOfLife},
}

// HTTPGet sends one GET to a web service, as YAML checks do, and returns
// the status and the start of the body (up to 64 KB, raw bytes). Version
// probes and favicon hashing use it.
func HTTPGet(ctx context.Context, s *model.Service, env Env, path string) (int, string, error) {
	env = env.withDefaults()
	status, _, body, err := httpRequest(ctx, s, env, "GET", path, nil)
	return status, body, err
}

func factIs(key, want string, sev model.Severity, cvss float64, evidence, fix string) func(context.Context, *model.Service, Env) []model.Finding {
	return func(_ context.Context, s *model.Service, _ Env) []model.Finding {
		if s.Fact(key) != want {
			return nil
		}
		return finding(sev, cvss, evidence, fix)
	}
}

// publicFact is factIs for services that are only a problem when the
// internet can reach them (reflection): inside a private network,
// answering these queries is normal.
func publicFact(key, want string, sev model.Severity, cvss float64, evidence, fix string) func(context.Context, *model.Service, Env) []model.Finding {
	inner := factIs(key, want, sev, cvss, evidence, fix)
	return func(ctx context.Context, s *model.Service, env Env) []model.Finding {
		a, err := netip.ParseAddr(s.IP)
		if err != nil || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || isCGNAT(a) {
			return nil
		}
		return inner(ctx, s, env)
	}
}

func isCGNAT(a netip.Addr) bool {
	return netip.MustParsePrefix("100.64.0.0/10").Contains(a.Unmap())
}

func dialService(ctx context.Context, s *model.Service, env Env) (net.Conn, error) {
	ip := s.IP
	if ip == "" {
		ip = s.Host
	}
	c, err := env.Dial(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(s.Port)))
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(env.Timeout))
	return c, nil
}

// --- SSH ---

func isSSH(s *model.Service) bool { return strings.HasPrefix(s.Banner, "SSH-") }

func sshV1(_ context.Context, s *model.Service, _ Env) []model.Finding {
	if !strings.HasPrefix(s.Banner, "SSH-1.") {
		return nil
	}
	return finding(model.SevHigh, 7.4, "banner: "+firstLine(s.Banner),
		"Turn SSH protocol 1 off (OpenSSH: Protocol 2); version 1 has design flaws that let attackers read and change sessions.")
}

// sshAlgorithms reads the server's KEXINIT once per service and keeps the
// lists as facts for the SSH checks.
func sshAlgorithms(ctx context.Context, s *model.Service, env Env) (kex, hostkey, ciphers, macs []string, ok bool) {
	if !isSSH(s) || s.Protocol == "udp" {
		return nil, nil, nil, nil, false
	}
	if s.Fact("ssh.kex") == "" {
		k, h, c, m, err := readKEXINIT(ctx, s, env)
		if err != nil {
			s.SetFact("ssh.kex", "-")
			return nil, nil, nil, nil, false
		}
		s.SetFact("ssh.kex", strings.Join(k, ","))
		s.SetFact("ssh.hostkey", strings.Join(h, ","))
		s.SetFact("ssh.ciphers", strings.Join(c, ","))
		s.SetFact("ssh.macs", strings.Join(m, ","))
	}
	if s.Fact("ssh.kex") == "-" {
		return nil, nil, nil, nil, false
	}
	split := func(k string) []string { return strings.Split(s.Fact(k), ",") }
	return split("ssh.kex"), split("ssh.hostkey"), split("ssh.ciphers"), split("ssh.macs"), true
}

// readKEXINIT exchanges identification strings and reads the server's
// algorithm offer, then closes the connection: no key exchange happens.
func readKEXINIT(ctx context.Context, s *model.Service, env Env) (kex, hostkey, ciphers, macs []string, err error) {
	c, err := dialService(ctx, s, env)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer c.Close()
	r := bufio.NewReader(c)
	for i := 0; ; i++ {
		line, err := r.ReadString('\n')
		if err != nil || i > 20 {
			return nil, nil, nil, nil, fmt.Errorf("no SSH identification")
		}
		if strings.HasPrefix(line, "SSH-") {
			break
		}
	}
	if _, err := c.Write([]byte("SSH-2.0-vigil_scanner\r\n")); err != nil {
		return nil, nil, nil, nil, err
	}
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, nil, nil, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n < 2 || n > 64<<10 {
		return nil, nil, nil, nil, fmt.Errorf("bad packet")
	}
	pkt := make([]byte, n-1)
	if _, err := io.ReadFull(r, pkt); err != nil {
		return nil, nil, nil, nil, err
	}
	lists, ok := parseKEXINIT(pkt[:len(pkt)-int(hdr[4])])
	if !ok {
		return nil, nil, nil, nil, fmt.Errorf("bad KEXINIT")
	}
	return lists[0], lists[1], append(lists[2], lists[3]...), append(lists[4], lists[5]...), nil
}

func parseKEXINIT(p []byte) ([][]string, bool) {
	if len(p) < 17 || p[0] != 20 {
		return nil, false
	}
	p = p[17:]
	var out [][]string
	for i := 0; i < 6; i++ {
		if len(p) < 4 {
			return nil, false
		}
		l := binary.BigEndian.Uint32(p)
		if int(l) > len(p)-4 {
			return nil, false
		}
		var names []string
		for _, n := range strings.Split(string(p[4:4+l]), ",") {
			if n = model.Printable(n); n != "" {
				names = append(names, n)
			}
		}
		out = append(out, names)
		p = p[4+l:]
	}
	return out, true
}

func sshWeak(kind string) func(context.Context, *model.Service, Env) []model.Finding {
	return func(ctx context.Context, s *model.Service, env Env) []model.Finding {
		kex, hostkey, ciphers, macs, ok := sshAlgorithms(ctx, s, env)
		if !ok {
			return nil
		}
		var weak []string
		pick := func(list []string, bad func(string) bool) {
			seen := map[string]bool{}
			for _, a := range list {
				if bad(a) && !seen[a] {
					seen[a] = true
					weak = append(weak, a)
				}
			}
		}
		switch kind {
		case "kex":
			pick(kex, func(a string) bool {
				return a == "diffie-hellman-group1-sha1" || a == "diffie-hellman-group-exchange-sha1" ||
					a == "diffie-hellman-group14-sha1" || strings.HasPrefix(a, "gss-group1-sha1-") || strings.HasPrefix(a, "gss-gex-sha1-")
			})
			if len(weak) > 0 {
				return finding(model.SevMedium, 5.3, "weak key exchange offered: "+strings.Join(weak, ", "),
					"Remove SHA-1 and 1024-bit Diffie-Hellman key exchange (OpenSSH: KexAlgorithms); offer curve25519-sha256 and diffie-hellman-group16-sha512 or newer.")
			}
		case "cipher":
			pick(ciphers, func(a string) bool {
				return a == "none" || strings.HasPrefix(a, "arcfour") || strings.HasSuffix(a, "-cbc") || strings.HasSuffix(a, "-cbc@lysator.liu.se")
			})
			if len(weak) > 0 {
				return finding(model.SevMedium, 4.3, "weak encryption offered: "+strings.Join(weak, ", "),
					"Offer only AEAD and CTR ciphers (OpenSSH: Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr).")
			}
		case "mac":
			pick(macs, func(a string) bool {
				return a == "none" || strings.Contains(a, "md5") || strings.Contains(a, "-96") || strings.HasPrefix(a, "umac-64")
			})
			if len(weak) > 0 {
				return finding(model.SevLow, 2.6, "weak MACs offered: "+strings.Join(weak, ", "),
					"Offer only SHA-2 encrypt-then-MAC algorithms (OpenSSH: MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com).")
			}
		case "hostkey":
			pick(hostkey, func(a string) bool { return a == "ssh-dss" })
			if len(weak) > 0 {
				return finding(model.SevMedium, 5.3, "host key algorithms offered include ssh-dss",
					"Remove the DSA host key and use Ed25519 or RSA 3072-bit keys (OpenSSH: HostKeyAlgorithms).")
			}
		}
		return nil
	}
}

// sshTerrapin flags servers open to CVE-2023-48795: they offer
// ChaCha20-Poly1305, or a CBC cipher with an encrypt-then-MAC MAC, and do
// not offer the strict key exchange that fixes it.
func sshTerrapin(ctx context.Context, s *model.Service, env Env) []model.Finding {
	kex, _, ciphers, macs, ok := sshAlgorithms(ctx, s, env)
	if !ok {
		return nil
	}
	for _, k := range kex {
		if k == "kex-strict-s-v00@openssh.com" {
			return nil
		}
	}
	has := func(list []string, f func(string) bool) bool {
		for _, a := range list {
			if f(a) {
				return true
			}
		}
		return false
	}
	chacha := has(ciphers, func(a string) bool { return a == "chacha20-poly1305@openssh.com" })
	cbcEtm := has(ciphers, func(a string) bool { return strings.HasSuffix(a, "-cbc") }) &&
		has(macs, func(a string) bool { return strings.HasSuffix(a, "-etm@openssh.com") })
	if !chacha && !cbcEtm {
		return nil
	}
	ev := "offers chacha20-poly1305@openssh.com without strict key exchange"
	if !chacha {
		ev = "offers CBC ciphers with encrypt-then-MAC without strict key exchange"
	}
	f := finding(model.SevMedium, 5.9, ev,
		"Update the SSH server (OpenSSH 9.6 or later adds strict key exchange), or remove chacha20-poly1305 and *-etm MACs until you can.")
	f[0].CVE = "CVE-2023-48795"
	return f
}

// --- TLS ---

func tlsDial(ctx context.Context, s *model.Service, env Env, cfg *tls.Config) (*tls.ConnectionState, error) {
	c, err := dialService(ctx, s, env)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if s.Host != "" && s.Host != s.IP {
		cfg.ServerName = s.Host
	}
	cfg.InsecureSkipVerify = true //nolint:gosec // inspection only
	tc := tls.Client(c, cfg)
	hctx, cancel := context.WithTimeout(ctx, env.Timeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		return nil, err
	}
	st := tc.ConnectionState()
	return &st, nil
}

func tlsOldAccepted(ctx context.Context, s *model.Service, env Env) []model.Finding {
	if s.TLS == nil || s.Protocol == "udp" {
		return nil
	}
	switch s.TLS.Version {
	case "TLS 1.0", "TLS 1.1", "SSLv3":
		return nil // vigil-tls-old already reports it
	}
	var accepted []string
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		var suites []uint16
		for _, c := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			suites = append(suites, c.ID)
		}
		//nolint:gosec // offering old versions is the test
		if st, err := tlsDial(ctx, s, env, &tls.Config{MinVersion: v, MaxVersion: v, CipherSuites: suites}); err == nil && st.Version == v {
			accepted = append(accepted, tls.VersionName(v))
		}
	}
	if len(accepted) == 0 {
		return nil
	}
	return finding(model.SevMedium, 4.3, "the server completed handshakes with "+strings.Join(accepted, " and "),
		"Allow TLS 1.2 and 1.3 only; TLS 1.0 and 1.1 are deprecated (RFC 8996).")
}

func tlsWeakCipher(ctx context.Context, s *model.Service, env Env) []model.Finding {
	if s.TLS == nil || s.Protocol == "udp" {
		return nil
	}
	var rc4, des []uint16
	for _, c := range tls.InsecureCipherSuites() {
		switch {
		case strings.Contains(c.Name, "RC4"):
			rc4 = append(rc4, c.ID)
		case strings.Contains(c.Name, "3DES"):
			des = append(des, c.ID)
		}
	}
	var got []string
	var cve string
	for _, set := range [][]uint16{des, rc4} {
		//nolint:gosec // offering weak suites is the test
		if st, err := tlsDial(ctx, s, env, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: set}); err == nil {
			name := tls.CipherSuiteName(st.CipherSuite)
			got = append(got, name)
			if strings.Contains(name, "3DES") {
				cve = "CVE-2016-2183"
			} else if cve == "" {
				cve = "CVE-2013-2566"
			}
		}
	}
	if len(got) == 0 {
		return nil
	}
	f := finding(model.SevMedium, 5.9, "the server accepted "+strings.Join(got, ", "),
		"Turn RC4 and 3DES cipher suites off; offer AES-GCM and ChaCha20-Poly1305 suites only.")
	f[0].CVE = cve
	return f
}

func tlsSelfSigned(_ context.Context, s *model.Service, _ Env) []model.Finding {
	if s.TLS == nil || !s.TLS.SelfSigned {
		return nil
	}
	return finding(model.SevLow, 4.0, "certificate "+s.TLS.Subject+" is signed by its own key",
		"Use a certificate from your internal or a public certificate authority, so clients can tell this server from an impostor.")
}

func tlsUntrusted(_ context.Context, s *model.Service, _ Env) []model.Finding {
	if s.TLS == nil || s.TLS.Trusted || s.TLS.SelfSigned || s.TLS.SigAlg == "" {
		return nil
	}
	return finding(model.SevLow, 4.0, "certificate "+s.TLS.Subject+" issued by "+s.TLS.Issuer+" does not verify against the scanner's trusted roots for this name",
		"Install a certificate from a trusted authority that names this host, with its full chain. If an internal authority issued it, add that authority to the scanning computer's trust store to silence this finding.")
}

func tlsWeakSignature(_ context.Context, s *model.Service, _ Env) []model.Finding {
	if s.TLS == nil || s.TLS.SelfSigned {
		return nil
	}
	a := strings.ToUpper(s.TLS.SigAlg)
	if !strings.Contains(a, "SHA1") && !strings.Contains(a, "MD5") && !strings.Contains(a, "MD2") {
		return nil
	}
	return finding(model.SevMedium, 5.3, "certificate signature algorithm: "+s.TLS.SigAlg,
		"Reissue the certificate with a SHA-256 (or stronger) signature.")
}

func tlsWeakKey(_ context.Context, s *model.Service, _ Env) []model.Finding {
	if s.TLS == nil || s.TLS.KeyType != "RSA" || s.TLS.KeyBits == 0 || s.TLS.KeyBits >= 2048 {
		return nil
	}
	return finding(model.SevMedium, 5.3, fmt.Sprintf("certificate public key: RSA %d bits", s.TLS.KeyBits),
		"Reissue the certificate with an RSA key of at least 2048 bits, or an ECDSA key.")
}

// --- SMB ---

// smbV1 offers only the SMB 1 dialect "NT LM 0.12" and reads whether the
// server accepts it.
func smbV1(ctx context.Context, s *model.Service, env Env) []model.Finding {
	if s.Port != 445 || s.Fact("smb.dialect") == "" {
		return nil
	}
	c, err := dialService(ctx, s, env)
	if err != nil {
		return nil
	}
	defer c.Close()
	hdr := []byte{0xff, 'S', 'M', 'B', 0x72, 0, 0, 0, 0, 0x18, 0x01, 0xc8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xfe, 0, 0, 0, 0}
	dialects := []byte("\x02NT LM 0.12\x00")
	msg := append(hdr, 0, byte(len(dialects)), 0)
	msg = append(msg, dialects...)
	pkt := append([]byte{0, 0, byte(len(msg) >> 8), byte(len(msg))}, msg...)
	if _, err := c.Write(pkt); err != nil {
		return nil
	}
	h := make([]byte, 4)
	if _, err := io.ReadFull(c, h); err != nil || h[0] != 0 {
		return nil
	}
	resp := make([]byte, int(h[2])<<8|int(h[3]))
	if _, err := io.ReadFull(c, resp); err != nil || len(resp) < 37 {
		return nil
	}
	if string(resp[:4]) != "\xffSMB" || resp[4] != 0x72 || binary.LittleEndian.Uint32(resp[5:]) != 0 || resp[32] == 0 {
		return nil
	}
	if binary.LittleEndian.Uint16(resp[33:]) != 0 {
		return nil
	}
	return finding(model.SevMedium, 5.9, "the server accepted the SMB 1 dialect NT LM 0.12",
		"Turn SMB 1 off (PowerShell: Set-SmbServerConfiguration -EnableSMB1Protocol $false; Samba: server min protocol = SMB2). SMB 1 is the protocol of EternalBlue and WannaCry.")
}

// --- VNC ---

// vncNoAuth reads the security types a VNC server offers and stops
// before choosing one.
func vncNoAuth(ctx context.Context, s *model.Service, env Env) []model.Finding {
	if !strings.HasPrefix(s.Banner, "RFB 00") {
		return nil
	}
	c, err := dialService(ctx, s, env)
	if err != nil {
		return nil
	}
	defer c.Close()
	ver := make([]byte, 12)
	if _, err := io.ReadFull(c, ver); err != nil || string(ver[:4]) != "RFB " {
		return nil
	}
	major, _ := strconv.Atoi(string(ver[4:7]))
	minor, _ := strconv.Atoi(string(ver[8:11]))
	if _, err := c.Write(ver); err != nil {
		return nil
	}
	none := false
	if major == 3 && minor < 7 {
		var t [4]byte
		if _, err := io.ReadFull(c, t[:]); err != nil {
			return nil
		}
		none = binary.BigEndian.Uint32(t[:]) == 1
	} else {
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil || n[0] == 0 {
			return nil
		}
		types := make([]byte, n[0])
		if _, err := io.ReadFull(c, types); err != nil {
			return nil
		}
		for _, t := range types {
			none = none || t == 1
		}
	}
	if !none {
		return nil
	}
	return finding(model.SevCritical, 9.8, "the server offers the None security type",
		"Require a password (or better, put VNC behind SSH or a VPN); anyone who can reach this port can see and control the desktop.")
}

// --- Databases and services ---

// mongoNoAuth runs listDatabases, a read-only command that needs a login
// when authorization is on.
func mongoNoAuth(ctx context.Context, s *model.Service, env Env) []model.Finding {
	if s.Product != "MongoDB" {
		return nil
	}
	c, err := dialService(ctx, s, env)
	if err != nil {
		return nil
	}
	defer c.Close()
	reply, ok := discovery.MongoCommand(c, discovery.BSONCommand("listDatabases", "admin"))
	if !ok {
		return nil
	}
	if v, ok := discovery.BSONNumber(reply, "ok"); !ok || v != 1 {
		return nil
	}
	return finding(model.SevHigh, 7.5, "listDatabases answered without a login",
		"Turn authorization on (security.authorization: enabled), create users, and bind MongoDB to trusted addresses only.")
}

func memcachedExposed(_ context.Context, s *model.Service, _ Env) []model.Finding {
	if s.Product != "Memcached" || s.Protocol == "udp" {
		return nil
	}
	return finding(model.SevMedium, 5.3, "memcached answered version without authentication",
		"Bind memcached to localhost or a private interface, firewall it, or turn SASL authentication on; anyone who reaches it can read and change cached data.")
}

func zookeeperExposed(_ context.Context, s *model.Service, _ Env) []model.Finding {
	if s.Product != "Apache ZooKeeper" {
		return nil
	}
	return finding(model.SevMedium, 5.3, "ZooKeeper answered srvr without authentication",
		"Restrict ZooKeeper to the hosts that need it and turn SASL or client certificate authentication on.")
}

// rsyncModules asks the module list, as "rsync host::" does.
func rsyncModules(ctx context.Context, s *model.Service, env Env) []model.Finding {
	if !strings.HasPrefix(s.Banner, "@RSYNCD:") {
		return nil
	}
	c, err := dialService(ctx, s, env)
	if err != nil {
		return nil
	}
	defer c.Close()
	r := bufio.NewReader(c)
	greet, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(greet, "@RSYNCD:") {
		return nil
	}
	if _, err := c.Write([]byte(strings.TrimSpace(greet) + "\n\n")); err != nil {
		return nil
	}
	var mods []string
	for i := 0; i < 200; i++ {
		line, err := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "@RSYNCD: EXIT") || err != nil {
			break
		}
		if line == "" || strings.HasPrefix(line, "@") {
			continue
		}
		name, _, _ := strings.Cut(line, "\t")
		mods = append(mods, model.Printable(strings.TrimSpace(name)))
	}
	if len(mods) == 0 {
		return nil
	}
	if len(mods) > 10 {
		mods = append(mods[:10], "...")
	}
	return finding(model.SevMedium, 5.3, "modules listed: "+strings.Join(mods, ", "),
		"List modules only to trusted hosts (hosts allow), set list = false on private modules and require auth users for each module.")
}

// ftpAnonymous logs in as "anonymous", the public account FTP servers
// offer by design, and quits at once.
func ftpAnonymous(ctx context.Context, s *model.Service, env Env) []model.Finding {
	if !strings.HasPrefix(s.Banner, "220") || s.TLS != nil {
		return nil
	}
	c, err := dialService(ctx, s, env)
	if err != nil {
		return nil
	}
	defer c.Close()
	r := bufio.NewReader(c)
	read := func() string {
		var last string
		for i := 0; i < 50; i++ {
			l, err := r.ReadString('\n')
			if err != nil {
				return ""
			}
			last = l
			if len(l) >= 4 && l[3] == ' ' {
				break
			}
		}
		return last
	}
	if !strings.HasPrefix(read(), "220") {
		return nil
	}
	fmt.Fprintf(c, "USER anonymous\r\n")
	if !strings.HasPrefix(read(), "331") {
		return nil
	}
	fmt.Fprintf(c, "PASS vigil@vigil.invalid\r\n")
	ok := strings.HasPrefix(read(), "230")
	fmt.Fprintf(c, "QUIT\r\n")
	if !ok {
		return nil
	}
	return finding(model.SevMedium, 5.3, "USER anonymous was accepted",
		"Turn anonymous FTP off unless the server is meant to publish files to anyone, and then make sure it holds nothing private and cannot be written to.")
}

func rServices(_ context.Context, s *model.Service, _ Env) []model.Finding {
	if s.Protocol == "udp" || (s.Port != 512 && s.Port != 513 && s.Port != 514) || s.TLS != nil || strings.HasPrefix(s.Banner, "HTTP/") {
		return nil
	}
	name := map[int]string{512: "rexec", 513: "rlogin", 514: "rsh"}[s.Port]
	return finding(model.SevHigh, 7.5, name+" (TCP "+strconv.Itoa(s.Port)+") accepts connections",
		"Turn the r-services off and use SSH; they send passwords in clear text and trust host names that attackers can forge.")
}

func snmpCommunity(_ context.Context, s *model.Service, _ Env) []model.Finding {
	c := s.Fact("snmp.community")
	if c == "" {
		return nil
	}
	sev, cvss := model.SevMedium, 5.3
	if c == "public" || c == "private" {
		sev, cvss = model.SevHigh, 7.5
	}
	return finding(sev, cvss, "the agent answered sysDescr for community \""+model.Printable(c)+"\"",
		"Move to SNMPv3 with authentication and privacy, or at least use a long secret community and allow only your management hosts.")
}

func ipmiAnonymous(_ context.Context, s *model.Service, _ Env) []model.Finding {
	var what []string
	if s.Fact("ipmi.anonymous") == "enabled" {
		what = append(what, "anonymous login")
	}
	if s.Fact("ipmi.null_user") == "enabled" {
		what = append(what, "null user names")
	}
	if s.Fact("ipmi.auth_none") == "enabled" {
		what = append(what, "authentication type none")
	}
	if len(what) == 0 {
		return nil
	}
	return finding(model.SevHigh, 8.8, "the BMC advertises "+strings.Join(what, ", "),
		"Turn anonymous and null-user IPMI access off in the BMC settings, and keep BMCs on an isolated management network.")
}
