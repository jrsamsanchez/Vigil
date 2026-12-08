// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// tokenPrefix starts every join token; the 1 is the format's version.
const tokenPrefix = "VJ1."

// JoinToken is what a join token carries.
type JoinToken struct {
	// URL is the server's address as the scanner reaches it.
	URL string `json:"u"`
	// Pin is the hex SHA-256 of the server's TLS public key
	// (SubjectPublicKeyInfo), the same value curl's --pinnedpubkey takes in
	// base64.
	Pin string `json:"p"`
	// Secret proves the scanner may join. The server keeps only its hash.
	Secret string `json:"s"`
}

// Encode returns the token as one line of text.
func (t JoinToken) Encode() string {
	b, _ := json.Marshal(t)
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// ParseToken reads a token made by Encode.
func ParseToken(s string) (JoinToken, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, tokenPrefix) {
		return JoinToken{}, errors.New("that is not a Vigil join token: it starts with VJ1. (make one on the server's Scanners page)")
	}
	b, err := base64.RawURLEncoding.DecodeString(s[len(tokenPrefix):])
	if err != nil {
		return JoinToken{}, errors.New("the join token is damaged: copy the whole line again")
	}
	var t JoinToken
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return JoinToken{}, errors.New("the join token is damaged: copy the whole line again")
	}
	if _, err := CheckServerURL(t.URL); err != nil {
		return JoinToken{}, err
	}
	if p, err := hex.DecodeString(t.Pin); err != nil || len(p) != sha256.Size {
		return JoinToken{}, errors.New("the join token is damaged: its key fingerprint is not 64 hex digits")
	}
	if len(t.Secret) < 32 {
		return JoinToken{}, errors.New("the join token is damaged: copy the whole line again")
	}
	return t, nil
}

// CheckServerURL checks an address scanners reach the server at: https,
// a host, an optional port, and nothing else.
func CheckServerURL(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("the server's address must look like https://vigil.example.com:8443, not %q", s)
	}
	if h := u.Hostname(); h == "" || strings.ContainsAny(h, " \t") {
		return "", fmt.Errorf("the server's address must look like https://vigil.example.com:8443, not %q", s)
	}
	return "https://" + u.Host, nil
}

// LoopbackURL reports whether a server address names this computer
// (localhost, 127.0.0.1, ::1): a scanner on another computer can't use it.
func LoopbackURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	h := u.Hostname()
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Pin returns the hex SHA-256 of a certificate's public key.
func Pin(cert tls.Certificate) (string, error) {
	leaf := cert.Leaf
	if leaf == nil {
		if len(cert.Certificate) == 0 {
			return "", errors.New("no certificate")
		}
		var err error
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return "", err
		}
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:]), nil
}

// PinBase64 is a pin as curl's --pinnedpubkey sha256//... wants it.
func PinBase64(pin string) string {
	b, _ := hex.DecodeString(pin)
	return base64.StdEncoding.EncodeToString(b)
}

// PinnedTLS returns a TLS client configuration that accepts the server
// when its public key matches pin. A certificate that a CA the computer
// trusts issued for the server's name is accepted too, so a server can
// move from its own certificate to one from your CA without re-joining
// its scanners.
func PinnedTLS(serverName, pin string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: serverName,
		// The usual checks are replaced, not dropped: VerifyConnection
		// accepts only the pinned key or a chain to a trusted CA.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the server sent no certificate")
			}
			leaf := cs.PeerCertificates[0]
			sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			if hex.EncodeToString(sum[:]) == strings.ToLower(pin) {
				return nil
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: serverName, Intermediates: inter}); err == nil {
				return nil
			}
			return errors.New("the server's certificate key is not the one this scanner joined with: it may not be your Vigil server. If the server got a new certificate, join this scanner again")
		},
	}
}

// randomSecret returns n random bytes as unpadded base64url.
func randomSecret(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// hashSecret is the stored form of a secret.
func hashSecret(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
