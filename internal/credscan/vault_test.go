// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package credscan

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const testPassword = "s3cret-Pa55word-never-shown"

func testKey(t testing.TB, phrase string) (string, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var blk *pem.Block
	if phrase != "" {
		blk, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte(phrase))
	} else {
		blk, err = ssh.MarshalPrivateKey(priv, "test")
	}
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(blk)), signer
}

func openTestVault(t *testing.T) (*Vault, string) {
	t.Helper()
	t.Setenv(masterKeyEnv, "")
	dir := t.TempDir()
	v, err := OpenVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	return v, dir
}

func TestVaultRoundTrip(t *testing.T) {
	v, dir := openTestVault(t)
	key, _ := testKey(t, "phrase-xyz")
	k, err := v.Save(Input{Name: "Linux servers", Kind: KindSSH, Username: "vigil-scan", Auth: AuthKey,
		PrivateKey: key, Passphrase: "phrase-xyz"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	w, err := v.Save(Input{Name: "Windows", Kind: KindWinRM, Username: `CORP\svc-vigil`, Password: testPassword}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !k.HasKey || k.HasPassword || !k.HasPassphrase || !k.Readable || k.Port != 22 || k.HostKeyPolicy != HostKeyTOFU || k.Notice != "" {
		t.Errorf("key login info = %+v", k)
	}
	if !w.HasPassword || w.HasKey || w.Port != 5986 || w.Auth != AuthPassword || w.Notice == "" {
		t.Errorf("winrm login info = %+v", w)
	}

	// A new vault on the same folder reads them back.
	v2, err := OpenVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := v2.Get(k.ID)
	if err != nil {
		t.Fatal(err)
	}
	if c.PrivateKey != key || c.Passphrase != "phrase-xyz" || c.Username != "vigil-scan" {
		t.Errorf("decrypted key login differs: %v", c)
	}
	c, err = v2.Get(w.ID)
	if err != nil || c.Password != testPassword {
		t.Fatalf("decrypted password login: %v %v", c, err)
	}
	// String, LogValue and JSON never show a secret.
	b, _ := json.Marshal(c)
	for _, s := range []string{c.String(), c.LogValue().String(), string(b)} {
		if strings.Contains(s, testPassword) {
			t.Errorf("secret leaked: %s", s)
		}
	}

	// No secret in the listing or on disk.
	list, _ := json.Marshal(v2.List())
	disk, err := os.ReadFile(filepath.Join(dir, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	keyBody := strings.Split(key, "\n")[1]
	for name, b := range map[string][]byte{"List": list, "credentials.json": disk} {
		for _, secret := range []string{testPassword, "phrase-xyz", keyBody, "OPENSSH PRIVATE KEY"} {
			if strings.Contains(string(b), secret) {
				t.Errorf("%s holds the secret %q", name, secret)
			}
		}
	}
}

func TestVaultWrongKey(t *testing.T) {
	v, dir := openTestVault(t)
	in, err := v.Save(Input{Name: "w", Kind: KindWinRM, Username: "scan", Password: testPassword}, "a")
	if err != nil {
		t.Fatal(err)
	}
	// Another master key cannot open it.
	other := filepath.Join(t.TempDir(), "other.key")
	t.Setenv(masterKeyEnv, other)
	v2, err := OpenVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("the master key named by %s was not made: %v", masterKeyEnv, err)
	}
	if _, err := v2.Get(in.ID); !errors.Is(err, ErrUnreadable) {
		t.Fatalf("Get with the wrong key = %v, want ErrUnreadable", err)
	}
	if l := v2.List(); len(l) != 1 || l[0].Readable {
		t.Fatalf("List with the wrong key = %+v", l)
	}

	// A secret moved to another login does not open (bound to its ID).
	t.Setenv(masterKeyEnv, "")
	b, _ := v.Save(Input{Name: "w2", Kind: KindWinRM, Username: "scan2", Password: "other-password"}, "a")
	v.mu.Lock()
	i, j := v.index(in.ID), v.index(b.ID)
	v.logins[j].Secret = v.logins[i].Secret
	v.mu.Unlock()
	if _, err := v.Get(b.ID); !errors.Is(err, ErrUnreadable) {
		t.Fatalf("a secret moved to another login opened: %v", err)
	}
}

func TestVaultKeepSecretOnEdit(t *testing.T) {
	v, _ := openTestVault(t)
	key, _ := testKey(t, "")
	in, err := v.Save(Input{Name: "Linux", Kind: KindSSH, Username: "scan", Auth: AuthKey, PrivateKey: key}, "a")
	if err != nil {
		t.Fatal(err)
	}
	// Rename, no key: the saved key stays.
	if _, err := v.Save(Input{ID: in.ID, Name: "Linux hosts", Kind: KindSSH, Username: "scan2", Auth: AuthKey}, "b"); err != nil {
		t.Fatal(err)
	}
	c, err := v.Get(in.ID)
	if err != nil || c.PrivateKey != key || c.Name != "Linux hosts" || c.Username != "scan2" {
		t.Fatalf("after edit: %v %v", c, err)
	}
	// Switching to a password needs the password.
	_, err = v.Save(Input{ID: in.ID, Name: "Linux hosts", Kind: KindSSH, Username: "scan2", Auth: AuthPassword}, "b")
	var ie *InputError
	if !errors.As(err, &ie) {
		t.Fatalf("auth change without a secret = %v", err)
	}
	// Kind cannot change.
	if _, err := v.Save(Input{ID: in.ID, Name: "x", Kind: KindWinRM, Username: "scan2", Password: "p"}, "b"); !errors.As(err, &ie) {
		t.Fatalf("kind change = %v", err)
	}
	// Bad input is refused.
	bad := []Input{
		{Name: "", Kind: KindSSH, Username: "u", Auth: AuthPassword, Password: "p"},
		{Name: "a", Kind: KindSSH, Username: "-oProxyCommand=x", Auth: AuthPassword, Password: "p"},
		{Name: "b", Kind: KindSSH, Username: "u", Auth: AuthKey, PrivateKey: "ssh-ed25519 AAAA public"},
		{Name: "c", Kind: KindSSH, Username: "u", Auth: AuthKey, PrivateKey: "not a key"},
		{Name: "d", Kind: KindWinRM, Username: "u", Port: 5985, Password: "p"},
		{Name: "e", Kind: KindWinRM, Username: "u", Password: "p", CAPEM: "nope"},
		{Name: "f", Kind: "telnet", Username: "u", Password: "p"},
		{Name: "g", Kind: KindSSH, Username: "u", Auth: AuthPassword, Password: "line\nbreak"},
		{Name: "h", Kind: KindSSH, Username: "u", Auth: AuthPassword},
		{Name: "Linux hosts", Kind: KindSSH, Username: "u", Auth: AuthPassword, Password: "p"},
	}
	for _, b := range bad {
		if _, err := v.Save(b, "x"); !errors.As(err, &ie) {
			t.Errorf("Save(%+v) = %v, want an input error", b.Name, err)
		}
	}
	// A protected key needs its passphrase, and the right one.
	pkey, _ := testKey(t, "right")
	if _, err := v.Save(Input{Name: "p1", Kind: KindSSH, Username: "u", Auth: AuthKey, PrivateKey: pkey}, "x"); !errors.As(err, &ie) {
		t.Errorf("protected key without passphrase = %v", err)
	}
	if _, err := v.Save(Input{Name: "p2", Kind: KindSSH, Username: "u", Auth: AuthKey, PrivateKey: pkey, Passphrase: "wrong"}, "x"); !errors.As(err, &ie) {
		t.Errorf("protected key, wrong passphrase = %v", err)
	}
}

func TestVaultDeleteInUse(t *testing.T) {
	v, _ := openTestVault(t)
	in, err := v.Save(Input{Name: "w", Kind: KindWinRM, Username: "scan", Password: testPassword}, "a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Delete(in.ID, func(id string) bool { return id == in.ID }); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete in use = %v", err)
	}
	if _, err := v.Delete(in.ID, func(string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Delete(in.ID, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete again = %v", err)
	}
}

func TestRoutes(t *testing.T) {
	v, _ := openTestVault(t)
	inUse := map[string]bool{}
	routes := v.Routes(func(id string) bool { return inUse[id] })
	for _, k := range []string{"GET /api/credentials", "POST /api/credentials", "DELETE /api/credentials/{id}"} {
		if routes[k] == nil {
			t.Fatalf("no route %q", k)
		}
	}
	mux := http.NewServeMux()
	for p, h := range routes {
		mux.HandleFunc(p, h)
	}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	w := do("POST", "/api/credentials", `{"name":"Windows","kind":"winrm","username":"scan","password":"`+testPassword+`"}`)
	if w.Code != 200 || strings.Contains(w.Body.String(), testPassword) {
		t.Fatalf("POST = %d %s", w.Code, w.Body)
	}
	var info Info
	_ = json.Unmarshal(w.Body.Bytes(), &info)
	// Edit without the password keeps it.
	w = do("POST", "/api/credentials", `{"id":"`+info.ID+`","name":"Windows 2","kind":"winrm","username":"scan"}`)
	if w.Code != 200 {
		t.Fatalf("edit = %d %s", w.Code, w.Body)
	}
	if c, _ := v.Get(info.ID); c.Password != testPassword {
		t.Fatal("edit lost the password")
	}
	w = do("GET", "/api/credentials", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), testPassword) || !strings.Contains(w.Body.String(), `"has_password":true`) {
		t.Fatalf("GET = %d %s", w.Code, w.Body)
	}
	if w = do("POST", "/api/credentials", `{"name":"x","kind":"bad","username":"u","password":"p"}`); w.Code != 400 {
		t.Fatalf("bad POST = %d", w.Code)
	}
	inUse[info.ID] = true
	if w = do("DELETE", "/api/credentials/"+info.ID, ""); w.Code != 409 {
		t.Fatalf("DELETE in use = %d", w.Code)
	}
	inUse[info.ID] = false
	if w = do("DELETE", "/api/credentials/"+info.ID, ""); w.Code != 200 {
		t.Fatalf("DELETE = %d %s", w.Code, w.Body)
	}
	if w = do("DELETE", "/api/credentials/"+info.ID, ""); w.Code != 404 {
		t.Fatalf("DELETE again = %d", w.Code)
	}
}
