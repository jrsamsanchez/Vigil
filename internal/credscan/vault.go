// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package credscan runs credentialed (authenticated) scans without an
// agent: Vigil signs in to a host with a saved login, runs a fixed list of
// read-only commands, and reads the operating system and installed
// packages (on Windows, the build, the installed updates and software).
// The vulnerability database then matches that inventory to the
// distribution's or Microsoft's own advisories, which settles what a
// banner alone cannot: whether a backported fix is installed.
//
// Logins follow the same rules as Signalith's scan logins:
//
//   - Private keys, passphrases and passwords are encrypted with AES-256-GCM
//     before they are stored, each bound to its login (the login ID and the
//     field are the GCM additional data, so a secret cannot be moved to
//     another login or read back as another field).
//   - They are never sent back to the browser, written to a log, or put in
//     a result or warning: the API says only whether one is set.
//   - Editing a login keeps the saved secret unless a new one is entered.
//   - SSH keys are preferred over passwords. A password is sent to every
//     host the login is tried on, so a host that is not what it seems can
//     keep it and use it on the others; with a key, a host only ever sees a
//     signature.
//   - A login in use cannot be deleted.
package credscan

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/jrsamsanchez/vigil/internal/store"
)

// Login kinds.
const (
	KindSSH   = "ssh"   // Linux, macOS and other Unix systems
	KindWinRM = "winrm" // Windows, WinRM over HTTPS
)

// How a login signs in.
const (
	AuthKey      = "key"      // SSH private key (preferred)
	AuthPassword = "password" // SSH password, or the Windows account's password
)

// SSH host key policies.
const (
	// HostKeyTOFU trusts a host's key the first time it is seen, keeps it
	// in known_hosts, and refuses the host if its key ever changes.
	HostKeyTOFU = "tofu"
	// HostKeyStrict signs in only to hosts whose key is already in
	// known_hosts (put there by an admin, as OpenSSH writes it).
	HostKeyStrict = "strict"
)

// Default ports.
const (
	DefaultSSHPort   = 22
	DefaultWinRMPort = 5986
)

// PasswordNotice is shown with every password login. Show it in the UI.
const PasswordNotice = "A password is sent to every host this login is tried on: a host that is not what it seems " +
	"(a compromised one, or one an attacker put in the range) can keep it and use it on the others. " +
	"For Linux and macOS, use an SSH key instead: a host only ever sees a signature."

const (
	maxLogins      = 100
	maxNameLen     = 100
	maxKeyLen      = 16 << 10
	maxPasswordLen = 256
	maxCALen       = 64 << 10
	// maxKeyRounds is the most bcrypt rounds an encrypted OpenSSH key may
	// ask for; each costs about 10 ms. ssh-keygen uses 16.
	maxKeyRounds = 64
	masterKeyEnv = "VIGIL_MASTER_KEY_FILE"
)

var (
	// ErrNotFound is returned for a login ID that is not saved.
	ErrNotFound = errors.New("no such login")
	// ErrInUse is returned when deleting a login a scan uses.
	ErrInUse = errors.New("the login is in use: pick another login for the scans that use it first")
	// ErrUnreadable is returned when a saved secret cannot be decrypted
	// with this master key.
	ErrUnreadable = errors.New("the login's secret cannot be decrypted with this master key; enter it again")
)

// InputError is a problem with what was entered, shown to the user as is.
type InputError struct{ Msg string }

func (e *InputError) Error() string { return e.Msg }

func inputErrorf(format string, a ...any) error { return &InputError{Msg: fmt.Sprintf(format, a...)} }

// userRE is a user name: letters, digits and . _ - @ $, with DOMAIN\ in
// front for Windows. Neither part starts with punctuation, so a name is
// never read as an option.
var userRE = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,63}\\)?[A-Za-z0-9_][A-Za-z0-9._@$-]{0,127}$`)

var idRE = regexp.MustCompile(`^[a-z0-9]{8,64}$`)

// Credential is a login, decrypted for a scan. Its secrets never leave the
// process: they are left out of JSON, String and slog.
type Credential struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Username string `json:"username"`
	Auth     string `json:"auth"`
	// Port is the SSH port (22) or the WinRM HTTPS port (5986).
	Port int `json:"port"`

	// SSH only.
	PrivateKey    string `json:"-"` // PEM
	Passphrase    string `json:"-"`
	HostKeyPolicy string `json:"host_key_policy,omitempty"`

	// SSH (AuthPassword) and WinRM.
	Password string `json:"-"`

	// WinRM only. CAPEM, when set, is the CA (or the hosts' own
	// certificates) to trust; otherwise the system's CAs are used.
	// InsecureSkipVerify turns certificate checks off: anyone on the path
	// could then pose as the host and capture the sign-in.
	CAPEM              string `json:"-"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
}

// String keeps the secrets out of logs and error messages.
func (c Credential) String() string { return c.Kind + " login " + c.Name + " (" + c.Username + ")" }

// LogValue keeps the secrets out of structured logs.
func (c Credential) LogValue() slog.Value { return slog.StringValue(c.String()) }

// Info is a login as the API lists it: never its secrets.
type Info struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	Kind               string    `json:"kind"`
	Username           string    `json:"username"`
	Auth               string    `json:"auth"`
	Port               int       `json:"port"`
	HostKeyPolicy      string    `json:"host_key_policy,omitempty"`
	InsecureSkipVerify bool      `json:"insecure_skip_verify,omitempty"`
	HasCA              bool      `json:"has_ca"`
	HasKey             bool      `json:"has_key"`
	HasPassword        bool      `json:"has_password"`
	HasPassphrase      bool      `json:"has_passphrase"`
	UpdatedBy          string    `json:"updated_by,omitempty"`
	UpdatedAt          time.Time `json:"updated_at,omitzero"`
	// Readable is false when the secret cannot be decrypted with this
	// master key: enter it again.
	Readable bool `json:"readable"`
	// Notice is a warning to show with the login (password logins).
	Notice string `json:"notice,omitempty"`
}

// Input is a login as the browser saves it. An empty PrivateKey or
// Password keeps the saved one; an empty Passphrase keeps the saved one
// unless ClearPassphrase is set. An empty ID adds a login.
type Input struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Kind               string `json:"kind"`
	Username           string `json:"username"`
	Auth               string `json:"auth"`
	Port               int    `json:"port"`
	PrivateKey         string `json:"private_key"`
	Passphrase         string `json:"passphrase"`
	ClearPassphrase    bool   `json:"clear_passphrase"`
	Password           string `json:"password"`
	HostKeyPolicy      string `json:"host_key_policy"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`
	CAPEM              string `json:"ca_pem"`
}

// stored is a login as credentials.json keeps it: Secret and Passphrase
// are sealed (base64 of nonce and ciphertext).
type stored struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	Kind               string    `json:"kind"`
	Username           string    `json:"username"`
	Auth               string    `json:"auth"`
	Port               int       `json:"port"`
	HostKeyPolicy      string    `json:"host_key_policy,omitempty"`
	InsecureSkipVerify bool      `json:"insecure_skip_verify,omitempty"`
	CAPEM              string    `json:"ca_pem,omitempty"`
	Secret             string    `json:"secret"`
	Passphrase         string    `json:"passphrase,omitempty"`
	UpdatedBy          string    `json:"updated_by,omitempty"`
	UpdatedAt          time.Time `json:"updated_at,omitzero"`
}

type file struct {
	Version int      `json:"version"`
	Logins  []stored `json:"logins"`
}

// Vault keeps the logins in dir/credentials.json, encrypted with the
// master key in dir/master.key (or the file VIGIL_MASTER_KEY_FILE names).
type Vault struct {
	path  string
	aead  cipher.AEAD
	hosts *HostKeys
	now   func() time.Time

	mu     sync.Mutex
	logins []stored
}

// OpenVault opens the vault in dir, making the master key on first use.
func OpenVault(dir string) (*Vault, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	keyPath := os.Getenv(masterKeyEnv)
	if keyPath == "" {
		keyPath = filepath.Join(dir, "master.key")
	}
	key, err := loadMasterKey(keyPath)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	v := &Vault{path: filepath.Join(dir, "credentials.json"), aead: aead,
		hosts: NewHostKeys(filepath.Join(dir, "known_hosts")), now: time.Now}
	b, err := os.ReadFile(v.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		var f file
		if err := json.Unmarshal(b, &f); err != nil {
			return nil, fmt.Errorf("the saved logins in %s cannot be read: %w", v.path, err)
		}
		v.logins = f.Logins
	}
	return v, nil
}

// loadMasterKey reads the 32-byte key (64 hex digits, or 32 raw bytes),
// or makes one when the file does not exist yet.
func loadMasterKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		if err := store.WriteFile(path, []byte(hex.EncodeToString(key)+"\n")); err != nil {
			return nil, fmt.Errorf("making the master key: %w", err)
		}
		return key, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the master key: %w", err)
	}
	if k, err := hex.DecodeString(strings.TrimSpace(string(b))); err == nil && len(k) == 32 {
		return k, nil
	}
	if len(b) == 32 {
		return b, nil
	}
	return nil, fmt.Errorf("the master key %s is not 32 bytes (64 hex digits)", path)
}

// HostKeys returns the SSH host keys the vault keeps (dir/known_hosts).
func (v *Vault) HostKeys() *HostKeys { return v.hosts }

// additional data: the login ID and the field, so a sealed value is bound
// to its login and cannot be read back as another field.
func ad(id, field string) []byte { return []byte("vigil-login\x00" + id + "\x00" + field) }

func (v *Vault) seal(id, field, plain string) (string, error) {
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	out := v.aead.Seal(nonce, nonce, []byte(plain), ad(id, field))
	return base64.StdEncoding.EncodeToString(out), nil
}

func (v *Vault) open(id, field, sealed string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil || len(b) < v.aead.NonceSize()+v.aead.Overhead() {
		return "", ErrUnreadable
	}
	n := v.aead.NonceSize()
	plain, err := v.aead.Open(nil, b[:n], b[n:], ad(id, field))
	if err != nil {
		return "", ErrUnreadable
	}
	return string(plain), nil
}

func secretField(s stored) string { return s.Kind + "." + s.Auth + ".secret" }

func (v *Vault) info(s stored) Info {
	in := Info{ID: s.ID, Name: s.Name, Kind: s.Kind, Username: s.Username, Auth: s.Auth, Port: s.Port,
		HostKeyPolicy: s.HostKeyPolicy, InsecureSkipVerify: s.InsecureSkipVerify, HasCA: s.CAPEM != "",
		HasKey: s.Auth == AuthKey && s.Secret != "", HasPassword: s.Auth == AuthPassword && s.Secret != "",
		HasPassphrase: s.Passphrase != "", UpdatedBy: s.UpdatedBy, UpdatedAt: s.UpdatedAt}
	_, err := v.open(s.ID, secretField(s), s.Secret)
	in.Readable = err == nil
	if s.Passphrase != "" {
		_, err := v.open(s.ID, "passphrase", s.Passphrase)
		in.Readable = in.Readable && err == nil
	}
	if s.Auth == AuthPassword {
		in.Notice = PasswordNotice
	}
	return in
}

// List returns the logins, without their secrets, sorted by name.
func (v *Vault) List() []Info {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]Info, 0, len(v.logins))
	for _, s := range v.logins {
		out = append(out, v.info(s))
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

// Get returns the login id, decrypted. It is for scans only: never send
// the result to a browser or log its secrets.
func (v *Vault) Get(id string) (Credential, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	i := v.index(id)
	if i < 0 {
		return Credential{}, ErrNotFound
	}
	s := v.logins[i]
	c := Credential{ID: s.ID, Name: s.Name, Kind: s.Kind, Username: s.Username, Auth: s.Auth, Port: s.Port,
		HostKeyPolicy: s.HostKeyPolicy, CAPEM: s.CAPEM, InsecureSkipVerify: s.InsecureSkipVerify}
	secret, err := v.open(s.ID, secretField(s), s.Secret)
	if err != nil {
		return Credential{}, fmt.Errorf("%s: %w", s.Name, ErrUnreadable)
	}
	if s.Auth == AuthKey {
		c.PrivateKey = secret
		if s.Passphrase != "" {
			if c.Passphrase, err = v.open(s.ID, "passphrase", s.Passphrase); err != nil {
				return Credential{}, fmt.Errorf("%s: %w", s.Name, ErrUnreadable)
			}
		}
	} else {
		c.Password = secret
	}
	return c, nil
}

func (v *Vault) index(id string) int {
	return slices.IndexFunc(v.logins, func(s stored) bool { return s.ID == id })
}

// Save adds a login (in.ID empty) or changes one, and returns it as listed.
// by names who saved it.
func (v *Vault) Save(in Input, by string) (Info, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var prev *stored
	if in.ID != "" {
		i := v.index(in.ID)
		if i < 0 {
			return Info{}, ErrNotFound
		}
		prev = &v.logins[i]
	} else if len(v.logins) >= maxLogins {
		return Info{}, inputErrorf("at most %d logins", maxLogins)
	}
	s, err := v.build(in, prev)
	if err != nil {
		return Info{}, err
	}
	s.UpdatedBy, s.UpdatedAt = by, v.now().UTC()
	next := slices.Clone(v.logins)
	if prev != nil {
		next[v.index(in.ID)] = s
	} else {
		next = append(next, s)
	}
	if err := v.write(next); err != nil {
		return Info{}, err
	}
	v.logins = next
	return v.info(s), nil
}

// Delete removes the login id, unless inUse says a scan uses it.
func (v *Vault) Delete(id string, inUse func(id string) bool) (Info, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	i := v.index(id)
	if i < 0 {
		return Info{}, ErrNotFound
	}
	if inUse != nil && inUse(id) {
		return Info{}, ErrInUse
	}
	gone := v.info(v.logins[i])
	next := slices.Delete(slices.Clone(v.logins), i, i+1)
	if err := v.write(next); err != nil {
		return Info{}, err
	}
	v.logins = next
	return gone, nil
}

func (v *Vault) write(list []stored) error {
	b, err := json.MarshalIndent(file{Version: 1, Logins: list}, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteFile(v.path, b)
}

func newID() (string, error) {
	b := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// build checks in and makes the login to store, keeping prev's secrets
// where in leaves them empty.
func (v *Vault) build(in Input, prev *stored) (stored, error) {
	s := stored{ID: in.ID, Name: strings.TrimSpace(in.Name), Kind: in.Kind, Username: strings.TrimSpace(in.Username),
		Auth: in.Auth, Port: in.Port, HostKeyPolicy: in.HostKeyPolicy, InsecureSkipVerify: in.InsecureSkipVerify,
		CAPEM: strings.TrimSpace(in.CAPEM)}
	if s.ID == "" {
		id, err := newID()
		if err != nil {
			return s, err
		}
		s.ID = id
	} else if !idRE.MatchString(s.ID) {
		return s, inputErrorf("the login has no valid ID; reload the page")
	}
	if s.Name == "" || len(s.Name) > maxNameLen || strings.ContainsFunc(s.Name, unicode.IsControl) {
		return s, inputErrorf("give the login a name of up to %d characters, such as Linux servers", maxNameLen)
	}
	for _, o := range v.logins {
		if o.ID != s.ID && strings.EqualFold(o.Name, s.Name) {
			return s, inputErrorf("another login is named %q; give each its own name", s.Name)
		}
	}
	if prev != nil && prev.Kind != s.Kind {
		return s, inputErrorf("%s: a login cannot change what it signs in to (SSH or WinRM); add a new one instead", s.Name)
	}
	if !userRE.MatchString(s.Username) {
		return s, inputErrorf("%s: the user name may have letters, digits and . _ - @ $, and DOMAIN\\ in front for Windows", s.Name)
	}
	switch s.Kind {
	case KindSSH:
		if strings.Contains(s.Username, `\`) {
			return s, inputErrorf("%s: an SSH user name has no DOMAIN\\ in front", s.Name)
		}
		if s.Port == 0 {
			s.Port = DefaultSSHPort
		}
		if s.Auth != AuthKey && s.Auth != AuthPassword {
			return s, inputErrorf("%s: sign in with a key (best) or a password", s.Name)
		}
		if s.HostKeyPolicy == "" {
			s.HostKeyPolicy = HostKeyTOFU
		}
		if s.HostKeyPolicy != HostKeyTOFU && s.HostKeyPolicy != HostKeyStrict {
			return s, inputErrorf("%s: the host key policy is tofu (trust on first use) or strict (known_hosts only)", s.Name)
		}
		if s.InsecureSkipVerify || s.CAPEM != "" {
			return s, inputErrorf("%s: certificate settings are for WinRM logins only", s.Name)
		}
	case KindWinRM:
		if s.Port == 0 {
			s.Port = DefaultWinRMPort
		}
		if s.Port == 5985 {
			return s, inputErrorf("%s: Vigil signs in to WinRM over HTTPS only (usually port 5986), never plain HTTP on 5985", s.Name)
		}
		if s.Auth == "" {
			s.Auth = AuthPassword
		}
		if s.Auth != AuthPassword {
			return s, inputErrorf("%s: a WinRM login signs in with a password", s.Name)
		}
		s.HostKeyPolicy = ""
		if s.CAPEM != "" {
			if len(s.CAPEM) > maxCALen || !x509.NewCertPool().AppendCertsFromPEM([]byte(s.CAPEM)) {
				return s, inputErrorf("%s: the CA is not a PEM certificate; paste it from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----", s.Name)
			}
			if s.InsecureSkipVerify {
				return s, inputErrorf("%s: give a CA or turn certificate checks off, not both", s.Name)
			}
		}
	default:
		return s, inputErrorf("%s: a login is ssh (Linux, macOS) or winrm (Windows)", s.Name)
	}
	if s.Port < 1 || s.Port > 65535 {
		return s, inputErrorf("%s: the port must be from 1 to 65535", s.Name)
	}

	secret := in.PrivateKey
	if s.Auth == AuthPassword {
		secret = in.Password
		if in.PrivateKey != "" || in.Passphrase != "" || in.ClearPassphrase {
			return s, inputErrorf("%s: only a private key has a passphrase; this login signs in with a password", s.Name)
		}
	} else if in.Password != "" {
		return s, inputErrorf("%s: this login signs in with a key; leave the password empty", s.Name)
	}
	if prev != nil && prev.Auth != s.Auth && secret == "" {
		return s, inputErrorf("%s: enter the %s, as it now signs in with one", s.Name, secretWord(s.Auth))
	}
	if prev == nil && secret == "" {
		return s, inputErrorf("%s: enter the %s", s.Name, secretWord(s.Auth))
	}
	field := secretField(s)
	switch {
	case secret != "":
		// A new key comes with its own passphrase, or none.
		if err := checkSecret(s, secret, in.Passphrase); err != nil {
			return s, err
		}
		var err error
		if s.Secret, err = v.seal(s.ID, field, secret); err != nil {
			return s, err
		}
		if in.Passphrase != "" {
			if s.Passphrase, err = v.seal(s.ID, "passphrase", in.Passphrase); err != nil {
				return s, err
			}
		}
	default:
		s.Secret, s.Passphrase = prev.Secret, prev.Passphrase
		if s.Auth != AuthKey || (in.Passphrase == "" && !in.ClearPassphrase) {
			break
		}
		// A new passphrase, or none, must still open the saved key.
		key, err := v.open(prev.ID, field, prev.Secret)
		if err != nil {
			return s, inputErrorf("%s: the saved key cannot be decrypted with this master key; enter it again", s.Name)
		}
		if err := checkSecret(s, key, in.Passphrase); err != nil {
			return s, err
		}
		s.Passphrase = ""
		if in.Passphrase != "" {
			if s.Passphrase, err = v.seal(s.ID, "passphrase", in.Passphrase); err != nil {
				return s, err
			}
		}
	}
	return s, nil
}

func secretWord(auth string) string {
	if auth == AuthKey {
		return "private key"
	}
	return "password"
}

// checkSecret checks a private key (one SSH reads, opened by phrase when
// it is protected) or a password.
func checkSecret(s stored, secret, phrase string) error {
	if s.Auth != AuthKey {
		if len(secret) > maxPasswordLen || strings.ContainsFunc(secret, unicode.IsControl) {
			return inputErrorf("%s: the password is longer than %d characters or has a line break or other control character", s.Name, maxPasswordLen)
		}
		return nil
	}
	if len(secret) > maxKeyLen {
		return inputErrorf("%s: that is too long for a private key", s.Name)
	}
	if len(phrase) > maxPasswordLen || strings.ContainsFunc(phrase, unicode.IsControl) {
		return inputErrorf("%s: the passphrase is longer than %d characters or has a line break or other control character", s.Name, maxPasswordLen)
	}
	if strings.Contains(secret, "PUBLIC KEY") || strings.HasPrefix(strings.TrimSpace(secret), "ssh-") {
		return inputErrorf("%s: that is the public key; paste the private key, which starts with -----BEGIN", s.Name)
	}
	if n, ok := keyRounds(secret); ok && n > maxKeyRounds {
		return inputErrorf("%s: the key's passphrase is protected with %d rounds, more than the %d Vigil opens; "+
			"set it again with ssh-keygen -p -a 16, or remove the passphrase (Vigil keeps the key encrypted)", s.Name, n, maxKeyRounds)
	}
	var err error
	if phrase != "" {
		if _, plain := ssh.ParseRawPrivateKey([]byte(secret)); plain == nil {
			return inputErrorf("%s: this key has no passphrase, so leave the passphrase empty", s.Name)
		}
		_, err = ssh.ParseRawPrivateKeyWithPassphrase([]byte(secret), []byte(phrase))
	} else {
		_, err = ssh.ParseRawPrivateKey([]byte(secret))
	}
	var missing *ssh.PassphraseMissingError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &missing):
		return inputErrorf("%s: the private key is protected with a passphrase; enter it too", s.Name)
	case errors.Is(err, x509.IncorrectPasswordError) || strings.Contains(err.Error(), "decryption password incorrect"):
		return inputErrorf("%s: the passphrase does not open the private key", s.Name)
	}
	return inputErrorf("%s: that is not a private key SSH can read; paste the whole file, from -----BEGIN to -----END", s.Name)
}

// keyRounds reads how many bcrypt rounds an OpenSSH private key's
// passphrase asks for; ok is false for any other key.
func keyRounds(secret string) (uint32, bool) {
	b, _ := pem.Decode([]byte(secret))
	if b == nil || b.Type != "OPENSSH PRIVATE KEY" {
		return 0, false
	}
	rest, ok := bytes.CutPrefix(b.Bytes, []byte("openssh-key-v1\x00"))
	if !ok {
		return 0, false
	}
	str := func() ([]byte, bool) {
		if len(rest) < 4 {
			return nil, false
		}
		n := binary.BigEndian.Uint32(rest)
		if uint64(n) > uint64(len(rest)-4) {
			return nil, false
		}
		v := rest[4 : 4+n]
		rest = rest[4+n:]
		return v, true
	}
	if _, ok := str(); !ok { // the cipher
		return 0, false
	}
	kdf, ok := str()
	if !ok || string(kdf) != "bcrypt" {
		return 0, false
	}
	opts, ok := str()
	if !ok {
		return 0, false
	}
	rest = opts
	if _, ok := str(); !ok || len(rest) < 4 { // the salt, then the rounds
		return 0, false
	}
	return binary.BigEndian.Uint32(rest), true
}
