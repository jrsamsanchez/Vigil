// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jrsamsanchez/vigil/internal/store"
)

// AdminUser is the account Vigil creates on first start.
const AdminUser = "vigiladmin"

// MinPasswordLen is the shortest password people may choose.
const MinPasswordLen = 12

// pbkdf2Iterations is a variable so tests can lower it.
var pbkdf2Iterations = 600_000

// account is the stored sign-in of the admin.
type account struct {
	User       string `json:"user"`
	Salt       string `json:"salt"`
	Hash       string `json:"hash"`
	Iterations int    `json:"iterations"`
	MustChange bool   `json:"must_change"`
}

// Auth checks passwords and keeps sessions in memory: a restart signs
// everyone out.
type Auth struct {
	dir string
	mu  sync.Mutex
	acc account

	sessions map[string]session
	failures map[string]failure
	now      func() time.Time
}

type session struct {
	User    string
	Expires time.Time
}

type failure struct {
	Count int
	Until time.Time
}

// SessionTTL is how long a sign-in lasts.
const SessionTTL = 12 * time.Hour

// LoadAuth reads the account, or creates the admin with a random password
// written to initial-password in the data folder. created reports that.
func LoadAuth(dir string) (a *Auth, initial string, err error) {
	a = &Auth{dir: dir, sessions: map[string]session{}, failures: map[string]failure{}, now: time.Now}
	b, err := os.ReadFile(filepath.Join(dir, "account.json"))
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &a.acc); err != nil {
			return nil, "", err
		}
		return a, "", nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, "", err
	}
	initial = randomToken(18)
	if err := a.setPassword(initial, true); err != nil {
		return nil, "", err
	}
	if err := store.WriteFile(filepath.Join(dir, "initial-password"), []byte(initial+"\n")); err != nil {
		return nil, "", err
	}
	return a, initial, nil
}

// MustChange reports whether the password is still the generated one.
func (a *Auth) MustChange() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.acc.MustChange
}

func (a *Auth) setPassword(pw string, mustChange bool) error {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	h, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iterations, 32)
	if err != nil {
		return err
	}
	acc := account{User: AdminUser, Salt: base64.StdEncoding.EncodeToString(salt),
		Hash: base64.StdEncoding.EncodeToString(h), Iterations: pbkdf2Iterations, MustChange: mustChange}
	b, _ := json.MarshalIndent(acc, "", " ")
	if err := store.WriteFile(filepath.Join(a.dir, "account.json"), b); err != nil {
		return err
	}
	a.acc = acc
	return nil
}

func (a *Auth) check(user, pw string) bool {
	salt, err1 := base64.StdEncoding.DecodeString(a.acc.Salt)
	want, err2 := base64.StdEncoding.DecodeString(a.acc.Hash)
	if err1 != nil || err2 != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, a.acc.Iterations, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1 && subtle.ConstantTimeCompare([]byte(user), []byte(a.acc.User)) == 1
}

// ErrSlowDown means too many wrong passwords from one address.
var ErrSlowDown = errors.New("too many wrong passwords; wait a minute and try again")

// SignIn checks the password and returns a new session token. After 5
// wrong passwords from an address it refuses that address for a minute,
// doubling up to an hour.
func (a *Auth) SignIn(user, pw, from string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if f := a.failures[from]; now.Before(f.Until) {
		return "", ErrSlowDown
	}
	if !a.check(user, pw) {
		f := a.failures[from]
		f.Count++
		if f.Count >= 5 {
			wait := time.Minute << min(f.Count-5, 6)
			f.Until = now.Add(min(wait, time.Hour))
		}
		a.failures[from] = f
		return "", errors.New("wrong user name or password")
	}
	delete(a.failures, from)
	tok := randomToken(32)
	a.sessions[tok] = session{User: a.acc.User, Expires: now.Add(SessionTTL)}
	return tok, nil
}

// Session returns the user of a valid session token.
func (a *Auth) Session(tok string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[tok]
	if !ok {
		return "", false
	}
	if a.now().After(s.Expires) {
		delete(a.sessions, tok)
		return "", false
	}
	return s.User, true
}

// SignOut ends a session.
func (a *Auth) SignOut(tok string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, tok)
}

// ChangePassword checks the current password, sets the new one, removes
// the initial-password file and ends every other session.
func (a *Auth) ChangePassword(keep, current, next string) error {
	if utf8.RuneCountInString(next) < MinPasswordLen {
		return errors.New("choose a password of at least 12 characters")
	}
	if next == current {
		return errors.New("choose a password different from the current one")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.check(a.acc.User, current) {
		return errors.New("the current password is wrong")
	}
	if err := a.setPassword(next, false); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(a.dir, "initial-password"))
	for tok := range a.sessions {
		if tok != keep {
			delete(a.sessions, tok)
		}
	}
	return nil
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
