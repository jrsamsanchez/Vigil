// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

// MaxResultBytes is the largest job result a scanner may send, unpacked.
const MaxResultBytes = 512 << 20

// Hub serves the scanners' API on the Vigil server and the admin API of
// the Scanners page.
type Hub struct {
	Reg  *Registry
	Work Work
	// Pin is the server's TLS key pin, put in join tokens.
	Pin     string
	Version string
	// Loopback is true when the server listens on this computer only, so
	// no scanner can reach it.
	Loopback bool
	// InScope reports whether a network is inside the scope.
	InScope func(netip.Prefix) bool
	// User returns the signed-in user of an admin request.
	User func(*http.Request) string
	Log  *slog.Logger
	// Executable is the program served at /download (os.Executable when
	// empty).
	Executable string

	mu    sync.Mutex
	wake  chan struct{}
	exeMu sync.Mutex
	exe   string // SHA-256 of Executable, once computed
}

// Wake tells waiting polls that there is new work.
func (h *Hub) Wake() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.wake != nil {
		close(h.wake)
	}
	h.wake = make(chan struct{})
}

func (h *Hub) woken() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.wake == nil {
		h.wake = make(chan struct{})
	}
	return h.wake
}

func (h *Hub) log() *slog.Logger {
	if h.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return h.Log
}

// Watch gives back the parts of scanners that went silent, until ctx ends.
func (h *Hub) Watch(ctx context.Context) {
	t := time.NewTicker(OfflineAfter / 6)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, id := range h.Reg.Silent() {
				h.Work.Lost(id)
			}
		}
	}
}

// ScannerRoutes are the routes scanners use. They take no session cookie:
// join takes a join token, the others the scanner's key.
func (h *Hub) ScannerRoutes() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"POST /api/scanner/v1/join":     h.join,
		"POST /api/scanner/v1/poll":     h.keyed(h.poll),
		"POST /api/scanner/v1/progress": h.keyed(h.progress),
		"POST /api/scanner/v1/result":   h.keyed(h.result),
		"GET /download/{file}":          h.download,
	}
}

type joinRequest struct {
	Secret string `json:"secret"`
	Name   string `json:"name"`
	Hello  Hello  `json:"hello"`
}

// JoinAnswer is the server's answer to a join.
type JoinAnswer struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Key  string `json:"key"`
}

func remote(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (h *Hub) join(w http.ResponseWriter, r *http.Request) {
	var in joinRequest
	if !readLoose(w, r, &in, 64<<10) {
		return
	}
	v, key, err := h.Reg.Join(in.Secret, in.Name, cleanHello(in.Hello), remote(r))
	if err != nil {
		h.log().Warn("scanner join refused", "from", remote(r), "err", err)
		code := http.StatusForbidden
		if !errors.Is(err, ErrBadToken) {
			code = http.StatusConflict
		}
		writeErr(w, code, err.Error())
		return
	}
	h.log().Info("scanner joined", "scanner", v.Name, "id", v.ID, "from", remote(r), "version", in.Hello.Version)
	writeJSON(w, JoinAnswer{ID: v.ID, Name: v.Name, Key: key})
}

func (h *Hub) keyed(next func(w http.ResponseWriter, r *http.Request, id string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			writeErr(w, http.StatusUnauthorized, "a scanner's key is needed")
			return
		}
		id, err := h.Reg.Authenticate(strings.TrimSpace(key))
		if err != nil {
			writeErr(w, http.StatusUnauthorized, err.Error())
			return
		}
		next(w, r, id)
	}
}

func cleanHello(in Hello) Hello {
	trim := func(s string, n int) string {
		s = cleanName(s)
		if len(s) > n {
			s = s[:n]
		}
		return s
	}
	out := Hello{Version: trim(in.Version, 64), OS: trim(in.OS, 32), Arch: trim(in.Arch, 32), Hostname: trim(in.Hostname, 128),
		Slots: min(max(in.Slots, 1), 16)}
	for _, a := range in.Addrs {
		if p, err := netip.ParsePrefix(a); err == nil && len(out.Addrs) < 64 {
			out.Addrs = append(out.Addrs, p.String())
		}
	}
	for _, j := range in.Running {
		if len(j) <= 128 && len(out.Running) < 64 {
			out.Running = append(out.Running, j)
		}
	}
	return out
}

func (h *Hub) poll(w http.ResponseWriter, r *http.Request, id string) {
	var in Hello
	if !readLoose(w, r, &in, 64<<10) {
		return
	}
	in = cleanHello(in)
	name, err := h.Reg.Seen(id, in, remote(r))
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	ans := PollAnswer{Name: name, Stop: h.Work.Reconcile(id, in.Running)}
	free := in.Slots - len(in.Running) + len(ans.Stop)
	waitFor := PollWait
	if r.URL.Query().Get("wait") == "0" {
		waitFor = 0 // a scanner that just started says hello at once
	}
	wait := time.NewTimer(waitFor)
	defer wait.Stop()
	for {
		woken := h.woken()
		if free > 0 {
			ans.Jobs = h.Work.Assign(id, free)
		}
		if len(ans.Jobs) > 0 || len(ans.Stop) > 0 {
			break
		}
		select {
		case <-woken:
			continue
		case <-wait.C:
		case <-r.Context().Done():
			// The scanner went away: hand back anything just assigned.
			return
		}
		break
	}
	if len(ans.Jobs) > 0 {
		h.log().Info("scan part sent to scanner", "scanner", name, "jobs", len(ans.Jobs))
	}
	writeJSON(w, ans)
}

type progressRequest struct {
	Job string `json:"job"`
	Progress
}

func (h *Hub) progress(w http.ResponseWriter, r *http.Request, id string) {
	var in progressRequest
	if !readLoose(w, r, &in, 4<<10) {
		return
	}
	writeJSON(w, map[string]bool{"stop": h.Work.Progress(id, in.Job, in.Progress)})
}

type resultRequest struct {
	Job string `json:"job"`
	Outcome
}

func (h *Hub) result(w http.ResponseWriter, r *http.Request, id string) {
	// A large result over a slow link may take longer than the server's
	// usual 30 seconds.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(15 * time.Minute))
	var body io.Reader = http.MaxBytesReader(w, r.Body, MaxResultBytes)
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(body)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "the result is not gzip")
			return
		}
		defer zr.Close()
		body = io.LimitReader(zr, MaxResultBytes+1)
	}
	var in resultRequest
	dec := json.NewDecoder(body)
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "could not read the result: "+err.Error())
		return
	}
	if err := h.Work.Finish(id, in.Job, in.Outcome); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, map[string]any{})
}

// download serves this program, so a new scanner gets the same version
// with one line. Only the server's own operating system and processor
// can be served.
func (h *Hub) download(w http.ResponseWriter, r *http.Request) {
	want := "vigil"
	if runtime.GOOS == "windows" {
		want = "vigil.exe"
	}
	if r.PathValue("file") != want {
		http.NotFound(w, r)
		return
	}
	path, err := h.exePath()
	if err != nil {
		writeErr(w, http.StatusNotFound, "this server can't find its own program")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeErr(w, http.StatusNotFound, "this server can't read its own program")
		return
	}
	defer f.Close()
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(15 * time.Minute))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+want+`"`)
	st, _ := f.Stat()
	http.ServeContent(w, r, want, st.ModTime(), f)
}

func (h *Hub) exePath() (string, error) {
	if h.Executable != "" {
		return h.Executable, nil
	}
	return os.Executable()
}

// ExeSHA256 is the SHA-256 of the program /download serves.
func (h *Hub) ExeSHA256() (string, error) {
	h.exeMu.Lock()
	defer h.exeMu.Unlock()
	if h.exe != "" {
		return h.exe, nil
	}
	path, err := h.exePath()
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return "", err
	}
	h.exe = hex.EncodeToString(sum.Sum(nil))
	return h.exe, nil
}

// AdminRoutes are the Scanners page's routes; the server requires a
// signed-in user for them.
func (h *Hub) AdminRoutes() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"GET /api/scanners":          h.list,
		"POST /api/scanners/tokens":  h.newToken,
		"PUT /api/scanners/settings": h.settings,
		"PUT /api/scanners/{id}":     h.update,
		"DELETE /api/scanners/{id}":  h.remove,
	}
}

func (h *Hub) serverInfo() map[string]any {
	info := map[string]any{"os": runtime.GOOS, "arch": runtime.GOARCH, "version": h.Version, "loopback": h.Loopback}
	if sum, err := h.ExeSHA256(); err == nil {
		info["download"] = true
		info["sha256"] = sum
	}
	return info
}

func (h *Hub) list(w http.ResponseWriter, r *http.Request) {
	scanners, tokens := h.Reg.List()
	s := h.Reg.Settings()
	writeJSON(w, map[string]any{
		"scanners": scanners,
		"tokens":   tokens,
		"settings": map[string]any{"local_scans": s.ScansLocally(), "server_url": s.ServerURL},
		"server":   h.serverInfo(),
	})
}

type tokenRequest struct {
	ServerURL string `json:"server_url"`
}

// Lines are the commands that join a scanner, for each platform.
type Lines struct {
	Linux   string `json:"linux"`
	Windows string `json:"windows"`
	// LinuxNeedsProgram and WindowsNeedsProgram are true when this server
	// can't hand out the program for that platform: it must be put on the
	// new computer first.
	LinuxNeedsProgram   bool   `json:"linux_needs_program"`
	WindowsNeedsProgram bool   `json:"windows_needs_program"`
	Manual              string `json:"manual"`
}

// MakeLines writes the join lines for a token.
func MakeLines(token, serverURL, pin, goos, goarch, sum string) Lines {
	l := Lines{Manual: "echo '" + token + "' | vigil join -\nvigil scanner"}
	l.LinuxNeedsProgram = goos != "linux" || sum == ""
	l.WindowsNeedsProgram = goos != "windows" || sum == ""
	if !l.LinuxNeedsProgram {
		l.Linux = fmt.Sprintf("curl -fsSk --proto '=https' --pinnedpubkey 'sha256//%s' %s/download/vigil -o vigil "+
			"&& echo '%s  vigil' | sha256sum -c --quiet && chmod +x vigil "+
			"&& echo '%s' | sudo ./vigil join --service -", PinBase64(pin), serverURL, sum, token)
	} else {
		l.Linux = fmt.Sprintf("echo '%s' | sudo vigil join --service -", token)
	}
	if !l.WindowsNeedsProgram {
		l.Windows = fmt.Sprintf("$u='%s/download/vigil.exe'; $f=\"$env:TEMP\\vigil.exe\"; "+
			"if ($PSVersionTable.PSVersion.Major -ge 6) { Invoke-WebRequest $u -OutFile $f -SkipCertificateCheck } "+
			"else { [Net.ServicePointManager]::SecurityProtocol='Tls12'; [Net.ServicePointManager]::ServerCertificateValidationCallback={$true}; Invoke-WebRequest $u -OutFile $f -UseBasicParsing }; "+
			"if ((Get-FileHash $f -Algorithm SHA256).Hash -ne '%s') { throw 'The download is not the program this server runs.' }; "+
			"'%s' | & $f join --service -", serverURL, strings.ToUpper(sum), token)
	} else {
		l.Windows = fmt.Sprintf("'%s' | .\\vigil.exe join --service -", token)
	}
	return l
}

func (h *Hub) newToken(w http.ResponseWriter, r *http.Request) {
	var in tokenRequest
	if !readBody(w, r, &in, 4<<10) {
		return
	}
	u, err := CheckServerURL(in.ServerURL)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if LoopbackURL(u) {
		writeErr(w, http.StatusBadRequest, "scanners on other computers can't reach "+u+": give this server's address on your network, such as https://vigil.example.com:8443")
		return
	}
	by := ""
	if h.User != nil {
		by = h.User(r)
	}
	tok, view, err := h.Reg.NewToken(u, h.Pin, by)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sum, _ := h.ExeSHA256()
	h.log().Info("scanner join token made", "by", by, "token", view.ID, "server_url", u)
	writeJSON(w, map[string]any{"token": tok, "id": view.ID, "expires": view.Expires,
		"lines": MakeLines(tok, u, h.Pin, runtime.GOOS, runtime.GOARCH, sum)})
}

func (h *Hub) settings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		LocalScans bool `json:"local_scans"`
	}
	if !readBody(w, r, &in, 4<<10) {
		return
	}
	if err := h.Reg.SetLocalScans(in.LocalScans); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	h.Wake()
	h.list(w, r)
}

func (h *Hub) update(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string   `json:"name"`
		Networks []string `json:"networks"`
	}
	if !readBody(w, r, &in, 64<<10) {
		return
	}
	v, err := h.Reg.Update(r.PathValue("id"), in.Name, in.Networks, h.InScope)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, v)
}

func (h *Hub) remove(w http.ResponseWriter, r *http.Request) {
	v, err := h.Reg.Remove(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	h.Work.Lost(v.ID)
	h.Wake()
	by := ""
	if h.User != nil {
		by = h.User(r)
	}
	h.log().Info("scanner removed", "scanner", v.Name, "id", v.ID, "by", by)
	writeJSON(w, v)
}

// readBody reads an admin request: a field the server doesn't know is an
// error. Scanners' requests use readLoose, so a scanner of a newer version
// can still talk to this server.
func readBody(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "could not read the request: "+err.Error())
		return false
	}
	return true
}

func readLoose(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "could not read the request: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
