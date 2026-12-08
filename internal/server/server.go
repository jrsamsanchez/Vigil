// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package server is Vigil's web server: the web interface (plain
// JavaScript, embedded in the binary) and the JSON API it uses.
//
// It serves HTTPS only, with a certificate it makes on first start, and has
// no default password: the first start writes a random one to the data
// folder, which must be changed at the first sign-in.
package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
	"github.com/jrsamsanchez/vigil/internal/scope"
	"github.com/jrsamsanchez/vigil/internal/store"
	"github.com/jrsamsanchez/vigil/web"
)

// Server holds what the handlers need.
type Server struct {
	Store  *store.Store
	Auth   *Auth
	Runner *Runner
	Log    *slog.Logger
	// Extra lets other parts (credentials, the vulnerability database)
	// add routes under /api/ that require a signed-in user. Each pattern
	// is a Go ServeMux pattern such as "GET /api/credentials".
	Extra map[string]http.HandlerFunc
	// Public adds routes that need no session: the scanners' API, which
	// checks a join token or a scanner's key itself.
	Public map[string]http.HandlerFunc
	// Info is shown on the Status page.
	Info func() map[string]any
}

const cookieName = "vigil_session"

// Handler returns the whole site.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(web.Static, "static")
	mux.Handle("GET /", http.FileServerFS(static))

	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.HandleFunc("GET /api/me", s.me)
	mux.HandleFunc("POST /api/password", s.authed(s.password, true))

	mux.HandleFunc("GET /api/scope", s.authed(s.getScope, false))
	mux.HandleFunc("PUT /api/scope", s.authed(s.putScope, false))
	mux.HandleFunc("GET /api/scans", s.authed(s.listScans, false))
	mux.HandleFunc("POST /api/scans", s.authed(s.startScan, false))
	mux.HandleFunc("GET /api/scans/{id}", s.authed(s.getScan, false))
	mux.HandleFunc("POST /api/scans/{id}/stop", s.authed(s.stopScan, false))
	mux.HandleFunc("GET /api/findings", s.authed(s.listFindings, false))
	mux.HandleFunc("POST /api/findings/state", s.authed(s.setFinding, false))
	mux.HandleFunc("GET /api/hosts", s.authed(s.hosts, false))
	mux.HandleFunc("GET /api/status", s.authed(s.status, false))
	for pattern, h := range s.Extra {
		mux.HandleFunc(pattern, s.authed(h, false))
	}
	for pattern, h := range s.Public {
		mux.HandleFunc(pattern, h)
	}
	for _, m := range []string{"GET", "POST", "PUT", "DELETE"} {
		mux.HandleFunc(m+" /api/", func(w http.ResponseWriter, r *http.Request) {
			writeErr(w, http.StatusNotFound, "no such API route")
		})
	}
	return securityHeaders(mux)
}

// ListenAndServe serves HTTPS on addr until ctx ends.
func (s *Server) ListenAndServe(ctx context.Context, addr string, cert tls.Certificate) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	err := srv.ListenAndServeTLS("", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// ctxUser is the context key of the signed-in user.
type ctxUser struct{}

// User returns the signed-in user of a request that passed authed.
func User(r *http.Request) string {
	u, _ := r.Context().Value(ctxUser{}).(string)
	return u
}

// authed requires a session. Requests that change something must also
// come from this site (Origin check and a custom header, which a form on
// another site cannot send). Until the generated password is changed, only
// the password change itself is allowed.
func (s *Server) authed(h http.HandlerFunc, allowMustChange bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "sign in first")
			return
		}
		user, ok := s.Auth.Session(c.Value)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "your sign-in has expired; sign in again")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameSite(r) {
			writeErr(w, http.StatusForbidden, "request refused: it did not come from Vigil's own pages")
			return
		}
		if !allowMustChange && s.Auth.MustChange() {
			writeErr(w, http.StatusForbidden, "choose your own password first")
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), ctxUser{}, user))
		h(w, r)
	}
}

func sameSite(r *http.Request) bool {
	if r.Header.Get("X-Vigil") != "1" {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	return true
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !sameSite(r) {
		writeErr(w, http.StatusForbidden, "request refused: it did not come from Vigil's own pages")
		return
	}
	var in struct{ User, Password string }
	if !readJSON(w, r, &in) {
		return
	}
	from, _, _ := net.SplitHostPort(r.RemoteAddr)
	tok, err := s.Auth.SignIn(in.User, in.Password, from)
	if err != nil {
		code := http.StatusUnauthorized
		if errors.Is(err, ErrSlowDown) {
			code = http.StatusTooManyRequests
		}
		if s.Log != nil {
			s.Log.Warn("sign-in failed", "user", in.User, "from", from)
		}
		writeErr(w, code, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(SessionTTL.Seconds())})
	writeJSON(w, map[string]any{"user": AdminUser, "must_change": s.Auth.MustChange()})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil && sameSite(r) {
		s.Auth.SignOut(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	writeJSON(w, map[string]any{})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "sign in first")
		return
	}
	user, ok := s.Auth.Session(c.Value)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "sign in first")
		return
	}
	writeJSON(w, map[string]any{"user": user, "must_change": s.Auth.MustChange()})
}

func (s *Server) password(w http.ResponseWriter, r *http.Request) {
	var in struct{ Current, New string }
	if !readJSON(w, r, &in) {
		return
	}
	c, _ := r.Cookie(cookieName)
	if err := s.Auth.ChangePassword(c.Value, in.Current, in.New); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]any{})
}

func (s *Server) getScope(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.Store.Scope()) }

func (s *Server) putScope(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Networks   []string `json:"networks"`
		Domains    []string `json:"domains"`
		Authorized bool     `json:"authorized"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !in.Authorized {
		writeErr(w, http.StatusBadRequest, "confirm that you own these networks or have permission to scan them")
		return
	}
	in.Networks, in.Domains = clean(in.Networks), clean(in.Domains)
	if _, err := scope.New(in.Networks, in.Domains); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sc := store.Scope{Networks: in.Networks, Domains: in.Domains, UpdatedBy: User(r), Updated: time.Now().UTC()}
	if err := s.Store.SetScope(sc); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.Log != nil {
		s.Log.Info("scope changed", "by", User(r), "networks", strings.Join(sc.Networks, ","), "domains", strings.Join(sc.Domains, ","))
	}
	writeJSON(w, sc)
}

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.Store.Scans())
}

func (s *Server) startScan(w http.ResponseWriter, r *http.Request) {
	var in store.ScanRequest
	if !readJSON(w, r, &in) {
		return
	}
	in.Targets, in.Skip = clean(in.Targets), clean(in.Skip)
	if in.Ports == "" {
		in.Ports = "top"
	}
	sc, err := s.Runner.Enqueue(in, User(r))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.Log != nil {
		s.Log.Info("scan queued", "scan", sc.ID, "by", User(r), "targets", strings.Join(in.Targets, ","))
	}
	writeJSON(w, sc)
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, ok := s.Store.Scan(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "no such scan")
		return
	}
	out := map[string]any{"scan": sc}
	if sc.Status == store.ScanDone {
		if res, err := s.Store.Result(id); err == nil {
			out["result"] = res
		}
	}
	writeJSON(w, out)
}

func (s *Server) stopScan(w http.ResponseWriter, r *http.Request) {
	if err := s.Runner.Stop(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]any{})
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "all" {
		state = ""
	} else if state == "" {
		state = store.StateOpen
	}
	writeJSON(w, s.Store.Findings(state))
}

func (s *Server) setFinding(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID, State, Note string }
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.Store.SetFindingState(in.ID, in.State, in.Note, User(r)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]any{})
}

// hostView is one host on the Hosts page.
type hostView struct {
	IP       string          `json:"ip"`
	Host     string          `json:"host"`
	Services []model.Service `json:"services"`
	Open     int             `json:"open_findings"`
	KEV      int             `json:"kev"`
	MaxRisk  float64         `json:"max_risk"`
}

func (s *Server) hosts(w http.ResponseWriter, r *http.Request) {
	svcs, err := s.Store.Hosts()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	by := map[string]*hostView{}
	var order []string
	for _, sv := range svcs {
		h, ok := by[sv.IP]
		if !ok {
			h = &hostView{IP: sv.IP, Host: sv.Host}
			by[sv.IP] = h
			order = append(order, sv.IP)
		}
		h.Services = append(h.Services, sv)
	}
	for _, f := range s.Store.Findings(store.StateOpen) {
		h, ok := by[f.IP]
		if !ok {
			h = &hostView{IP: f.IP, Host: f.Host}
			by[f.IP] = h
			order = append(order, f.IP)
		}
		h.Open++
		if f.KEV {
			h.KEV++
		}
		h.MaxRisk = max(h.MaxRisk, f.RiskScore)
	}
	out := make([]*hostView, 0, len(order))
	for _, ip := range order {
		out = append(out, by[ip])
	}
	writeJSON(w, out)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"data_folder": s.Store.Dir()}
	if s.Info != nil {
		for k, v := range s.Info() {
			out[k] = v
		}
	}
	writeJSON(w, out)
}

func clean(in []string) []string {
	var out []string
	for _, s := range in {
		for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ',' || r == '\r' }) {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// ReadJSON decodes a request body of at most 1 MB.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "could not read the request: "+err.Error())
		return false
	}
	return true
}

// WriteJSON and WriteErr are exported for routes added through Extra.
func WriteJSON(w http.ResponseWriter, v any) { writeJSON(w, v) }

// WriteErr answers with an error message people can read.
func WriteErr(w http.ResponseWriter, code int, msg string) { writeErr(w, code, msg) }

// ReadJSON decodes a request body for routes added through Extra.
func ReadJSON(w http.ResponseWriter, r *http.Request, v any) bool { return readJSON(w, r, v) }

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
