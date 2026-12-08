// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package credscan

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"
)

// fakeWinRM answers the WS-Management messages Vigil sends, the way
// Windows does, with the fixture inventory as the script's output. It
// signs in with Basic or with NTLM (it checks the NTLM messages' shape
// and user name, not the password's hash).
type fakeWinRM struct {
	t       *testing.T
	srv     *httptest.Server
	mode    string // "basic" or "ntlm"
	user    string
	pass    string
	output  string
	mu      sync.Mutex
	actions []string
	authed  map[string]bool
	recv    int
	badCmd  []string
	exit    string
}

var actionRE = regexp.MustCompile(`<a:Action[^>]*>([^<]+)</a:Action>`)
var cmdRE = regexp.MustCompile(`<rsp:Command>([^<]*)</rsp:Command><rsp:Arguments>([^<]*)</rsp:Arguments>`)

func newFakeWinRM(t *testing.T, mode string) *fakeWinRM {
	f := &fakeWinRM{t: t, mode: mode, user: `CORP\svc-vigil`, pass: testPassword, authed: map[string]bool{}, exit: "0",
		output: base64.StdEncoding.EncodeToString([]byte(fixture(t, "windows.json"))) + "\r\n"}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.handle))
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeWinRM) port() int { return f.srv.Listener.Addr().(*net.TCPAddr).Port }

func (f *fakeWinRM) caPEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw}))
}

// ntlmChallenge is a minimal NTLM CHALLENGE message (unicode, NTLMv2,
// an empty target info list).
func ntlmChallenge() []byte {
	b := make([]byte, 52)
	copy(b, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:], 2)
	binary.LittleEndian.PutUint32(b[16:], 48)                         // target name offset (empty)
	binary.LittleEndian.PutUint32(b[20:], 0x1|0x200|0x80000|0x800000) // unicode, NTLM, ESS, target info
	copy(b[24:32], "8bytes!!")
	binary.LittleEndian.PutUint16(b[40:], 4) // target info: just MsvAvEOL
	binary.LittleEndian.PutUint16(b[42:], 4)
	binary.LittleEndian.PutUint32(b[44:], 48)
	return b
}

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, r := range u {
		binary.LittleEndian.PutUint16(b[2*i:], r)
	}
	return b
}

func (f *fakeWinRM) signIn(w http.ResponseWriter, r *http.Request) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.authed[r.RemoteAddr] {
		return true
	}
	auth := r.Header.Get("Authorization")
	switch f.mode {
	case "basic":
		if u, p, ok := r.BasicAuth(); ok && u == f.user && p == f.pass {
			return true
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="WSMAN"`)
	case "ntlm":
		if strings.HasPrefix(auth, "Basic ") {
			f.t.Error("a Basic sign-in was sent to a server that asked for NTLM")
		}
		if tok, ok := strings.CutPrefix(auth, "Negotiate "); ok {
			msg, _ := base64.StdEncoding.DecodeString(tok)
			if len(msg) >= 12 && string(msg[:8]) == "NTLMSSP\x00" {
				switch binary.LittleEndian.Uint32(msg[8:]) {
				case 1:
					w.Header().Set("WWW-Authenticate", "Negotiate "+base64.StdEncoding.EncodeToString(ntlmChallenge()))
					w.WriteHeader(http.StatusUnauthorized)
					return false
				case 3:
					if bytes.Contains(msg, utf16le("svc-vigil")) && bytes.Contains(msg, utf16le("CORP")) && !bytes.Contains(msg, utf16le(f.pass)) {
						f.authed[r.RemoteAddr] = true
						return true
					}
				}
			}
		}
		w.Header().Set("WWW-Authenticate", "Negotiate")
	}
	w.WriteHeader(http.StatusUnauthorized)
	return false
}

const soapHead = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header></s:Header><s:Body>`
const soapTail = `</s:Body></s:Envelope>`

func (f *fakeWinRM) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.signIn(w, r) {
		return
	}
	m := actionRE.FindSubmatch(body)
	if m == nil || r.URL.Path != "/wsman" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	action := string(m[1])
	f.mu.Lock()
	f.actions = append(f.actions, action[strings.LastIndexByte(action, '/')+1:])
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
	switch action {
	case actCreat:
		fmt.Fprint(w, soapHead+`<rsp:Shell><rsp:ShellId>11111111-2222-3333-4444-555555555555</rsp:ShellId></rsp:Shell>`+soapTail)
	case actCmd:
		c := cmdRE.FindSubmatch(body)
		if c == nil || string(c[1])+" "+string(c[2]) != WindowsCommand {
			f.mu.Lock()
			f.badCmd = append(f.badCmd, string(body))
			f.mu.Unlock()
		}
		fmt.Fprint(w, soapHead+`<rsp:CommandResponse><rsp:CommandId>CMD-1</rsp:CommandId></rsp:CommandResponse>`+soapTail)
	case actRecv:
		f.mu.Lock()
		f.recv++
		n := f.recv
		f.mu.Unlock()
		switch n {
		case 1: // Windows says "nothing yet" with a timeout fault.
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, soapHead+`<s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-US">The WS-Management service cannot complete the operation within the time specified in OperationTimeout.</s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="2150858793" Machine="x"><f:Message></f:Message></f:WSManFault></s:Detail></s:Fault>`+soapTail)
		case 2:
			half := len(f.output) / 2
			fmt.Fprint(w, soapHead+`<rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="CMD-1">`+
				base64.StdEncoding.EncodeToString([]byte(f.output[:half]))+`</rsp:Stream><rsp:Stream Name="stderr" CommandId="CMD-1">`+
				base64.StdEncoding.EncodeToString([]byte(`#< CLIXML`+"\r\n"+`<Objs><S S="Error">Get-HotFix : boom_x000D__x000A_</S></Objs>`))+
				`</rsp:Stream><rsp:CommandState CommandId="CMD-1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running"/></rsp:ReceiveResponse>`+soapTail)
		default:
			half := len(f.output) / 2
			fmt.Fprint(w, soapHead+`<rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="CMD-1">`+
				base64.StdEncoding.EncodeToString([]byte(f.output[half:]))+`</rsp:Stream><rsp:Stream Name="stdout" CommandId="CMD-1" End="true"></rsp:Stream>`+
				`<rsp:CommandState CommandId="CMD-1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>`+f.exit+`</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>`+soapTail)
		}
	case actSig, actDel:
		fmt.Fprint(w, soapHead+soapTail)
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func (f *fakeWinRM) done() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.badCmd) > 0 {
		f.t.Errorf("ran another command than WindowsCommand: %q", f.badCmd)
	}
	return slices.Clone(f.actions)
}

func winrmLogin(f *fakeWinRM) Credential {
	return Credential{ID: "winwinwin", Name: "Windows", Kind: KindWinRM, Username: f.user, Auth: AuthPassword,
		Password: f.pass, Port: f.port(), CAPEM: f.caPEM()}
}

func TestCollectWinRMBasic(t *testing.T) {
	f := newFakeWinRM(t, "basic")
	inv, err := Collect(context.Background(), "127.0.0.1", f.port(), winrmLogin(f), nil)
	if err != nil {
		t.Fatal(err)
	}
	if inv.OS != "windows" || inv.WindowsBuild != "10.0.22631.4460" || inv.WindowsProduct != "Windows 11 Pro" ||
		inv.WindowsDisplayVersion != "23H2" || inv.Method != KindWinRM || inv.Arch != "x64" {
		t.Errorf("inventory = %+v", inv)
	}
	if !slices.Equal(inv.KBs, []string{"KB5043080", "KB5044284"}) || len(inv.Packages) != 3 || inv.Packages[0].Format != "windows" || inv.Packages[0].Vendor != "Google LLC" {
		t.Errorf("KBs %v, packages %+v", inv.KBs, inv.Packages)
	}
	acts := f.done()
	want := []string{"Create", "Command", "Receive", "Receive", "Receive", "Signal", "Delete"}
	if !slices.Equal(acts, want) {
		t.Errorf("WS-Management actions = %v, want %v", acts, want)
	}
}

func TestCollectWinRMNTLM(t *testing.T) {
	f := newFakeWinRM(t, "ntlm")
	// With certificate checks off, Basic is never allowed; NTLM still is.
	c := winrmLogin(f)
	c.CAPEM, c.InsecureSkipVerify = "", true
	inv, err := Collect(context.Background(), "127.0.0.1", f.port(), c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if inv.WindowsBuild != "10.0.22631.4460" {
		t.Errorf("inventory = %+v", inv)
	}
	f.done()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.authed) == 0 {
		t.Error("the NTLM handshake did not complete")
	}
}

func TestCollectWinRMFailures(t *testing.T) {
	// Wrong password.
	f := newFakeWinRM(t, "basic")
	c := winrmLogin(f)
	c.Password = "nope-nope"
	_, err := Collect(context.Background(), "127.0.0.1", f.port(), c, nil)
	if err == nil || !strings.Contains(err.Error(), "refused the sign-in") || strings.Contains(err.Error(), "nope-nope") {
		t.Fatalf("wrong password: %v", err)
	}
	// Untrusted certificate: refused before any sign-in.
	c = winrmLogin(f)
	c.CAPEM = ""
	if _, err := Collect(context.Background(), "127.0.0.1", f.port(), c, nil); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("untrusted certificate: %v", err)
	}
	// The script fails: the error has its message, from CLIXML.
	f2 := newFakeWinRM(t, "basic")
	f2.exit = "1"
	_, err = Collect(context.Background(), "127.0.0.1", f2.port(), winrmLogin(f2), nil)
	if err == nil || !strings.Contains(err.Error(), "exit code 1") || !strings.Contains(err.Error(), "Get-HotFix : boom") {
		t.Fatalf("script failure: %v", err)
	}
	if acts := f2.done(); acts[len(acts)-1] != "Delete" {
		t.Errorf("the shell was not deleted after a failure: %v", acts)
	}
}

func TestEncodedCommand(t *testing.T) {
	if !strings.HasPrefix(WindowsCommand, "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand ") {
		t.Fatal(WindowsCommand)
	}
	if len(WindowsCommand) > 8000 {
		t.Fatalf("the command line is %d characters; Windows takes 8191", len(WindowsCommand))
	}
	b, _ := base64.StdEncoding.DecodeString(strings.Fields(WindowsCommand)[5])
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	if string(utf16.Decode(u)) != WindowsScript {
		t.Fatal("the encoded command is not the script")
	}
	// The script only reads.
	for _, verb := range []string{"Set-", "Remove-", "New-", "Install-", "Invoke-Expression", "Start-", "Stop-", "Restart-"} {
		if strings.Contains(WindowsScript, verb) {
			t.Errorf("the script uses %s", verb)
		}
	}
}

func TestParseWindows(t *testing.T) {
	// PowerShell leaves a single-item array unwrapped; older Windows have
	// no DisplayVersion or UBR.
	inv, err := parseWindows([]byte(`{"caption":"Microsoft Windows Server 2012 R2 Standard","version":"6.3.9600","current_build":"9600","ubr":"","release_id":"","hotfixes":"KB5041828","software":{"name":"x","version":"1"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if inv.WindowsBuild != "6.3.9600.0" || !slices.Equal(inv.KBs, []string{"KB5041828"}) || len(inv.Packages) != 1 {
		t.Errorf("inventory = %+v", inv)
	}
	for _, bad := range []string{``, `[]`, `{"current_build":"abc"}`, `{"current_build":"1;rm"}`} {
		if _, err := parseWindows([]byte(bad)); err == nil {
			t.Errorf("parseWindows(%q) succeeded", bad)
		}
	}
}
