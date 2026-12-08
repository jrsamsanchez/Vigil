// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package credscan

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	ntlmssp "github.com/Azure/go-ntlmssp"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// WinRM: Vigil speaks just enough WS-Management to open a shell, run one
// fixed PowerShell script, read its output and close the shell (the
// Create, Command, Receive, Signal and Delete messages of MS-WSMV). It
// signs in with NTLM, or with Basic when the server asks for it and its
// certificate was verified, and only over HTTPS: never plain HTTP on 5985.
//
// The script only reads: the OS from Win32_OperatingSystem and the
// registry's CurrentVersion key, the installed updates from Get-HotFix,
// and the installed software from the Uninstall keys (64 and 32 bit). It
// prints its result as JSON in base64, so no console code page can
// garble it.

// WindowsScript is the one PowerShell script Vigil runs over WinRM.
const WindowsScript = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$kbs = @(Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.HotFixID })
$sw = @(foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
  $a = if ($k -like '*WOW6432Node*') { 'x86' } else { 'x64' }
  Get-ItemProperty -Path $k -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object {
    [ordered]@{ name = [string]$_.DisplayName; version = [string]$_.DisplayVersion; publisher = [string]$_.Publisher; arch = $a }
  }
})
$out = [ordered]@{
  caption = [string]$os.Caption; version = [string]$os.Version; build_number = [string]$os.BuildNumber
  os_arch = [string]$os.OSArchitecture; computer = [string]$os.CSName
  product_name = [string]$cv.ProductName; current_build = [string]$cv.CurrentBuild; ubr = [string]$cv.UBR
  display_version = [string]$cv.DisplayVersion; release_id = [string]$cv.ReleaseId
  hotfixes = $kbs; software = $sw
}
$json = ConvertTo-Json -InputObject $out -Compress -Depth 4
[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
`

// encodedCommand is WindowsScript as powershell.exe -EncodedCommand
// takes it: base64 of UTF-16LE.
func encodedCommand(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, r := range u {
		binary.LittleEndian.PutUint16(b[2*i:], r)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// WindowsCommand is the exact command line Vigil runs over WinRM.
var WindowsCommand = "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand " + encodedCommand(WindowsScript)

const (
	nsSoap   = "http://www.w3.org/2003/05/soap-envelope"
	nsAddr   = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
	nsWsman  = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
	nsMSWsm  = "http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"
	nsShell  = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
	uriCmd   = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd"
	actCreat = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"
	actDel   = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
	actCmd   = nsShell + "/Command"
	actRecv  = nsShell + "/Receive"
	actSig   = nsShell + "/Signal"
	stDone   = nsShell + "/CommandState/Done"
	sigTerm  = nsShell + "/signal/terminate"

	maxEnvelope     = 4 << 20
	winrmTimeout    = 5 * time.Minute
	receiveTimeoutS = 20
)

// wsman is one WinRM endpoint signed in to with one login.
type wsman struct {
	url        string
	client     *http.Client
	user, pass string
}

func newWsman(host, ip string, port int, c Credential) (*wsman, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: c.InsecureSkipVerify}
	// Check the certificate against the name the operator gave the host,
	// or against its address.
	if net.ParseIP(host) == nil && host != "" {
		tc.ServerName = host
	} else {
		tc.ServerName = ip
	}
	if c.CAPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(c.CAPEM)) {
			return nil, fmt.Errorf("the CA of login %s cannot be read", c.Name)
		}
		tc.RootCAs = pool
	}
	tr := &http.Transport{
		// Never through a proxy: the sign-in goes to the host only.
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: dialTimeout}).DialContext,
		TLSClientConfig:       tc,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: time.Duration(receiveTimeoutS+40) * time.Second,
		MaxConnsPerHost:       1, // NTLM signs in the connection
		MaxIdleConnsPerHost:   1,
		// HTTP/1.1 only: NTLM does not work over HTTP/2.
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	return &wsman{
		url: "https://" + net.JoinHostPort(ip, strconv.Itoa(port)) + "/wsman",
		client: &http.Client{
			Transport: ntlmssp.Negotiator{RoundTripper: tr, AllowBasicAuth: !c.InsecureSkipVerify},
			// A redirect could send the sign-in elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		user: c.Username,
		pass: c.Password,
	}, nil
}

func (w *wsman) close() { w.client.CloseIdleConnections() }

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func uuid() string {
	b := make([]byte, 16)
	_, _ = io.ReadFull(rand.Reader, b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// envelope builds one WS-Management request.
func (w *wsman) envelope(action, shellID string, options map[string]string, timeoutS int, body string) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	fmt.Fprintf(&b, `<env:Envelope xmlns:env="%s" xmlns:a="%s" xmlns:w="%s" xmlns:p="%s" xmlns:rsp="%s">`, nsSoap, nsAddr, nsWsman, nsMSWsm, nsShell)
	b.WriteString(`<env:Header>`)
	fmt.Fprintf(&b, `<a:To>%s</a:To>`, xmlEscape(w.url))
	fmt.Fprintf(&b, `<w:ResourceURI env:mustUnderstand="true">%s</w:ResourceURI>`, uriCmd)
	b.WriteString(`<a:ReplyTo><a:Address env:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>`)
	fmt.Fprintf(&b, `<a:Action env:mustUnderstand="true">%s</a:Action>`, action)
	b.WriteString(`<w:MaxEnvelopeSize env:mustUnderstand="true">512000</w:MaxEnvelopeSize>`)
	fmt.Fprintf(&b, `<a:MessageID>uuid:%s</a:MessageID>`, uuid())
	b.WriteString(`<w:Locale xml:lang="en-US" env:mustUnderstand="false"/><p:DataLocale xml:lang="en-US" env:mustUnderstand="false"/>`)
	fmt.Fprintf(&b, `<w:OperationTimeout>PT%dS</w:OperationTimeout>`, timeoutS)
	if shellID != "" {
		fmt.Fprintf(&b, `<w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet>`, xmlEscape(shellID))
	}
	if len(options) > 0 {
		keys := make([]string, 0, len(options))
		for k := range options {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		b.WriteString(`<w:OptionSet>`)
		for _, k := range keys {
			fmt.Fprintf(&b, `<w:Option Name="%s">%s</w:Option>`, xmlEscape(k), xmlEscape(options[k]))
		}
		b.WriteString(`</w:OptionSet>`)
	}
	b.WriteString(`</env:Header><env:Body>`)
	b.WriteString(body)
	b.WriteString(`</env:Body></env:Envelope>`)
	return []byte(b.String())
}

// soapFault is a WS-Management error.
type soapFault struct {
	Code   string `xml:"Body>Fault>Code>Subcode>Value"`
	Reason string `xml:"Body>Fault>Reason>Text"`
	Detail struct {
		Code    string `xml:"Code,attr"`
		Message string `xml:"Message"`
	} `xml:"Body>Fault>Detail>WSManFault"`
}

func (f soapFault) timedOut() bool {
	return strings.HasSuffix(f.Code, "TimedOut") || f.Detail.Code == "2150858793"
}

// errFault carries a fault, so the receive loop can tell a timeout.
type errFault struct{ f soapFault }

func (e *errFault) Error() string {
	msg := clean(strings.Join(strings.Fields(or(e.f.Detail.Message, e.f.Reason)), " "))
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return "WinRM error: " + or(msg, or(e.f.Code, "unknown fault"))
}

// post sends one request and returns the response body.
func (w *wsman) post(ctx context.Context, env []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(env))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	req.Header.Set("User-Agent", "Vigil")
	// The Negotiator turns this into NTLM (or Basic when allowed): it is
	// never sent before the server asks.
	req.SetBasicAuth(w.user, w.pass)
	resp, err := w.client.Do(req)
	if err != nil {
		var uerr interface{ Unwrap() error }
		if errors.As(err, &uerr) {
			// Drop the URL wrapper; it holds nothing secret, but is noise.
			return nil, uerr.Unwrap()
		}
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxEnvelope+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxEnvelope {
		return nil, errors.New("the WinRM answer is larger than Vigil reads")
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, errors.New("the host refused the sign-in (check the user name and password, and that the account may use WinRM)")
	case resp.StatusCode == http.StatusOK:
		return body, nil
	}
	var f soapFault
	if xml.Unmarshal(body, &f) == nil && (f.Code != "" || f.Reason != "" || f.Detail.Code != "") {
		return nil, &errFault{f}
	}
	return nil, fmt.Errorf("WinRM answered HTTP %d", resp.StatusCode)
}

type createResp struct {
	ShellID   string `xml:"Body>Shell>ShellId"`
	Selectors []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"Header>SelectorSet>Selector"`
	ResourceCreated []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"Body>ResourceCreated>ReferenceParameters>SelectorSet>Selector"`
}

type commandResp struct {
	CommandID string `xml:"Body>CommandResponse>CommandId"`
}

type receiveResp struct {
	Streams []struct {
		Name string `xml:"Name,attr"`
		Data string `xml:",chardata"`
	} `xml:"Body>ReceiveResponse>Stream"`
	State struct {
		State    string `xml:"State,attr"`
		ExitCode string `xml:"ExitCode"`
	} `xml:"Body>ReceiveResponse>CommandState"`
}

func (w *wsman) createShell(ctx context.Context) (string, error) {
	body := `<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>`
	b, err := w.post(ctx, w.envelope(actCreat, "", map[string]string{"WINRS_NOPROFILE": "TRUE", "WINRS_CODEPAGE": "65001"}, 60, body))
	if err != nil {
		return "", err
	}
	var r createResp
	if err := xml.Unmarshal(b, &r); err != nil {
		return "", fmt.Errorf("the WinRM answer cannot be read: %w", err)
	}
	id := strings.TrimSpace(r.ShellID)
	for _, s := range append(r.Selectors, r.ResourceCreated...) {
		if id == "" && s.Name == "ShellId" {
			id = strings.TrimSpace(s.Value)
		}
	}
	if id == "" || len(id) > 128 {
		return "", errors.New("WinRM opened no shell")
	}
	return id, nil
}

func (w *wsman) deleteShell(ctx context.Context, shellID string) {
	_, _ = w.post(ctx, w.envelope(actDel, shellID, nil, 60, ""))
}

// runCommand runs WindowsCommand and returns its standard output.
func (w *wsman) runCommand(ctx context.Context, shellID string) ([]byte, error) {
	exe, args, _ := strings.Cut(WindowsCommand, " ")
	body := `<rsp:CommandLine><rsp:Command>` + xmlEscape(exe) + `</rsp:Command><rsp:Arguments>` + xmlEscape(args) + `</rsp:Arguments></rsp:CommandLine>`
	b, err := w.post(ctx, w.envelope(actCmd, shellID, map[string]string{"WINRS_CONSOLEMODE_STDIN": "TRUE", "WINRS_SKIP_CMD_SHELL": "TRUE"}, 60, body))
	if err != nil {
		return nil, err
	}
	var cr commandResp
	if err := xml.Unmarshal(b, &cr); err != nil || strings.TrimSpace(cr.CommandID) == "" {
		return nil, errors.New("WinRM started no command")
	}
	cmdID := strings.TrimSpace(cr.CommandID)
	defer func() {
		sig := `<rsp:Signal CommandId="` + xmlEscape(cmdID) + `"><rsp:Code>` + sigTerm + `</rsp:Code></rsp:Signal>`
		_, _ = w.post(context.WithoutCancel(ctx), w.envelope(actSig, shellID, nil, 60, sig))
	}()
	var stdout, stderr bytes.Buffer
	recv := `<rsp:Receive><rsp:DesiredStream CommandId="` + xmlEscape(cmdID) + `">stdout stderr</rsp:DesiredStream></rsp:Receive>`
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b, err := w.post(ctx, w.envelope(actRecv, shellID, map[string]string{"WSMAN_CMDSHELL_OPTION_KEEPALIVE": "TRUE"}, receiveTimeoutS, recv))
		var f *errFault
		if errors.As(err, &f) && f.f.timedOut() {
			continue // nothing new yet
		}
		if err != nil {
			return nil, err
		}
		var r receiveResp
		if err := xml.Unmarshal(b, &r); err != nil {
			return nil, fmt.Errorf("the WinRM answer cannot be read: %w", err)
		}
		for _, s := range r.Streams {
			data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.Data))
			if err != nil {
				return nil, errors.New("the WinRM output is not base64")
			}
			buf := &stdout
			if s.Name == "stderr" {
				buf = &stderr
				if buf.Len() > 64<<10 {
					continue
				}
			}
			if stdout.Len()+len(data) > maxPackageOutput {
				return nil, errTooMuch
			}
			buf.Write(data)
		}
		if r.State.State == stDone {
			if code := strings.TrimSpace(r.State.ExitCode); code != "" && code != "0" {
				return nil, fmt.Errorf("the inventory script failed (exit code %s): %s", clean(code), firstLine(stderr.String()))
			}
			return stdout.Bytes(), nil
		}
	}
}

// firstLine is a short, printable excerpt of PowerShell's error output
// (which is CLIXML when it comes over WinRM).
var clixmlS = regexp.MustCompile(`<S S="Error">([^<]*)</S>`)

func firstLine(s string) string {
	if m := clixmlS.FindAllStringSubmatch(s, 3); len(m) > 0 {
		var parts []string
		for _, x := range m {
			parts = append(parts, strings.ReplaceAll(x[1], "_x000D__x000A_", " "))
		}
		s = strings.Join(parts, " ")
	}
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300]
	}
	return clean(s)
}

func collectWinRM(ctx context.Context, host, ip string, port int, c Credential) (*model.Inventory, error) {
	if c.Auth != AuthPassword || c.Password == "" {
		return nil, fmt.Errorf("login %s has no password", c.Name)
	}
	ctx, cancel := context.WithTimeout(ctx, winrmTimeout)
	defer cancel()
	w, err := newWsman(host, ip, port, c)
	if err != nil {
		return nil, err
	}
	defer w.close()
	shellID, err := w.createShell(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		w.deleteShell(dctx, shellID)
	}()
	out, err := w.runCommand(ctx, shellID)
	if err != nil {
		return nil, fmt.Errorf("signed in, but %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		return nil, errors.New("signed in, but the inventory script's output cannot be read")
	}
	inv, err := parseWindows(raw)
	if err != nil {
		return nil, fmt.Errorf("signed in, but %w", err)
	}
	return inv, nil
}

// windowsReport is what WindowsScript prints.
type windowsReport struct {
	Caption        string          `json:"caption"`
	Version        string          `json:"version"`
	BuildNumber    string          `json:"build_number"`
	OSArch         string          `json:"os_arch"`
	Computer       string          `json:"computer"`
	ProductName    string          `json:"product_name"`
	CurrentBuild   string          `json:"current_build"`
	UBR            string          `json:"ubr"`
	DisplayVersion string          `json:"display_version"`
	ReleaseID      string          `json:"release_id"`
	Hotfixes       json.RawMessage `json:"hotfixes"`
	Software       json.RawMessage `json:"software"`
}

type windowsSoftware struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Publisher string `json:"publisher"`
	Arch      string `json:"arch"`
}

// list reads a JSON array, or a single value PowerShell left unwrapped.
func list[T any](raw json.RawMessage) []T {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var many []T
	if raw[0] == '[' {
		if json.Unmarshal(raw, &many) == nil {
			return many
		}
		return nil
	}
	var one T
	if json.Unmarshal(raw, &one) == nil {
		return []T{one}
	}
	return nil
}

var (
	kbRE     = regexp.MustCompile(`^KB[0-9]{4,8}$`)
	digitsRE = regexp.MustCompile(`^[0-9]{1,10}$`)
	majMinRE = regexp.MustCompile(`^([0-9]{1,3})\.([0-9]{1,3})\.`)
)

// parseWindows reads the script's JSON into an inventory. WindowsBuild is
// major.minor.CurrentBuild.UBR ("10.0.22631.4460").
func parseWindows(b []byte) (*model.Inventory, error) {
	var r windowsReport
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, errors.New("the inventory script's output is not the JSON Vigil expects")
	}
	inv := &model.Inventory{OS: "windows"}
	build, ubr := clean(r.CurrentBuild), clean(r.UBR)
	if !digitsRE.MatchString(build) {
		build = clean(r.BuildNumber)
	}
	if !digitsRE.MatchString(build) {
		return nil, errors.New("the host did not say its Windows build")
	}
	if !digitsRE.MatchString(ubr) {
		ubr = "0"
	}
	majMin := "10.0"
	if m := majMinRE.FindStringSubmatch(clean(r.Version)); m != nil {
		majMin = m[1] + "." + m[2]
	}
	inv.WindowsBuild = majMin + "." + build + "." + ubr
	inv.Kernel = inv.WindowsBuild
	// Windows 11 still says "Windows 10" in ProductName; the WMI caption
	// is right.
	inv.WindowsProduct = strings.TrimSpace(strings.TrimPrefix(clean(r.Caption), "Microsoft "))
	if inv.WindowsProduct == "" {
		inv.WindowsProduct = clean(r.ProductName)
	}
	inv.WindowsDisplayVersion = or(clean(r.DisplayVersion), clean(r.ReleaseID))
	inv.VersionID = inv.WindowsDisplayVersion
	inv.DistroID = "windows"
	inv.PrettyName = strings.TrimSpace(inv.WindowsProduct + " " + inv.WindowsDisplayVersion)
	switch a := strings.ToLower(clean(r.OSArch)); {
	case strings.Contains(a, "arm"):
		inv.Arch = "arm64"
	case strings.Contains(a, "64"):
		inv.Arch = "x64"
	case strings.Contains(a, "32"):
		inv.Arch = "x86"
	}
	seen := map[string]bool{}
	for _, kb := range list[string](r.Hotfixes) {
		kb = strings.ToUpper(strings.TrimSpace(kb))
		if kbRE.MatchString(kb) && !seen[kb] && len(inv.KBs) < 10_000 {
			seen[kb] = true
			inv.KBs = append(inv.KBs, kb)
		}
	}
	slices.Sort(inv.KBs)
	type key struct{ n, v, a string }
	sw := map[key]bool{}
	for _, s := range list[windowsSoftware](r.Software) {
		p := model.Package{Name: clean(s.Name), Version: clean(s.Version), Vendor: clean(s.Publisher), Arch: clean(s.Arch), Format: "windows"}
		k := key{p.Name, p.Version, p.Arch}
		if p.Name == "" || sw[k] || len(inv.Packages) >= maxPackages {
			continue
		}
		sw[k] = true
		inv.Packages = append(inv.Packages, p)
	}
	return inv, nil
}
