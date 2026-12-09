// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint

import (
	"embed"
	"encoding/base64"
	"encoding/xml"
	"io/fs"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// Vigil also reads Rapid7's Recog fingerprints (BSD 2-Clause; see the
// recog folder's LICENSE and VERSION). The XML files are unmodified
// copies; .github/scripts/update-recog.sh refreshes them. Recog writes its
// patterns for Ruby, so each is translated to Go's regular expressions and
// kept only if it still matches every example Recog ships with it.

//go:embed recog/*.xml
var recogFiles embed.FS

type recogDB struct {
	Matches    string     `xml:"matches,attr"`
	DBType     string     `xml:"database_type,attr"`
	Preference string     `xml:"preference,attr"`
	Prints     []recogXML `xml:"fingerprint"`
}

type recogXML struct {
	Pattern  string `xml:"pattern,attr"`
	Flags    string `xml:"flags,attr"`
	Examples []struct {
		Attrs []xml.Attr `xml:",any,attr"`
		Text  string     `xml:",chardata"`
	} `xml:"example"`
	Params []struct {
		Pos   int    `xml:"pos,attr"`
		Name  string `xml:"name,attr"`
		Value string `xml:"value,attr"`
	} `xml:"param"`
}

type recogPrint struct {
	re     *regexp.Regexp
	params []recogParam
}

type recogParam struct {
	pos         int
	name, value string
}

// RecogStats says how many Recog fingerprints Vigil uses and how many it
// had to leave out (a Ruby feature Go lacks, or an example that no longer
// matched after translation).
type RecogStats struct {
	Used, Skipped int
}

var (
	recogOnce  sync.Once
	recogByKey map[string][][]recogPrint // match key -> files -> fingerprints in order
	recogStats RecogStats
)

func loadRecog() {
	recogByKey = map[string][][]recogPrint{}
	names, _ := fs.Glob(recogFiles, "recog/*.xml")
	for _, n := range names {
		b, err := recogFiles.ReadFile(n)
		if err != nil {
			continue
		}
		var db recogDB
		if err := xml.Unmarshal(b, &db); err != nil || db.Matches == "" {
			continue
		}
		var prints []recogPrint
		for _, x := range db.Prints {
			p, ok := compileRecog(x)
			if !ok {
				recogStats.Skipped++
				continue
			}
			recogStats.Used++
			prints = append(prints, p)
		}
		recogByKey[db.Matches] = append(recogByKey[db.Matches], prints)
	}
}

// Recog returns how many Recog fingerprints are in use.
func Recog() RecogStats {
	recogOnce.Do(loadRecog)
	return recogStats
}

var (
	rubyHex     = strings.NewReplacer(`\h`, `[0-9a-fA-F]`, `\H`, `[^0-9a-fA-F]`, `\Z`, `\n?\z`)
	unsupported = regexp.MustCompile(`\(\?[=!>]|\(\?<[=!]|\\[1-9GKXRk]|\(\?[a-z]*x|\\p\{\^`)
)

// translateRuby turns a Recog (Ruby) pattern into a Go one. In Ruby, ^
// and $ always match at line breaks, and the MULTILINE flag makes . match
// newlines (Go's s flag).
func translateRuby(pattern, flags string) (string, bool) {
	if unsupported.MatchString(pattern) {
		return "", false
	}
	f := "m"
	for _, fl := range strings.Split(flags, ",") {
		switch strings.TrimSpace(fl) {
		case "REG_ICASE":
			f += "i"
		case "REG_DOT_NEWLINE", "REG_MULTILINE":
			f += "s"
		}
	}
	return "(?" + f + ")" + rubyHex.Replace(pattern), true
}

func compileRecog(x recogXML) (recogPrint, bool) {
	src, ok := translateRuby(x.Pattern, x.Flags)
	if !ok {
		return recogPrint{}, false
	}
	re, err := regexp.Compile(src)
	if err != nil {
		return recogPrint{}, false
	}
	p := recogPrint{re: re}
	for _, pa := range x.Params {
		if pa.Pos < 0 || pa.Pos > re.NumSubexp() {
			return recogPrint{}, false
		}
		p.params = append(p.params, recogParam{pa.Pos, pa.Name, pa.Value})
	}
	// Keep it only if it behaves as Recog's own examples say.
	for _, ex := range x.Examples {
		text := ex.Text
		want := map[string]string{}
		for _, a := range ex.Attrs {
			switch a.Name.Local {
			case "_encoding":
				if a.Value != "base64" {
					return recogPrint{}, false
				}
				b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
				if err != nil {
					return recogPrint{}, false
				}
				text = string(b)
			case "_filename":
				text = "" // examples in separate files are not shipped
			default:
				want[a.Name.Local] = a.Value
			}
		}
		if text == "" {
			continue
		}
		got, ok := p.match(text)
		if !ok {
			return recogPrint{}, false
		}
		for k, v := range want {
			if got[k] != v {
				return recogPrint{}, false
			}
		}
	}
	return p, true
}

var interpolation = regexp.MustCompile(`\{([a-z0-9_.]+)\}`)

func (p recogPrint) match(text string) (map[string]string, bool) {
	m := p.re.FindStringSubmatch(text)
	if m == nil {
		return nil, false
	}
	out := map[string]string{}
	for _, pa := range p.params {
		if pa.pos > 0 {
			if v := m[pa.pos]; v != "" {
				out[pa.name] = v
			}
		} else {
			out[pa.name] = pa.value
		}
	}
	for k, v := range out {
		if strings.Contains(v, "{") {
			out[k] = interpolation.ReplaceAllStringFunc(v, func(s string) string { return out[s[1:len(s)-1]] })
		}
	}
	return out, true
}

// recogInputs are the texts Recog's matchers read, taken from what Vigil
// saw on the service.
func recogInputs(svc *model.Service) map[string][]string {
	in := map[string][]string{}
	add := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			in[k] = append(in[k], v)
		}
	}
	b := svc.Banner
	first := firstLineOf(b)
	switch {
	case strings.HasPrefix(b, "SSH-"):
		if _, rest, ok := strings.Cut(first, "-"); ok {
			if _, sw, ok := strings.Cut(rest, "-"); ok {
				add("ssh.banner", sw)
			}
		}
	case strings.HasPrefix(b, "HTTP/") || strings.HasPrefix(b, "RTSP/"):
		head, _, _ := strings.Cut(strings.ReplaceAll(b, "\r\n", "\n"), "\n\n")
		rtsp := strings.HasPrefix(b, "RTSP/")
		for _, l := range strings.Split(head, "\n")[1:] {
			k, v, ok := strings.Cut(l, ":")
			if !ok {
				continue
			}
			v = strings.TrimSpace(v)
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "server":
				if rtsp {
					add("rtsp_header.server", v)
					continue
				}
				add("http_header.server", v)
				for _, tok := range strings.Fields(v) {
					if strings.HasPrefix(tok, "(") {
						add("apache_os", strings.Trim(tok, "()"))
					} else {
						add("apache_modules", tok)
					}
				}
			case "set-cookie":
				add("http_header.cookie", v)
			case "www-authenticate":
				add("http_header.wwwauth", v)
			case "x-powered-by":
				add("http_header.x-powered-by", v)
			case "x-fortisandbox-version":
				add("http_header.x-fortisandbox-version", v)
			}
		}
		add("html_title", svc.Title)
	case strings.HasPrefix(b, "220"):
		text := strings.TrimLeft(first[3:], " -")
		if svc.Port == 21 || strings.Contains(strings.ToLower(b), "ftp") {
			add("ftp.banner", text)
		}
		if svc.Port == 25 || svc.Port == 587 || svc.Port == 465 || strings.Contains(b, "SMTP") {
			add("smtp.banner", text)
		}
	case strings.HasPrefix(b, "+OK"):
		add("pop3.banner", strings.TrimPrefix(first, "+OK"))
	case strings.HasPrefix(b, "* OK"):
		add("imap4.banner", strings.TrimPrefix(first, "* OK"))
	case strings.HasPrefix(b, "200 ") || strings.HasPrefix(b, "201 "):
		if svc.Port == 119 {
			add("nntp.banner", first[4:])
		}
	case strings.HasPrefix(b, "DNS version.bind: "):
		add("dns.versionbind", strings.TrimPrefix(first, "DNS version.bind: "))
	case strings.HasPrefix(b, "SNMP sysDescr: "):
		add("snmp.sys_description", strings.TrimPrefix(b, "SNMP sysDescr: "))
	case strings.HasPrefix(b, "SIP User-Agent: "):
		add("sip_header.user_agent", strings.TrimPrefix(first, "SIP User-Agent: "))
	case strings.HasPrefix(b, "SIP Server: "):
		add("sip_header.server", strings.TrimPrefix(first, "SIP Server: "))
	}
	if svc.Port == 23 || svc.Port == 2323 {
		add("telnet.banner", b)
	}
	if v := svc.Fact("ntp.readvar"); v != "" {
		add("ntp.readvar", v)
	}
	if v := svc.Fact("x11.vendor"); v != "" {
		add("x11.vendor", v)
	}
	if v := svc.Fact("http.favicon_md5"); v != "" {
		add("favicon.md5", v)
	}
	if v := mysqlVersion.FindStringSubmatch(b); v != nil && (svc.Port == 3306 || strings.Contains(b, "mysql_native_password")) {
		add("mysql.banners", v[1])
	}
	if svc.TLS != nil {
		add("x509.subject", svc.TLS.Subject)
		add("x509.issuer", svc.TLS.Issuer)
	}
	return in
}

var mysqlVersion = regexp.MustCompile(`(\d+\.\d+\.\d+[\w.~+-]*)`)

func firstLineOf(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

// recogMatch is what one Recog fingerprint said about a service.
type recogMatch map[string]string

// matchRecog runs every Recog database that reads one of the service's
// inputs. Within a database the first fingerprint that matches wins, as in
// Recog.
func matchRecog(svc *model.Service) []recogMatch {
	recogOnce.Do(loadRecog)
	var out []recogMatch
	for key, texts := range recogInputs(svc) {
		for _, db := range recogByKey[key] {
			for _, text := range texts {
				for _, p := range db {
					if m, ok := p.match(text); ok {
						out = append(out, m)
						break
					}
				}
			}
		}
	}
	return out
}

// recogComponents turns Recog's parameters into products: the service,
// a component it names, and the device or operating system.
func recogComponents(m recogMatch) (comps []model.Component, osName string) {
	add := func(prefix string, part string) {
		vendor, product, version := m[prefix+".vendor"], m[prefix+".product"], m[prefix+".version"]
		if product == "" {
			product = m[prefix+".family"]
		}
		if product == "" {
			return
		}
		name := product
		if vendor != "" && !strings.HasPrefix(strings.ToLower(product), strings.ToLower(vendor)) {
			name = vendor + " " + product
		}
		c := model.Component{Product: model.Printable(name), Confidence: 0.75}
		cpePart, cpeVendor, cpeProduct, cpeVersion, ok := parseCPE22(m[prefix+".cpe23"])
		if version == "" && cpeVersion != "" && cpeVersion != "-" {
			version = cpeVersion
		}
		c.Version = model.SafeVersion(version)
		if part == "o" && c.Version == "" {
			return
		}
		if ok && cpePart == part {
			c.CPE = buildCPE(cpePart, cpeVendor, cpeProduct, c.Version)
		}
		comps = append(comps, c)
	}
	add("service", "a")
	add("service.component", "a")
	// An operating system or firmware is a product to match only when
	// its version is known (Cisco IOS 15.2, FortiOS 6.4).
	if m["os.cpe23"] != "" {
		add("os", "o")
	}
	if m["hw.product"] != "" {
		add("hw", "h")
	}
	if p := m["os.product"]; p != "" {
		osName = strings.TrimSuffix(p, " Linux")
		if v := m["os.version"]; v != "" && !strings.Contains(osName, v) {
			osName += " " + v
		}
		osName = model.Printable(osName)
		if osName == "Linux" || osName == "Unix" {
			osName = "" // says too little to be worth showing
		}
	}
	return comps, osName
}

// parseCPE22 reads Recog's cpe:/a:vendor:product:version names.
func parseCPE22(s string) (part, vendor, product, version string, ok bool) {
	s = strings.TrimPrefix(s, "cpe:/")
	if s == "" {
		return "", "", "", "", false
	}
	f := strings.Split(s, ":")
	if len(f) < 3 || (f[0] != "a" && f[0] != "o" && f[0] != "h") {
		return "", "", "", "", false
	}
	dec := func(x string) string {
		if u, err := url.PathUnescape(x); err == nil {
			return u
		}
		return x
	}
	part, vendor, product = f[0], dec(f[1]), dec(f[2])
	if len(f) > 3 {
		version = dec(f[3])
	}
	if vendor == "" || product == "" || strings.ContainsAny(vendor+product, "{}") {
		return "", "", "", "", false
	}
	return part, vendor, product, version, true
}

// recogKey names a product for de-duplication.
func recogKey(c model.Component) string {
	if c.CPE != "" {
		p := strings.Split(c.CPE, ":")
		return p[2] + ":" + p[3] + ":" + p[4]
	}
	return "name:" + strings.ToLower(c.Product)
}

// AddFavicon records the MD5 of a web service's favicon and adds what
// Recog's favicon database knows of it.
func AddFavicon(svc *model.Service, md5hex string) {
	svc.SetFact("http.favicon_md5", strings.ToLower(md5hex))
	recogOnce.Do(loadRecog)
	for _, db := range recogByKey["favicon.md5"] {
		for _, p := range db {
			if m, ok := p.match(strings.ToLower(md5hex)); ok {
				comps, _ := recogComponents(m)
				mergeComponents(svc, comps)
				return
			}
		}
	}
}

// mergeComponents adds products the service does not list yet.
func mergeComponents(svc *model.Service, comps []model.Component) {
	have := map[string]bool{}
	names := map[string]bool{}
	mark := func(c model.Component) {
		have[recogKey(c)] = true
		names[strings.ToLower(c.Product)] = true
		if c.CPE != "" {
			names[strings.ToLower(strings.Split(c.CPE, ":")[4])] = true
		}
	}
	mark(model.Component{Product: svc.Product, CPE: svc.CPE})
	for _, c := range svc.Components {
		mark(c)
	}
	for _, c := range comps {
		short := strings.ToLower(c.Product)
		if i := strings.LastIndex(short, " "); i >= 0 {
			short = short[i+1:]
		}
		cpeProduct := ""
		if c.CPE != "" {
			cpeProduct = strings.ToLower(strings.Split(c.CPE, ":")[4])
		}
		if have[recogKey(c)] || names[strings.ToLower(c.Product)] || names[short] || (cpeProduct != "" && names[cpeProduct]) {
			continue
		}
		if svc.Product == "" {
			svc.Product, svc.Version, svc.CPE, svc.Confidence = c.Product, c.Version, c.CPE, c.Confidence
		} else {
			svc.Components = append(svc.Components, c)
		}
		mark(c)
	}
}
