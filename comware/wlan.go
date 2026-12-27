// Package comware extracts source-attributed facts from Comware configuration.
package comware

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"
)

// WLAN contains only the service templates, radio bindings and default domain.
// Incomplete input may still supply positive facts, never evidence of absence.
type WLAN struct {
	Templates         []Template
	Bindings          []Binding
	Profiles          []Profile
	DefaultDomain     string
	DefaultDomainLine int
	Complete          bool
	IssueLine         int // first malformed statement, zero when only a delimiter is missing
}

// Status describes syntax coverage. Only a complete configuration can
// support absence, after the caller also verifies transport success.
func (w WLAN) Status() evidence.Status {
	if w.Complete {
		return evidence.StatusComplete
	}
	if len(w.Templates)+len(w.Profiles)+len(w.Bindings) == 0 && w.DefaultDomain == "" && w.IssueLine == 0 {
		return evidence.StatusFailed
	}
	return evidence.StatusPartial
}

func issue(w *WLAN, line int) {
	if w.IssueLine == 0 {
		w.IssueLine = line
	}
}

// Binding is one explicit service template reference under a radio.
type Binding struct {
	Name             string
	Line             int
	AP, Group, Model string
	Radio            int
	RadioLine        int
	VLAN             int // explicit radio override, zero if omitted. Template.VLAN is independent.
}

// Profile retains the group or individual AP in which radio directives occur.
type Profile struct {
	AP, Group, Model string
	Line             int
	APs              []string
	Models           []string
	Radios           []Radio
}

// Radio names one radio view. Consumers recover their own settings from the
// original content at Lines, keeping raw directives out of exchanged values.
type Radio struct {
	Number int
	Line   int
	Model  string
	Lines  []int
}

// Template preserves source lines for downstream evidence attribution.
// Secret-bearing statements are deliberately not part of the grammar.
type Template struct {
	Name, SSID                            string
	VLAN                                  int
	Enabled                               bool
	AKM                                   string
	CipherSuites, SecurityIEs             []string
	ClientSecurity                        string
	IgnoreAuthentication                  bool
	Dot1XDomain, MACDomain                string
	Portal                                bool
	PortalDomain, PortalWebServer         string
	BTM                                   bool
	Line, EnabledLine, Dot1XLine, MACLine int
}

var prompt = regexp.MustCompile(`^(?:<[^<>\[\]]+>|\[[^<>\[\]]+\])$`)

// DecodeWLAN parses one display current-configuration output or its exported
// body. The caller must check transport success separately. Values reference
// the original immutable content.
// Cancellation discards all partially parsed facts. The input is already
// bounded by the limits passed to parse.New.
func DecodeWLAN(ctx context.Context, c *parse.Content) (WLAN, error) {
	if err := ctx.Err(); err != nil {
		return WLAN{}, err
	}
	var w WLAN
	if c == nil {
		return WLAN{}, nil
	}
	var started, echoed, separator, statement, returned, closed bool
	var block section
	names := map[string]bool{}
	for l := range c.All() {
		if err := ctx.Err(); err != nil {
			return WLAN{}, err
		}
		if !utf8.ValidString(l.Text) {
			issue(&w, l.Number)
			continue
		}
		t := strings.TrimSpace(l.Text)
		if t == "" {
			continue
		}
		if !started {
			started = true
			if t == "display current-configuration" {
				echoed = true
				continue
			}
			if t != "#" {
				issue(&w, l.Number)
			}
		}
		depth := len(l.Text) - len(strings.TrimLeft(l.Text, " \t"))
		switch {
		case returned:
			if closed || !prompt.MatchString(t) {
				issue(&w, l.Number)
			}
			closed = true
			continue
		case t == "#":
			separator = true
			block = section{}
			continue
		case depth == 0 && t == "return":
			returned = true
			continue
		case strings.HasPrefix(t, "%"), strings.HasPrefix(t, "Error:"), strings.HasPrefix(t, "display "),
			strings.ContainsAny(t, "\b\x1b"), prompt.MatchString(t), strings.EqualFold(strings.Trim(t, "- "), "more"):
			issue(&w, l.Number)
			continue
		}
		statement = true
		if !block.read(&w, names, depth, t, l.Number) {
			issue(&w, l.Number)
		}
	}
	if err := ctx.Err(); err != nil {
		return WLAN{}, err
	}
	w.Complete = (!echoed || closed) && separator && statement && returned && w.IssueLine == 0
	return w, nil
}

type radioKey struct {
	model  string
	number int
}

type section struct {
	radios                 map[radioKey]bool
	bindings               map[string]bool
	template               *Template
	profile                *Profile
	model                  string
	radio                  *Radio
	modelDepth, radioDepth int
}

func normalizeDirective(text string) string {
	// Only normalize token-based syntax. SSIDs and other free-form values
	// retain their original spacing.
	if strings.ContainsAny(text, "\t") || strings.Contains(text, "  ") {
		switch first, _, _ := strings.Cut(strings.ReplaceAll(text, "\t", " "), " "); first {
		case "wlan", "service-template", "radio", "ap-model", "ap", "vlan", "domain",
			"client-security", "dot1x", "mac-authentication", "portal", "akm", "bss", "undo",
			"security-ie", "cipher-suite":
			text = strings.Join(strings.Fields(text), " ")
		case "ssid":
			// Keep the free-form SSID, including internal spaces and tabs.
			if len(text) > len("ssid") {
				text = "ssid " + strings.TrimLeft(text[len("ssid"):], " \t")
			}
		}
	}
	return text
}

func (b *section) read(w *WLAN, names map[string]bool, depth int, text string, line int) bool {
	text = normalizeDirective(text)
	if depth == 0 {
		*b = section{}
		switch {
		case text == "wlan ap-group" || text == "wlan ap":
			return false
		case strings.HasPrefix(text, "wlan ap-group "):
			name := strings.TrimSpace(strings.TrimPrefix(text, "wlan ap-group "))
			if names["group "+name] {
				return false
			}
			names["group "+name] = true
			w.Profiles = append(w.Profiles, Profile{Group: name, Line: line})
			b.profile = &w.Profiles[len(w.Profiles)-1]
			return true
		case strings.HasPrefix(text, "wlan ap "):
			f := strings.Fields(text)
			if len(f) < 3 {
				return false
			}
			if len(f) >= 4 && f[3] == "model" {
				if len(f) == 4 {
					return false
				}
				b.model = f[4]
			}
			if names["ap "+f[2]] {
				return false
			}
			names["ap "+f[2]] = true
			w.Profiles = append(w.Profiles, Profile{AP: f[2], Model: b.model, Line: line})
			b.profile = &w.Profiles[len(w.Profiles)-1]
			return true
		}
		if text == "wlan service-template" {
			return false
		}
		if name, ok := strings.CutPrefix(text, "wlan service-template "); ok {
			name = strings.TrimSpace(name)
			if names["template "+name] || name == "" {
				return false
			}
			names["template "+name] = true
			w.Templates = append(w.Templates, Template{Name: name, Line: line})
			b.template = &w.Templates[len(w.Templates)-1]
			return true
		}
	}
	switch {
	case b.template != nil:
		return b.template.read(text, line)
	case b.profile != nil:
		return b.binding(w, names, depth, text, line)
	}
	return readDefaultDomain(w, text, line)
}

func readDefaultDomain(w *WLAN, text string, line int) bool {
	name, ok := strings.CutPrefix(text, "domain default enable ")
	if !ok {
		return text != "domain default enable"
	}
	if w.DefaultDomain != "" || name == "" || strings.Contains(name, " ") {
		return false
	}
	w.DefaultDomain, w.DefaultDomainLine = name, line
	return true
}

func (b *section) binding(w *WLAN, names map[string]bool, depth int, text string, line int) bool {
	p := b.profile
	if depth <= b.radioDepth {
		b.radio = nil
	}
	if depth <= b.modelDepth {
		b.model = ""
	}
	switch {
	case p.Group != "" && strings.HasPrefix(text, "ap-model "):
		b.model = strings.TrimSpace(strings.TrimPrefix(text, "ap-model "))
		b.modelDepth = depth
		b.radio = nil
		p.Models = append(p.Models, b.model)
	case p.Group != "" && strings.HasPrefix(text, "ap ") && b.model == "":
		name := strings.TrimSpace(strings.TrimPrefix(text, "ap "))
		if names["member "+name] {
			return false
		}
		names["member "+name] = true
		p.APs = append(p.APs, name)
	case text == "radio" || text == "ap-model":
		b.radio = nil
		return false
	case strings.HasPrefix(text, "radio "):
		b.radio = nil
		raw := strings.TrimPrefix(text, "radio ")
		n, err := strconv.ParseUint(raw, 10, 31)
		if err != nil || n == 0 || (p.Group != "" && b.model == "") {
			return false
		}
		if b.radios == nil {
			b.radios = map[radioKey]bool{}
		}
		key := radioKey{model: b.model, number: int(n)}
		if b.radios[key] {
			return false
		}
		b.radios[key] = true
		b.bindings = make(map[string]bool)
		b.radioDepth = depth
		p.Radios = append(p.Radios, Radio{Number: int(n), Line: line, Model: b.model})
		b.radio = &p.Radios[len(p.Radios)-1]
	case b.radio != nil:
		b.radio.Lines = append(b.radio.Lines, line)
		if text == "service-template" {
			return false
		}
		if strings.HasPrefix(text, "service-template ") {
			f := strings.Fields(text)
			vlan, ok := bindingVLAN(f)
			if !ok || b.bindings[f[1]] {
				return false
			}
			b.bindings[f[1]] = true
			w.Bindings = append(w.Bindings, Binding{Name: f[1], VLAN: vlan, Line: line, AP: p.AP, Group: p.Group, Model: b.model, Radio: b.radio.Number, RadioLine: b.radio.Line})
		}
	}
	return true
}

func bindingVLAN(fields []string) (int, bool) {
	if len(fields) == 2 {
		return 0, true
	}
	if len(fields) != 4 || fields[2] != "vlan" {
		return 0, false
	}
	return parseVLAN(fields[3])
}

func parseVLAN(raw string) (int, bool) {
	vlan, err := strconv.ParseUint(raw, 10, 12)
	return int(vlan), err == nil && vlan > 0 && vlan <= 4094
}

func (t *Template) read(l string, line int) bool {
	switch {
	case strings.HasPrefix(l, "ssid "):
		if t.SSID != "" {
			return false
		}
		t.SSID = strings.TrimPrefix(l, "ssid ")
	case strings.HasPrefix(l, "vlan "):
		n, ok := parseVLAN(strings.TrimPrefix(l, "vlan "))
		if !ok || t.VLAN != 0 {
			return false
		}
		t.VLAN = n
	case strings.HasPrefix(l, "akm mode "):
		t.AKM = strings.TrimPrefix(l, "akm mode ")
	case strings.HasPrefix(l, "cipher-suite "):
		t.CipherSuites = append(t.CipherSuites, strings.TrimPrefix(l, "cipher-suite "))
	case strings.HasPrefix(l, "security-ie "):
		t.SecurityIEs = append(t.SecurityIEs, strings.TrimPrefix(l, "security-ie "))
	case strings.HasPrefix(l, "client-security authentication-mode "):
		mode := strings.TrimPrefix(l, "client-security authentication-mode ")
		if t.ClientSecurity != "" || (mode != "mac" && mode != "dot1x") {
			return false
		}
		t.ClientSecurity = mode
	case l == "client-security ignore-authentication":
		t.IgnoreAuthentication = true
	case strings.HasPrefix(l, "dot1x domain "):
		if t.Dot1XLine != 0 || len(strings.Fields(l)) != 3 {
			return false
		}
		t.Dot1XLine = line
		t.Dot1XDomain = strings.TrimPrefix(l, "dot1x domain ")
	case strings.HasPrefix(l, "mac-authentication domain "):
		if t.MACLine != 0 || len(strings.Fields(l)) != 3 {
			return false
		}
		t.MACLine = line
		t.MACDomain = strings.TrimPrefix(l, "mac-authentication domain ")
	case strings.HasPrefix(l, "portal "):
		return t.portalDirective(l)
	case l == "service-template enable":
		t.Enabled, t.EnabledLine = true, line
	case l == "bss transition-management enable":
		t.BTM = true
	case l == "undo bss transition-management enable":
		t.BTM = false
	case l == "client-security" || strings.HasPrefix(l, "client-security "):
		return false
	case l == "vlan", l == "ssid", l == "dot1x domain", l == "mac-authentication domain",
		l == "akm mode", l == "cipher-suite", l == "security-ie":
		return false
	}
	return true
}

func (t *Template) portalDirective(l string) bool {
	switch {
	case l == "portal enable" || strings.HasPrefix(l, "portal enable "):
		if t.Portal || l == "portal enable method" {
			return false
		}
		t.Portal = true
	case strings.HasPrefix(l, "portal domain "):
		if t.PortalDomain != "" || len(strings.Fields(l)) != 3 {
			return false
		}
		t.PortalDomain = strings.TrimPrefix(l, "portal domain ")
	case strings.HasPrefix(l, "portal apply web-server "):
		if t.PortalWebServer != "" || len(strings.Fields(l)) != 4 {
			return false
		}
		t.PortalWebServer = strings.TrimPrefix(l, "portal apply web-server ")
	case l == "portal domain", l == "portal apply web-server":
		return false
	}
	return true
}
