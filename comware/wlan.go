// Package comware extracts source-attributed facts from Comware configuration.
package comware

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gatework/netops/parse"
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
	IssueLine         int // first malformed statement, zero when framing is incomplete
}

// Binding is one explicit service template reference under a radio.
type Binding struct {
	Name             string
	Line             int
	AP, Group, Model string
	Radio            int
	RadioLine        int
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

var prompt = regexp.MustCompile(`^[<\[][^<>\[\]]+[>\]]$`)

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
	var started, separator, statement, returned bool
	valid := true
	var block section
	names := map[string]bool{}
	for l := range c.All() {
		if err := ctx.Err(); err != nil {
			return WLAN{}, err
		}
		valid = valid && utf8.ValidString(l.Text)
		t := strings.TrimSpace(l.Text)
		if t == "" {
			continue
		}
		if !started {
			started = true
			if t == "display current-configuration" {
				continue
			}
			if t != "#" {
				valid = false
			}
		}
		depth := len(l.Text) - len(strings.TrimLeft(l.Text, " \t"))
		switch {
		case returned:
			if !prompt.MatchString(t) {
				valid = false
			}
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
			valid = false
			continue
		}
		statement = true
		if !block.read(&w, names, depth, t, l.Number) && w.IssueLine == 0 {
			w.IssueLine = l.Number
		}
	}
	if err := ctx.Err(); err != nil {
		return WLAN{}, err
	}
	w.Complete = valid && separator && statement && returned && w.IssueLine == 0
	return w, nil
}

type radioKey struct {
	model  string
	number int
}

type section struct {
	radios                 map[radioKey]bool
	template               *Template
	profile                *Profile
	model                  string
	radio                  *Radio
	modelDepth, radioDepth int
}

func (b *section) read(w *WLAN, names map[string]bool, depth int, text string, line int) bool {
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
	case strings.HasPrefix(text, "domain default enable "):
		w.DefaultDomain, w.DefaultDomainLine = strings.TrimSpace(strings.TrimPrefix(text, "domain default enable ")), line
	case text == "domain default enable":
		return false
	}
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
			if !validBinding(f) {
				return false
			}
			w.Bindings = append(w.Bindings, Binding{Name: f[1], Line: line, AP: p.AP, Group: p.Group, Model: b.model, Radio: b.radio.Number, RadioLine: b.radio.Line})
		}
	}
	return true
}

func validBinding(fields []string) bool {
	if len(fields) == 2 {
		return true
	}
	if len(fields) != 4 || fields[2] != "vlan" {
		return false
	}
	vlan, err := strconv.ParseUint(fields[3], 10, 12)
	return err == nil && vlan > 0 && vlan <= 4094
}

func (t *Template) read(l string, line int) bool {
	switch {
	case strings.HasPrefix(l, "ssid "):
		t.SSID = strings.TrimPrefix(l, "ssid ")
	case strings.HasPrefix(l, "vlan "):
		n, err := strconv.Atoi(strings.TrimPrefix(l, "vlan "))
		if err != nil || n < 1 || n > 4094 {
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
		t.ClientSecurity = strings.TrimPrefix(l, "client-security authentication-mode ")
	case l == "client-security ignore-authentication":
		t.IgnoreAuthentication = true
	case strings.HasPrefix(l, "dot1x domain "):
		t.Dot1XLine = line
		t.Dot1XDomain = strings.TrimPrefix(l, "dot1x domain ")
	case strings.HasPrefix(l, "mac-authentication domain "):
		t.MACLine = line
		t.MACDomain = strings.TrimPrefix(l, "mac-authentication domain ")
	case l == "portal enable" || strings.HasPrefix(l, "portal enable "):
		t.Portal = true
	case strings.HasPrefix(l, "portal domain "):
		t.PortalDomain = strings.TrimPrefix(l, "portal domain ")
	case strings.HasPrefix(l, "portal apply web-server "):
		t.PortalWebServer = strings.TrimPrefix(l, "portal apply web-server ")
	case l == "service-template enable":
		t.Enabled, t.EnabledLine = true, line
	case l == "bss transition-management enable":
		t.BTM = true
	case l == "undo bss transition-management enable":
		t.BTM = false
	case l == "vlan", l == "ssid", l == "dot1x domain", l == "mac-authentication domain",
		l == "client-security authentication-mode", l == "portal domain", l == "portal apply web-server",
		l == "akm mode", l == "cipher-suite", l == "security-ie":
		return false
	}
	return true
}
