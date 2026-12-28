package comware_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netparse/comware"
)

const config = "#\n domain default enable staff\n#\nwlan service-template corp\n client-security authentication-mode mac\n mac-authentication domain guests\n preshared-key pass-phrase cipher dummy-key\n service-template enable\n#\nwlan ap-group branch\n ap-model example\n  radio 1\n   service-template corp vlan 10\n#\nreturn\n"

func ExampleDecodeWLAN() {
	c, err := parse.New(context.Background(), config, parse.Limits{})
	if err != nil {
		panic(err)
	}
	w, err := comware.DecodeWLAN(context.Background(), c)
	if err != nil {
		panic(err)
	}
	fmt.Println(w.Complete, w.Templates[0].MACDomain, w.Bindings[0].Line)
	// Output: true guests 13
}

func TestWLAN(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, text string
		complete   bool
	}{
		{"export", config, true},
		{"truncated", strings.TrimSuffix(config, "return\n"), false},
		{"paged", strings.Replace(config, "return", "--- More ---\nreturn", 1), false},
		{"syntax", strings.Replace(config, "domain guests", "domain", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse.New(t.Context(), tc.text, parse.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			w := decodeWLAN(t, c)
			if w.Complete != tc.complete || len(w.Templates) != 1 || len(w.Bindings) != 1 || w.Templates[0].EnabledLine != 8 || w.Bindings[0].Name != "corp" {
				t.Fatal(w)
			}
			b, err := json.Marshal(w)
			if err != nil || strings.Contains(string(b), "dummy-key") {
				t.Fatal("secret exposed or invalid output")
			}
		})
	}
}

func FuzzWLAN(f *testing.F) {
	f.Add(config)
	f.Add(bandConfig)
	f.Fuzz(func(t *testing.T, text string) {
		c, err := parse.New(t.Context(), text, parse.Limits{})
		if err != nil {
			return
		}
		for _, b := range decodeWLAN(t, c).Bindings {
			if b.Line < 1 || b.Line > c.Len() {
				t.Fatal("invalid line")
			}
		}
	})
}

func TestRadioViews(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, radio string
		valid       bool
	}{
		{"model", "radio 1", true}, {"malformed", "radio bad", false},
		{"empty", "radio", false}, {"zero", "radio 0", false}, {"trailing", "radio 1 bad", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse.New(t.Context(), strings.Replace(config, "radio 1", tt.radio, 1), parse.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			got := decodeWLAN(t, c)
			if got.Complete != tt.valid {
				t.Fatal(got)
			}
			if !tt.valid {
				if got.IssueLine != 12 || len(got.Bindings) != 0 {
					t.Fatal(got)
				}
				return
			}
			b := got.Bindings[0]
			if b.Group != "branch" || b.AP != "" || b.Model != "example" || b.Radio != 1 || b.RadioLine != 12 || b.Line != 13 {
				t.Fatal(b)
			}
		})
	}
}

func TestAPView(t *testing.T) {
	t.Parallel()
	const conf = "#\nwlan ap lab model AP1\n radio 2\n  service-template corp\n option something\n  service-template outside\n#\nreturn"
	c, err := parse.New(t.Context(), conf, parse.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	w := decodeWLAN(t, c)
	if !w.Complete || len(w.Bindings) != 1 || w.Bindings[0].AP != "lab" || w.Bindings[0].Radio != 2 || w.Bindings[0].Model != "AP1" {
		t.Fatal(w)
	}
}

func TestWLANRejectsInvalidBindingsAndConflictingProfiles(t *testing.T) {
	t.Parallel()
	for _, suffix := range []string{"vlan -1", "vlan abc", "vlan 0", "vlan 4095", "vlan 20 extra", "vlan"} {
		c, err := parse.New(t.Context(), strings.Replace(config, "vlan 10", suffix, 1), parse.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if w := decodeWLAN(t, c); w.Complete || w.IssueLine != 13 || len(w.Bindings) != 0 {
			t.Fatalf("accepted %q: %+v", suffix, w)
		}
	}
	for _, body := range []string{
		"wlan ap lab model A\n#\nwlan ap lab model B",
		"wlan ap-group one\n ap lab\n#\nwlan ap-group two\n ap lab",
		"wlan ap-group one\n#\nwlan ap-group one",
		"wlan ap lab model A\n radio 1\n radio 1",
	} {
		c, err := parse.New(t.Context(), "#\n"+body+"\n#\nreturn\n", parse.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if w := decodeWLAN(t, c); w.Complete || w.IssueLine == 0 {
			t.Fatalf("accepted %q", body)
		}
	}
}

func TestIncompletePortalDirectives(t *testing.T) {
	t.Parallel()
	for _, line := range []string{"portal domain", "portal apply web-server"} {
		c, err := parse.New(t.Context(), "#\n domain default enable corp\n#\nwlan service-template guest\n portal enable method direct\n "+line+"\n service-template enable\n#\nreturn\n", parse.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		w := decodeWLAN(t, c)
		if w.Complete || w.IssueLine != 6 {
			t.Errorf("missing argument for %s did not lower coverage at line 6", line)
		}
	}
}

func decodeWLAN(t *testing.T, c *parse.Content) comware.WLAN {
	t.Helper()
	w, err := comware.DecodeWLAN(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestWLANCancellationAndDefaultPortal(t *testing.T) {
	t.Parallel()
	c, err := parse.New(t.Context(), "#\n domain default enable corp\n#\nwlan service-template guest\n portal enable method direct\n service-template enable\n#\nreturn\n", parse.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if w := decodeWLAN(t, c); !w.Complete || w.DefaultDomain != "corp" || len(w.Templates) != 1 || !w.Templates[0].Portal || w.Templates[0].PortalDomain != "" {
		t.Fatal("explicitly omitted domain must remain eligible for the default")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w, err := comware.DecodeWLAN(ctx, c)
	if !errors.Is(err, context.Canceled) || w.Complete || len(w.Templates) > 0 {
		t.Fatalf("cancellation: %+v %v", w, err)
	}
}

func TestRadioEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status evidence.Status
		line   int
		vlans  []int
	}{
		{"valid", evidence.StatusComplete, 0, []int{0, 401}},
		{"boundary", evidence.StatusComplete, 0, []int{1, 4094, 0}},
		{"malformed", evidence.StatusPartial, 5, []int{7}},
		{"partial", evidence.StatusPartial, 0, []int{7}},
		{"regression", evidence.StatusPartial, 5, []int{11, 12}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body, err := os.ReadFile("../testdata/" + tc.name + "/radio.cfg")
			if err != nil {
				t.Fatal(err)
			}
			c, err := parse.New(t.Context(), string(body), parse.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			got := decodeWLAN(t, c)
			if got.Status() != tc.status || got.IssueLine != tc.line || len(got.Bindings) != len(tc.vlans) {
				t.Fatalf("status %v line %d bindings %d", got.Status(), got.IssueLine, len(got.Bindings))
			}
			for i, b := range got.Bindings {
				if b.VLAN != tc.vlans[i] || b.RadioLine >= b.Line {
					t.Errorf("binding %d vlan %d line %d", i, b.VLAN, b.Line)
				}
			}
			if tc.name == "valid" && (got.Templates[0].VLAN != 300 || got.Templates[0].SSID != "guest  portal" || got.Bindings[0].AP != "lab" || got.Bindings[1].Group != "branch") {
				t.Fatal("template and radio scopes were combined")
			}
		})
	}
	for _, suffix := range []string{"<ac]\n", "<ac>\n<ac>\n"} {
		c, err := parse.New(t.Context(), config+suffix, parse.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if got := decodeWLAN(t, c); got.Complete || got.IssueLine == 0 {
			t.Error("accepted a mismatched or repeated prompt")
		}
	}
}

func TestAuthenticationTokens(t *testing.T) {
	t.Parallel()
	for _, sep := range []string{" ", "  ", "\t", "\t "} {
		input := strings.Replace(config, "client-security authentication-mode mac", "ssid Staff  SSID\n client-security"+sep+"authentication-mode"+sep+"mac", 1)
		input = strings.Replace(input, "mac-authentication domain guests", "mac-authentication"+sep+"domain"+sep+"guests", 1)
		c, err := parse.New(t.Context(), input, parse.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		w := decodeWLAN(t, c)
		if !w.Complete || len(w.Templates) != 1 || len(w.Bindings) != 1 || w.Templates[0].ClientSecurity != "mac" || w.Templates[0].MACDomain != "guests" || w.Templates[0].SSID != "Staff  SSID" {
			t.Errorf("invalid authentication model for separator %q", sep)
		}
	}
	for _, bad := range []string{"client-security   authentication-mode", "client-security authentication-mode mac extra", "client-security authentication-mode mac\n client-security authentication-mode dot1x", "dot1x\tdomain", "mac-authentication  domain\t", "portal\tapply web-server", "portal  enable\tmethod", "client-security incorrect-mode placeholder"} {
		input := strings.Replace(config, "client-security authentication-mode mac", bad, 1)
		c, err := parse.New(t.Context(), input, parse.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		w := decodeWLAN(t, c)
		if w.Status() != evidence.StatusPartial || w.IssueLine != 5+strings.Count(bad, "\n") {
			t.Errorf("invalid directive retained complete coverage, issue line %d", w.IssueLine)
		}
	}
}

func TestClientSecurityExceptions(t *testing.T) {
	t.Parallel()
	const authn = "client-security ignore-authentication"
	const authz = "client-security ignore-authorization"
	for _, tc := range []struct {
		name, directive                      string
		valid, authentication, authorization bool
	}{
		{name: "authorization only", directive: authz, valid: true, authorization: true},
		{name: "authentication only", directive: authn, valid: true, authentication: true},
		{name: "independent", directive: authz + "\n " + authn, valid: true, authentication: true, authorization: true},
		{name: "extra argument", directive: authz + " invalid"},
		{name: "duplicate", directive: authz + "\n " + authz},
		{name: "unknown", directive: "client-security ignore-access"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			text := strings.Replace(config, "mac-authentication domain guests", tc.directive, 1)
			c, err := parse.New(t.Context(), text, parse.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			w := decodeWLAN(t, c)
			if w.Complete != tc.valid || len(w.Templates) != 1 {
				t.Fatal("unexpected WLAN coverage")
			}
			if !tc.valid {
				if w.IssueLine == 0 {
					t.Fatal("missing error position")
				}
				return
			}
			v := w.Templates[0]
			if v.IgnoreAuthorization != tc.authorization || v.IgnoreAuthentication != tc.authentication {
				t.Error("client authorization and authentication exceptions were conflated")
			}
		})
	}
}
