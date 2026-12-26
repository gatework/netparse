package comware_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/gatework/netops/parse"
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
