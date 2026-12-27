package comware_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/parse"
)

const bandConfig = `#
wlan ap-group lab
 radio 2.4g
  radio disable
  service-template staff vlan 10
 radio 5g
  radio enable
  service-template staff vlan 20
 radio 6g
  radio enable
 ap-model example
  radio 1
   radio enable
   service-template staff vlan 30
#
wlan ap ap1 model example
 radio 1
  radio disable
  service-template staff vlan 40
#
return`

func TestRadioStateKeepsScope(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"enable", "disable"} {
		input := strings.Replace(config, "service-template corp vlan 10", "radio\t"+state+"\n   service-template corp vlan 10", 1)
		c, err := parse.New(t.Context(), input, parse.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		w := decodeWLAN(t, c)
		if !w.Complete || len(w.Bindings) != 1 || w.Bindings[0].RadioLine != 12 || w.Bindings[0].Line != 14 ||
			!slices.Equal(w.Profiles[0].Radios[0].Lines, []int{13, 14}) {
			t.Errorf("radio %s lost radio context at line %d", state, w.IssueLine)
		}
	}
}

func TestGroupBandViews(t *testing.T) {
	t.Parallel()
	c, err := parse.New(t.Context(), bandConfig, parse.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	w := decodeWLAN(t, c)
	if !w.Complete || len(w.Profiles) != 2 || len(w.Profiles[0].Radios) != 1 || len(w.Profiles[0].Bands) != 3 || len(w.Bindings) != 4 {
		t.Fatalf("issue at %d, profiles %d, bindings %d", w.IssueLine, len(w.Profiles), len(w.Bindings))
	}
	for i, band := range []string{"2.4g", "5g", "6g"} {
		r, ok := w.Profiles[0].BandRadio(band)
		if !ok || r.Band != band || r.Number != 0 || r.Line != w.Profiles[0].Bands[i].Line {
			t.Fatalf("view %d lost band or invented a radio ID", i)
		}
	}
	for i, b := range w.Bindings {
		if b.Band != []string{"2.4g", "5g", "", ""}[i] || (b.Radio == 0) != (i < 2) {
			t.Fatalf("binding %d lost band or invented a radio ID", i)
		}
		if b.VLAN != (i+1)*10 || b.RadioLine != b.Line-2 || (i < 2) != (b.Model == "") {
			t.Fatalf("binding %d crossed view boundaries", i)
		}
	}
}

func TestRadioViewBoundaries(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		"wlan ap ap1 model example\n radio enable",
		"wlan ap ap1 model example\n radio 5g",
		"wlan ap ap1 model example\n radio 1\n radio disable",
		"wlan ap-group lab\n radio 7g",
		"wlan ap-group lab\n radio 5g extra",
		"wlan ap-group lab\n radio 5g\n radio 5g",
		"wlan ap-group lab\n radio 5g\n  radio 1",
		"wlan ap-group lab\n ap-model example\n  radio 2.4g",
		"wlan ap-group lab\n ap-model example\n  radio 1\n   radio enable extra",
		"wlan ap-group lab\n ap-model example\n  radio 1\n   radio disable\n   radio enable",
	} {
		c, err := parse.New(t.Context(), "#\n"+body+"\n#\nreturn", parse.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if w := decodeWLAN(t, c); w.Complete || w.IssueLine == 0 {
			t.Errorf("accepted malformed radio view %q", body)
		}
	}
}

func TestRadioRejectsMisplacedDirectives(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body string
		line       int
	}{
		{"model below band", " radio 5g\n  ap-model illegal\n   radio 1\n    service-template foo", 4},
		{"member below band", " radio 5g\n  ap rogue\n  service-template foo", 4},
		{"model below radio", " ap-model x\n  radio 1\n   ap-model y\n    radio 2\n     service-template foo", 5},
		{"member below model", " ap-model x\n  ap rogue", 4},
		{"binding beside band", " radio 5g\n service-template foo", 4},
		{"binding beside numbered view", " ap-model x\n  radio 1\n  service-template foo", 5},
		{"contradictory enable", " radio 5g\n  radio enable\n  undo radio enable", 5},
		{"contradictory disable", " radio 5g\n  undo radio disable\n  radio disable", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse.New(t.Context(), "#\nwlan ap-group g\n"+tc.body+"\n radio 6g\n  service-template valid\n#\nreturn", parse.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			w := decodeWLAN(t, c)
			if w.Complete || w.IssueLine != tc.line || len(w.Profiles) != 1 {
				t.Fatalf("complete=%v issue=%d profiles=%d", w.Complete, w.IssueLine, len(w.Profiles))
			}
			p := w.Profiles[0]
			if len(p.APs) != 0 || slices.Contains(p.Models, "illegal") || slices.Contains(p.Models, "y") {
				t.Fatal("invalid member or model escaped into its group")
			}
			if len(w.Bindings) != 1 || w.Bindings[0].Name != "valid" || w.Bindings[0].Band != "6g" {
				t.Fatal("malformed view contaminated a binding or hid a later valid view")
			}
		})
	}
}
