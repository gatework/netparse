package observation_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netparse/observation"
)

func station() (observation.Projection, []observation.Step) {
	at := time.Unix(120, 0).UTC()
	clients := observation.Evidence{Device: netip.MustParseAddr("192.0.2.1"), Dimension: "clients", At: at, Status: evidence.StatusComplete}
	aps := clients
	aps.Dimension = "access_points"
	s := observation.Snapshot{Kind: observation.Wireless, Evidence: []observation.Evidence{clients, aps}, Bindings: []observation.Binding{{Evidence: clients, AP: "test", MAC: "02:00:00:00:00:01"}}}
	p := observation.NewProjection(s, map[evidence.Dimension]int{"clients": 1, "access_points": 2}, nil)
	steps := []observation.Step{
		{At: at, Successful: true, Dimensions: map[evidence.Dimension]evidence.Status{"clients": evidence.StatusComplete}},
		{At: at, Successful: true, Dimensions: map[evidence.Dimension]evidence.Status{"access_points": evidence.StatusComplete}},
	}
	return p, steps
}

func ExampleProjection_Validate() {
	p, steps := station()
	host := netip.MustParseAddr("192.0.2.1")
	fmt.Println(p.Complete, p.Validate(host, steps) == nil)
	p.Steps["clients"] = 2
	fmt.Println(p.Validate(host, steps) == nil)
	// Output:
	// true true
	// false
}

func TestStepIdentity(t *testing.T) {
	t.Parallel()
	host := netip.MustParseAddr("192.0.2.1")
	for _, tt := range []struct {
		name   string
		mutate func(*observation.Projection, []observation.Step)
	}{
		{"borrow another dimension", func(p *observation.Projection, _ []observation.Step) { p.Steps["clients"] = 2 }},
		{"unattributed", func(p *observation.Projection, _ []observation.Step) { delete(p.Steps, "clients") }},
		{"wrong fact", func(p *observation.Projection, _ []observation.Step) {
			p.Snapshot.Bindings[0].Evidence = p.Snapshot.Evidence[1]
		}},
		{"unsupported status", func(_ *observation.Projection, s []observation.Step) {
			s[0].Dimensions["clients"] = evidence.StatusPartial
		}},
		{"failed command", func(_ *observation.Projection, s []observation.Step) { s[0].Successful = false }},
		{"wrong complete", func(p *observation.Projection, _ []observation.Step) { p.Complete = false }},
		{"mixed MAC", func(p *observation.Projection, _ []observation.Step) {
			p.Snapshot.Bindings[0].MAC = "02:00-00:00:00:01"
		}},
		{"zone", func(p *observation.Projection, _ []observation.Step) {
			p.Snapshot.Bindings[0].IP = netip.MustParseAddr("fe80::1%private")
		}},
		{"scope", func(p *observation.Projection, _ []observation.Step) { p.Snapshot.Bindings[0].VLAN = 4095 }},
		{"foreign port", func(p *observation.Projection, _ []observation.Step) { p.Snapshot.Bindings[0].Port = "Eth1/1" }},
		{"unknown version", func(p *observation.Projection, _ []observation.Step) { p.Schema = "gatework.observation.v1" }},
		{"replace absent", func(p *observation.Projection, _ []observation.Step) { p.Absent = []evidence.Dimension{"clients"} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, s := station()
			if err := p.Validate(host, s); err != nil {
				t.Fatal(err)
			}
			tt.mutate(&p, s)
			if p.Validate(host, s) == nil {
				t.Fatal("accepted inconsistent projection")
			}
		})
	}
}

func TestFeatureAbsenceNeedsConfiguration(t *testing.T) {
	t.Parallel()
	at := time.Unix(120, 0).UTC()
	host := netip.MustParseAddr("192.0.2.9")
	s := observation.Snapshot{Kind: observation.Fabric}
	absent := []evidence.Dimension{"nve_peers", "nve_vnis", "l2routes", "mac_ips", "vpc"}
	var proofs []observation.Step
	for _, dim := range []evidence.Dimension{"configuration", "macs"} {
		s.Evidence = append(s.Evidence, observation.Evidence{Device: host, Dimension: dim, Status: evidence.StatusComplete, At: at})
		proofs = append(proofs, observation.Step{At: at, Successful: true, Dimensions: map[evidence.Dimension]evidence.Status{dim: evidence.StatusComplete}})
	}
	for _, dim := range absent {
		s.Evidence = append(s.Evidence, observation.Evidence{Device: host, Dimension: dim, Status: evidence.StatusNotRequested})
	}
	p := observation.NewProjection(s, map[evidence.Dimension]int{"configuration": 1, "macs": 2}, absent)
	if !p.Complete || p.Validate(host, proofs) != nil {
		t.Fatal("supported absence rejected")
	}
	p.Snapshot.Evidence[0].Status = evidence.StatusPartial
	p.Complete = false
	if p.Validate(host, proofs) == nil {
		t.Fatal("incomplete configuration proved absence")
	}
}

func TestProjectionMAC(t *testing.T) {
	t.Parallel()
	for _, mac := range []string{"00:00:00:00:00:00", "01:00:00:00:00:01", "02:00:00:00:00:0F", "0200-0000-0001", "02:00:00:00:00:01 "} {
		p, proof := station()
		p.Snapshot.Bindings[0].MAC = mac
		if p.Validate(netip.MustParseAddr("192.0.2.1"), proof) == nil {
			t.Errorf("accepted %q", mac)
		}
	}
}

func TestProjectionAccessPointIdentity(t *testing.T) {
	t.Parallel()
	for _, mac := range []string{"bad", "01:00:00:00:00:01", "00:00:00:00:00:00", "0200-0000-0001"} {
		p, proof := station()
		p.Snapshot.APs = []observation.AccessPoint{{Evidence: p.Snapshot.Evidence[1], Name: "test", MAC: mac, IP: netip.MustParseAddr("192.0.2.9")}}
		if p.Validate(netip.MustParseAddr("192.0.2.1"), proof) == nil {
			t.Errorf("invalid AP MAC %q accepted", mac)
		}
		p.Snapshot.APs[0].MAC = ""
		p.Snapshot.Bindings[0].BSSID = mac
		if p.Validate(netip.MustParseAddr("192.0.2.1"), proof) == nil {
			t.Errorf("invalid BSSID %q accepted", mac)
		}
	}
}
