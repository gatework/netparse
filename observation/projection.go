package observation

import (
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"github.com/gatework/netops/evidence"
)

// Step is a receipt-backed output in capture order. Each dimension carries
// the maximum coverage that the corresponding receipt can support.
type Step struct {
	At         time.Time
	Successful bool
	Dimensions map[evidence.Dimension]evidence.Status
}

func dimensions(k Kind) []evidence.Dimension {
	switch k {
	case Fabric:
		return []evidence.Dimension{"configuration", "nve_peers", "nve_vnis", "vpc", "macs", "l2routes", "mac_ips"}
	case Wireless:
		return []evidence.Dimension{"clients", "access_points"}
	}
	return nil
}

// NewProjection derives the latest timestamp and completeness. Steps are
// one-based positions in the original capture. An absence is an explicit
// producer judgment backed by a successfully decoded configuration.
func NewProjection(s Snapshot, steps map[evidence.Dimension]int, absent []evidence.Dimension) Projection {
	s.At = time.Time{}
	complete := len(s.Evidence) > 0 && len(s.Evidence) == len(dimensions(s.Kind))
	for _, e := range s.Evidence {
		if e.At.After(s.At) {
			s.At = e.At
		}
		if !slices.Contains(absent, e.Dimension) {
			complete = complete && e.Status.Complete() && !e.At.IsZero()
		}
	}
	return Projection{Snapshot: s, Schema: Schema, Complete: complete, Steps: steps, Absent: absent}
}

func (step Step) supports(e Evidence) bool {
	status, ok := step.Dimensions[e.Dimension]
	if !ok || !status.Valid() || !step.At.Equal(e.At) {
		return false
	}
	if e.Status.Usable() && (!step.Successful || e.At.IsZero() || !status.Usable()) {
		return false
	}
	return !e.Status.Complete() || status.Complete()
}

// Validate verifies an entire device projection before admitting any facts.
// Supplying the current time or another successful step at the same instant
// cannot replace an attestation for the exact dimension.
func (p Projection) Validate(host netip.Addr, steps []Step) error {
	invalid := errors.New("observation: invalid projection or provenance")
	s := p.Snapshot
	dims := dimensions(s.Kind)
	if !host.IsValid() || p.Schema != Schema || len(dims) == 0 || len(s.Evidence) != len(dims) ||
		s.Kind == Wireless && len(s.VTEPs)+len(s.Peers)+len(s.Segments) != 0 || s.Kind == Fabric && len(s.APs) != 0 {
		return invalid
	}
	by := coverage{}
	referenced := 0
	for _, e := range s.Evidence {
		if !slices.Contains(dims, e.Dimension) || by[e.Dimension].Device.IsValid() || e.Device != host || !e.Status.Valid() {
			return invalid
		}
		by[e.Dimension] = e
		n, ok := p.Steps[e.Dimension]
		if !ok {
			if e.Status.Usable() || !e.At.IsZero() {
				return invalid
			}
			continue
		}
		referenced++
		if n < 1 || n > len(steps) || e.Status == evidence.StatusNotRequested {
			return invalid
		}
		if !steps[n-1].supports(e) {
			return invalid
		}
	}
	if len(p.Steps) != referenced {
		return invalid
	}
	for i, d := range p.Absent {
		if s.Kind != Fabric || !by["configuration"].Status.Complete() || d == "macs" || by[d].Status != evidence.StatusNotRequested || slices.Contains(p.Absent[:i], d) {
			return invalid
		}
	}
	expected := NewProjection(s, p.Steps, p.Absent)
	if p.Complete != expected.Complete || !s.At.Equal(expected.Snapshot.At) || !s.validFacts(by) {
		return invalid
	}
	return nil
}

type coverage map[evidence.Dimension]Evidence

func (by coverage) includes(e Evidence, allowed ...evidence.Dimension) bool {
	want := by[e.Dimension]
	return slices.Contains(allowed, e.Dimension) && e.Status.Usable() && e.Status == want.Status && e.Device == want.Device && e.At.Equal(want.At)
}

func (by coverage) witness(at time.Time, allowed ...evidence.Dimension) bool {
	if at.IsZero() {
		return true
	}
	for _, d := range allowed {
		if by[d].Status.Usable() && by[d].At.Equal(at) {
			return true
		}
	}
	return false
}

func endpoint(addr netip.Addr) bool {
	return addr.IsValid() && addr.Zone() == "" && !addr.Unmap().IsMulticast() && !addr.Unmap().IsUnspecified()
}

func (s Scope) valid() bool {
	return s.VLAN >= 0 && s.VLAN <= 4094 && s.VNI >= 0 && s.VNI < 1<<24-1
}

// The exchange contract carries a canonical lower-case EUI-48. Device
// dialects and their alternate separators are normalized by the producer.
var stationMAC = regexp.MustCompile("^[0-9a-f][02468ace](:[0-9a-f]{2}){5}$")

func (b Binding) validFor(kind Kind) bool {
	if !stationMAC.MatchString(b.MAC) || b.MAC == "00:00:00:00:00:00" || !b.valid() || b.IP.IsValid() && !endpoint(b.IP) {
		return false
	}
	if kind == Wireless {
		return b.Port == "" && !b.Remote.IsValid() && b.Producer == "" && b.Flags == "" && b.Sequence == 0 && b.VNI == 0 && b.VRF == "" && b.Radio >= 0
	}
	return b.AP == "" && b.SSID == "" && b.BSSID == "" && b.Radio == 0 && (!b.Remote.IsValid() || endpoint(b.Remote))
}

func (s Snapshot) validFacts(by coverage) bool {
	for _, v := range s.Bindings {
		if !v.validFor(s.Kind) {
			return false
		}
		if v.VNI != 0 && v.VNIAt.IsZero() || v.VRF != "" && v.VRFAt.IsZero() {
			return false
		}
		if !by.includes(v.Evidence, "macs", "mac_ips", "l2routes", "clients") || !by.witness(v.VNIAt, "configuration", "nve_vnis") || !by.witness(v.VRFAt, "configuration") {
			return false
		}
	}
	if s.Kind == Wireless {
		return s.validAPs(by)
	}
	return s.validFabric(by)
}

func (s Snapshot) validFabric(by coverage) bool {
	for _, v := range s.VTEPs {
		if (v.Domain != 0 || v.PeerOK || len(v.Members) > 0) && v.VPCAt.IsZero() {
			return false
		}
		if !by.includes(v.Evidence, "configuration") || !by.witness(v.VPCAt, "vpc") {
			return false
		}
	}
	peers := map[netip.Addr]bool{}
	for _, v := range s.Peers {
		if !by.includes(v.Evidence, "nve_peers") || !endpoint(v.Address) || peers[v.Address.Unmap()] || (v.State != "Up" && v.State != "Down") {
			return false
		}
		peers[v.Address.Unmap()] = true
	}
	for _, v := range s.Segments {
		if !by.includes(v.Evidence, "configuration", "nve_vnis") || !v.valid() || v.Layer != "L2" && v.Layer != "L3" {
			return false
		}
	}
	return true
}

func (s Snapshot) validAPs(by coverage) bool {
	aps := map[string]bool{}
	for _, v := range s.APs {
		if !by.includes(v.Evidence, "access_points") || v.Name == "" || aps[v.Name] || v.IP.IsValid() && !endpoint(v.IP) {
			return false
		}
		aps[v.Name] = true
	}
	return true
}
