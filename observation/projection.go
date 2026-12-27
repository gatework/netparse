package observation

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/evidence"
)

// ErrInvalidProjection conceals private fields and parser diagnostics.
var ErrInvalidProjection = errors.New("observation: invalid projection or provenance")

// Step is a receipt-backed output in capture order. Each dimension carries
// the maximum coverage that the corresponding receipt can support.
type Step struct {
	At         time.Time
	Successful bool
	// Superseded marks an older answer to the same command. It keeps its
	// original position but cannot witness the current device projection.
	Superseded bool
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
	if steps == nil {
		steps = map[evidence.Dimension]int{}
	}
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
	return Projection{Snapshot: s, Schema: Schema, Complete: complete, Steps: maps.Clone(steps), Absent: slices.Clone(absent)}
}

func (step Step) supports(e Evidence) bool {
	status, ok := step.Dimensions[e.Dimension]
	if step.Superseded || !ok || !status.Valid() || !step.At.Equal(e.At) {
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
	return p.ValidateContext(context.Background(), host, steps)
}

// ValidateContext verifies an in-memory projection. A cancelled operation
// never authorizes its facts, even if all provenance checks passed.
func (p Projection) ValidateContext(ctx context.Context, host netip.Addr, steps []Step) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	by, ok := p.coverage(host, steps)
	if !ok {
		return ErrInvalidProjection
	}
	valid := p.Snapshot.validFacts(ctx, by)
	if err := ctx.Err(); err != nil {
		return err
	}
	if !valid {
		return ErrInvalidProjection
	}
	return nil
}

func (p Projection) coverage(host netip.Addr, steps []Step) (coverage, bool) {
	s := p.Snapshot
	dims := dimensions(s.Kind)
	if !endpoint(host) || p.Steps == nil || p.Schema != Schema || len(dims) == 0 || len(s.Evidence) != len(dims) ||
		s.Kind == Wireless && len(s.VTEPs)+len(s.Peers)+len(s.Segments) != 0 || s.Kind == Fabric && len(s.APs) != 0 {
		return nil, false
	}
	by := coverage{}
	referenced := 0
	for _, e := range s.Evidence {
		if !slices.Contains(dims, e.Dimension) || by[e.Dimension].Device.IsValid() || e.Device != host || !e.Status.Valid() {
			return nil, false
		}
		by[e.Dimension] = e
		n, ok := p.Steps[e.Dimension]
		if !ok {
			if e.Status.Usable() || !e.At.IsZero() {
				return nil, false
			}
			continue
		}
		referenced++
		if n < 1 || n > len(steps) || e.Status == evidence.StatusNotRequested {
			return nil, false
		}
		if !steps[n-1].supports(e) {
			return nil, false
		}
	}
	if len(p.Steps) != referenced {
		return nil, false
	}
	for i, d := range p.Absent {
		if s.Kind != Fabric || !by["configuration"].Status.Complete() || d == "macs" || by[d].Status != evidence.StatusNotRequested || slices.Contains(p.Absent[:i], d) {
			return nil, false
		}
	}
	expected := NewProjection(s, p.Steps, p.Absent)
	if p.Complete != expected.Complete || !s.At.Equal(expected.Snapshot.At) {
		return nil, false
	}
	return by, true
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

func validMAC(s string) bool {
	return stationMAC.MatchString(s) && s != "00:00:00:00:00:00"
}

func (b Binding) validFor(kind Kind) bool {
	if !validMAC(b.MAC) || !b.valid() || b.IP.IsValid() && !endpoint(b.IP) {
		return false
	}
	if kind == Wireless {
		return (b.BSSID == "" || validMAC(b.BSSID)) && b.Port == "" && !b.Remote.IsValid() && b.Producer == "" && b.Flags == "" && b.Sequence == 0 && b.VNI == 0 && b.VRF == "" && b.Radio >= 0
	}
	return b.AP == "" && b.SSID == "" && b.BSSID == "" && b.Radio == 0 && (!b.Remote.IsValid() || !b.Local && b.Port == "" && endpoint(b.Remote))
}

// A timestamp alone is insufficient when several dimensions were captured
// together. Index the actual L2 segment that supplies each binding's scope.
type scopeWitness struct {
	vlan int
	at   time.Time
	vni  int
	vrf  string
}

func (s Snapshot) validFacts(ctx context.Context, by coverage) bool {
	witnesses := make(map[scopeWitness]struct{})
	for _, seg := range s.Segments {
		if ctx.Err() != nil {
			return false
		}
		if seg.Layer != "L2" {
			continue
		}
		if seg.VNI != 0 {
			witnesses[scopeWitness{vlan: seg.VLAN, at: seg.At.UTC(), vni: seg.VNI}] = struct{}{}
		}
		if seg.Dimension == "configuration" && seg.VRF != "" {
			witnesses[scopeWitness{vlan: seg.VLAN, at: seg.At.UTC(), vrf: seg.VRF}] = struct{}{}
		}
	}
	for _, v := range s.Bindings {
		if ctx.Err() != nil || !v.validFor(s.Kind) {
			return false
		}
		if v.VNI != 0 {
			if _, ok := witnesses[scopeWitness{vlan: v.VLAN, vni: v.VNI, at: v.VNIAt.UTC()}]; !ok {
				return false
			}
		}
		if v.VRF != "" {
			if _, ok := witnesses[scopeWitness{vlan: v.VLAN, vrf: v.VRF, at: v.VRFAt.UTC()}]; !ok {
				return false
			}
		}
		if !by.includes(v.Evidence, "macs", "mac_ips", "l2routes", "clients") || !by.witness(v.VNIAt, "configuration", "nve_vnis") || !by.witness(v.VRFAt, "configuration") {
			return false
		}
	}
	if s.Kind == Wireless {
		return s.validAPs(ctx, by)
	}
	return s.validFabric(ctx, by)
}

func (s Snapshot) validFabric(ctx context.Context, by coverage) bool {
	if len(s.VTEPs) > 1 {
		return false
	}
	for _, v := range s.VTEPs {
		if !v.validVTEP(ctx, by) {
			return false
		}
	}
	peers := map[netip.Addr]bool{}
	for _, v := range s.Peers {
		if ctx.Err() != nil || !by.includes(v.Evidence, "nve_peers") || !endpoint(v.Address) || peers[v.Address.Unmap()] || (v.State != "Up" && v.State != "Down") {
			return false
		}
		peers[v.Address.Unmap()] = true
	}
	for _, v := range s.Segments {
		if ctx.Err() != nil || !by.includes(v.Evidence, "configuration", "nve_vnis") || !v.validSegment() {
			return false
		}
	}
	return true
}

func (s Snapshot) validAPs(ctx context.Context, by coverage) bool {
	aps := map[string]bool{}
	for _, v := range s.APs {
		if ctx.Err() != nil || !by.includes(v.Evidence, "access_points") || strings.TrimSpace(v.Name) == "" || aps[v.Name] ||
			v.IP.IsValid() && !endpoint(v.IP) || v.MAC != "" && !validMAC(v.MAC) {
			return false
		}
		aps[v.Name] = true
	}
	return true
}

func (v VTEP) validVTEP(ctx context.Context, by coverage) bool {
	if !by.includes(v.Evidence, "configuration") || !by.witness(v.VPCAt, "vpc") {
		return false
	}
	if !v.Primary.IsValid() && !v.Address.IsValid() ||
		v.Primary.IsValid() && !endpoint(v.Primary) || v.Address.IsValid() && !endpoint(v.Address) {
		return false
	}
	if (v.Domain != 0 || v.PeerOK || len(v.Members) > 0) && (v.VPCAt.IsZero() || !by["vpc"].Status.Complete()) {
		return false
	}
	if v.Domain < 0 || v.PeerOK && v.Domain == 0 || len(v.Members) > 0 && !v.PeerOK {
		return false
	}
	ids, ports := map[int]bool{}, map[string]bool{}
	for _, m := range v.Members {
		if ctx.Err() != nil || m.ID < 1 || strings.TrimSpace(m.Port) == "" || ids[m.ID] || ports[m.Port] {
			return false
		}
		ids[m.ID], ports[m.Port] = true, true
	}
	return true
}

func (v Segment) validSegment() bool {
	if !v.valid() || v.Layer != "L2" && v.Layer != "L3" {
		return false
	}
	if v.Layer == "L2" && v.VLAN == 0 || v.Layer == "L3" && (v.VLAN != 0 || v.VNI == 0 || strings.TrimSpace(v.VRF) == "") {
		return false
	}
	if v.Dimension == "configuration" {
		return v.State == ""
	}
	return v.VNI != 0 && (v.State == "Up" || v.State == "Down")
}
