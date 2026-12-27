package observation_test

import (
	"slices"
	"testing"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netparse/observation"
)

func TestReceiptSteps(t *testing.T) {
	p, steps := station()
	cr := cache.CommandReceipt{Command: "table", Source: cache.SourceReused, ObservedAt: steps[0].At, Digest: evidence.DigestString("ok")}
	expired := cr
	expired.Source = cache.SourceFallback
	dim := func(d evidence.Dimension, c ...cache.CommandReceipt) cache.DimensionReceipt {
		return cache.DimensionReceipt{Dimension: d, Status: evidence.StatusComplete, Commands: c}
	}
	r := cache.Receipt{Dimensions: []cache.DimensionReceipt{dim("clients", cr), dim("access_points", expired)}}
	p.Steps["access_points"] = 1
	host := p.Snapshot.Evidence[0].Device
	got, ok := observation.ReceiptSteps(&r, []cache.CommandReceipt{expired})
	if !ok || p.Validate(host, got) != nil || !slices.Equal(p.Positions(), []int{1}) {
		t.Fatal("shared proof lost")
	}
	r.Dimensions[0].Commands[0].Source = cache.SourceCollected
	if _, ok := observation.ReceiptSteps(&r, []cache.CommandReceipt{expired}); ok {
		t.Fatal("mixed live and stored sources")
	}
	r.Dimensions = []cache.DimensionReceipt{dim("clients", cr, cr), dim("access_points", cr, cr)}
	got, ok = observation.ReceiptSteps(&r, []cache.CommandReceipt{cr, cr})
	if !ok || len(got) != 2 || p.Validate(host, got) == nil {
		t.Fatal("an earlier command vouched for a later execution")
	}
	p.Steps["clients"], p.Steps["access_points"] = 2, 2
	if err := p.Validate(host, got); err != nil {
		t.Fatal(err)
	}
}

func TestReceiptContradictions(t *testing.T) {
	_, steps := station()
	c := cache.CommandReceipt{Command: "table", Source: cache.SourceStored, ObservedAt: steps[0].At, Digest: evidence.DigestString("ok")}
	d := cache.DimensionReceipt{Dimension: "clients", Status: evidence.StatusComplete, Source: c.Source, ObservedAt: c.ObservedAt, Commands: []cache.CommandReceipt{c}}
	for _, bad := range []func(*cache.DimensionReceipt){
		func(d *cache.DimensionReceipt) { d.Source = cache.SourceUnavailable },
		func(d *cache.DimensionReceipt) { d.Source = cache.SourceCollected },
		func(d *cache.DimensionReceipt) { d.ObservedAt = d.ObservedAt.Add(1) },
	} {
		changed := d
		bad(&changed)
		if _, ok := observation.ReceiptSteps(&cache.Receipt{Dimensions: []cache.DimensionReceipt{changed}}, []cache.CommandReceipt{c}); ok {
			t.Error("contradictory dimension vouched for a command")
		}
	}
}

func TestSharedHistoryKeepsPhysicalOrdinals(t *testing.T) {
	t.Parallel()
	_, base := station()
	a := cache.CommandReceipt{Source: cache.SourceReused, Command: "table", Digest: evidence.DigestString("ok"), ObservedAt: base[0].At}
	b := a
	b.Source = cache.SourceFallback
	raw := a
	raw.Source = ""
	for _, tc := range []struct {
		first, second []cache.CommandReceipt
		proofs        []cache.CommandReceipt
	}{
		{[]cache.CommandReceipt{a, a}, []cache.CommandReceipt{b}, []cache.CommandReceipt{b, a}},
		{[]cache.CommandReceipt{a, b}, []cache.CommandReceipt{b, a}, []cache.CommandReceipt{b, b}},
		{[]cache.CommandReceipt{b, a}, []cache.CommandReceipt{a}, []cache.CommandReceipt{b, a}},
	} {
		r := cache.Receipt{Dimensions: []cache.DimensionReceipt{
			{Dimension: "clients", Status: evidence.StatusComplete, Commands: tc.first},
			{Dimension: "access_points", Status: evidence.StatusPartial, Commands: tc.second},
		}}
		aligned, err := cache.AlignCommands(r, []cache.CommandReceipt{raw, raw})
		if err != nil || !slices.Equal(aligned.Proofs, tc.proofs) {
			t.Fatalf("aligned %v: %v", aligned, err)
		}
		steps, ok := observation.ReceiptSteps(&r, aligned.Proofs)
		if !ok || !steps[0].Superseded || steps[1].Superseded || len(steps[0].Dimensions) != 2 || len(steps[1].Dimensions) != len(tc.second) {
			t.Fatal("lost occurrence or dimension")
		}
		if _, ok := observation.ReceiptSteps(&r, []cache.CommandReceipt{a, b}); ok {
			t.Fatal("source was reassigned to a different occurrence")
		}
	}
}

func TestMulticommandProvenance(t *testing.T) {
	t.Parallel()
	p, steps := station()
	a := cache.CommandReceipt{Command: "clients", Source: cache.SourceReused, ObservedAt: steps[0].At, Digest: evidence.DigestString("table")}
	b := a
	b.Command, b.Source, b.Digest = "aps", cache.SourceFallback, evidence.DigestString("aps")
	r := cache.Receipt{Dimensions: []cache.DimensionReceipt{
		{Dimension: "clients", Status: evidence.StatusComplete, Source: b.Source, ObservedAt: a.ObservedAt, Commands: []cache.CommandReceipt{a, b}},
		{Dimension: "access_points", Status: evidence.StatusComplete, Source: b.Source, ObservedAt: b.ObservedAt, Commands: []cache.CommandReceipt{b}},
	}}
	proofs := []cache.CommandReceipt{a, b}
	got, ok := observation.ReceiptSteps(&r, proofs)
	if !ok || p.Validate(p.Snapshot.Evidence[0].Device, got) != nil {
		t.Fatal("rejected valid mixed provenance")
	}
	for name, mutate := range map[string]func(*cache.DimensionReceipt){
		"unavailable":  func(d *cache.DimensionReceipt) { d.Source = cache.SourceUnavailable },
		"wrong time":   func(d *cache.DimensionReceipt) { d.ObservedAt = d.ObservedAt.Add(1) },
		"absent proof": func(d *cache.DimensionReceipt) { d.Commands = nil },
		"duplicate":    func(d *cache.DimensionReceipt) { d.Commands = append(d.Commands, a) },
	} {
		bad := r.Clone()
		mutate(&bad.Dimensions[0])
		if _, ok := observation.ReceiptSteps(&bad, proofs); ok {
			t.Errorf("accepted %s", name)
		}
	}
}
