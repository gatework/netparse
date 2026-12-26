package observation_test

import (
	"slices"
	"testing"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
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
