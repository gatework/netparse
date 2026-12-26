package observation

import (
	"slices"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
)

// ReceiptSteps aligns dimensions with previously verified proofs in capture
// order. The caller must first verify the body digests and device identity.
// Repeated executions consume separate positions within a dimension.
func ReceiptSteps(r *cache.Receipt, proofs []cache.CommandReceipt) ([]Step, bool) {
	if r == nil {
		return nil, false
	}
	positions := make(map[cache.CommandReceipt][]int, len(proofs))
	steps := make([]Step, len(proofs))
	latest := make(map[string]int, len(proofs))
	for i, p := range proofs {
		if prior, ok := latest[p.Command]; ok {
			steps[prior].Superseded = true
		}
		latest[p.Command] = i
		p.ObservedAt = p.ObservedAt.UTC()
		positions[p] = append(positions[p], i)
		steps[i] = Step{At: p.ObservedAt, Successful: p.Failure == "", Dimensions: make(map[evidence.Dimension]evidence.Status)}
	}
	for _, d := range r.Dimensions {
		// Legacy receipts can omit the aggregate metadata. When present
		// it must agree with the sole answer used by a usable dimension.
		if len(d.Commands) == 1 && d.Status.Usable() {
			c := d.Commands[0]
			if !c.Source.Available() || (d.Source != "" && d.Source != c.Source) ||
				(!d.ObservedAt.IsZero() && !d.ObservedAt.Equal(c.ObservedAt)) {
				return nil, false
			}
		}
		used := map[cache.CommandReceipt]int{}
		for _, p := range d.Commands {
			if p.Source == cache.SourceUnavailable {
				continue
			}
			p.ObservedAt = p.ObservedAt.UTC()
			// A shared historical answer may have distinct TTLs. A combined
			// fallback proof can witness reuse, never a fresh collection.
			if p.Source == cache.SourceReused && len(positions[p]) == 0 {
				p.Source = cache.SourceFallback
			}
			n := used[p]
			if n >= len(positions[p]) {
				return nil, false
			}
			used[p]++
			step := &steps[positions[p][n]]
			if _, dup := step.Dimensions[d.Dimension]; dup {
				return nil, false
			}
			step.Dimensions[d.Dimension] = d.Status
		}
	}
	return steps, true
}

// Positions returns the unique one-based capture positions referenced by
// this projection, in capture order. Only use after Validate.
func (p Projection) Positions() []int {
	out := make([]int, 0, len(p.Steps))
	for _, pos := range p.Steps {
		out = append(out, pos)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
