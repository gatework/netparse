package observation

import (
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
)

// ReceiptSteps aligns dimensions with previously verified proofs in capture
// order. The caller must first verify the body digests and device identity.
// Two dimensions can share an observation. Repeated executions within a
// dimension consume separate positions, each backed by its own physical
// output. A duplicate logical probe alone cannot supply a second sample.
func ReceiptSteps(r *cache.Receipt, proofs []cache.CommandReceipt) ([]Step, bool) {
	if r == nil {
		return nil, false
	}
	alignment, err := cache.AlignCommands(*r, proofs)
	if err != nil {
		return nil, false
	}
	steps := make([]Step, len(proofs))
	latest := make(map[string]int, len(proofs))
	for i, p := range proofs {
		if prior, ok := latest[p.Command]; ok {
			steps[prior].Superseded = true
		}
		latest[p.Command] = i
		p.ObservedAt = p.ObservedAt.UTC()
		if !p.Source.Available() {
			return nil, false
		}
		steps[i] = Step{At: p.ObservedAt, Successful: p.Failure == "", Dimensions: make(map[evidence.Dimension]evidence.Status)}
	}
	for i, d := range r.Dimensions {
		for _, pos := range alignment.Positions[i] {
			if pos == 0 {
				continue
			}
			step := &steps[pos-1]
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
