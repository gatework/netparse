package observation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"unicode/utf8"

	"github.com/gatework/netops/parse"
)

// Decode accepts exactly one projection of the expected kind and host.
// MaxLines bounds both physical lines and the combined number of array
// entries, including evidence and nested vPC members. No result is returned
// on failure. JSON diagnostics can contain private data and are never exposed.
func Decode(ctx context.Context, body []byte, host netip.Addr, kind Kind, steps []Step, limits parse.Limits) (Projection, error) {
	if err := ctx.Err(); err != nil {
		return Projection{}, err
	}
	limits, err := limits.Normalize()
	if err != nil {
		return Projection{}, fmt.Errorf("observation: %w", err)
	}
	if len(body) > limits.MaxBytes {
		return Projection{}, &parse.LimitError{Resource: "bytes", Limit: limits.MaxBytes, Observed: len(body)}
	}
	if err := checkDocument(ctx, body, limits.MaxLines); err != nil {
		return Projection{}, err
	}
	var p Projection
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || p.Snapshot.Kind != kind {
		return Projection{}, ErrInvalidProjection
	}
	if err := p.ValidateContext(ctx, host, steps); err != nil {
		return Projection{}, err
	}
	return p, nil
}

func checkDocument(ctx context.Context, body []byte, maxLines int) error {
	if !utf8.Valid(body) {
		return ErrInvalidProjection
	}
	for rest, n := body, 1; len(rest) > 0; n++ {
		if n > maxLines {
			return &parse.LimitError{Resource: "lines", Limit: maxLines, Observed: n}
		}
		i := bytes.IndexAny(rest, "\r\n")
		if i < 0 {
			break
		}
		if rest[i] == '\r' && i+1 < len(rest) && rest[i+1] == '\n' {
			i++
		}
		rest = rest[i+1:]
	}
	guard := document{dec: json.NewDecoder(bytes.NewReader(body)), maxRows: maxLines}
	if err := guard.value(ctx, 0); err != nil {
		return err
	}
	if _, err := guard.dec.Token(); !errors.Is(err, io.EOF) {
		return ErrInvalidProjection
	}
	return ctx.Err()
}

// A preflight is necessary before typed decoding. encoding/json otherwise
// merges duplicate object keys and can allocate an oversized slice for a
// short array of empty records. The deepest v2 object is a vPC member.
type document struct {
	dec           *json.Decoder
	maxRows, rows int
}

func (d *document) value(ctx context.Context, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	token, err := d.dec.Token()
	if err != nil {
		return ErrInvalidProjection
	}
	delim, ok := token.(json.Delim)
	if !ok {
		if token == nil && depth >= 3 {
			return ErrInvalidProjection
		}
		return nil
	}
	if depth >= 6 {
		return ErrInvalidProjection
	}
	switch delim {
	case '{':
		if err := d.object(ctx, depth); err != nil {
			return err
		}
	case '[':
		for d.dec.More() {
			d.rows++
			if d.rows > d.maxRows {
				return &parse.LimitError{Resource: "lines", Limit: d.maxRows, Observed: d.rows}
			}
			if err := d.value(ctx, depth+1); err != nil {
				return err
			}
		}
	default:
		return ErrInvalidProjection
	}
	if _, err := d.dec.Token(); err != nil {
		return ErrInvalidProjection
	}
	return nil
}

func (d *document) object(ctx context.Context, depth int) error {
	seen := map[string]bool{}
	for d.dec.More() {
		token, err := d.dec.Token()
		key, ok := token.(string)
		// All field and dimension names in v2 are lower-case ASCII.
		if err != nil || !ok || key == "" || len(key) > 64 || len(seen) >= 32 || seen[key] || strings.Trim(key, "abcdefghijklmnopqrstuvwxyz_0123456789") != "" {
			return ErrInvalidProjection
		}
		seen[key] = true
		if err := d.value(ctx, depth+1); err != nil {
			return err
		}
	}
	if depth == 3 && (!seen["device"] || !seen["dimension"] || !seen["status"]) {
		return ErrInvalidProjection
	}
	if depth >= 3 && len(seen) < 2 {
		return ErrInvalidProjection
	}
	return nil
}
