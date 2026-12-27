package observation_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netparse/observation"
)

func ExampleDecode() {
	p, steps := station()
	body, err := json.Marshal(p)
	if err != nil {
		panic(err)
	}
	host := netip.MustParseAddr("192.0.2.1")
	got, err := observation.Decode(context.Background(), body, host, observation.Wireless, steps, parse.Limits{})
	fmt.Println(got.Complete, err == nil)
	// Output: true true
}

func TestDecodeStrictProjection(t *testing.T) {
	t.Parallel()
	p, steps := station()
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(needle, replacement string) []byte {
		return bytes.Replace(body, []byte(needle), []byte(replacement), 1)
	}
	host := p.Snapshot.Evidence[0].Device
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"unknown field", mutate("{", "{\"private_field\":true,")},
		{"duplicate", mutate("{", "{\"complete\":false,")},
		{"case alias", mutate("{", "{\"Complete\":false,")},
		{"escaped duplicate", mutate("{", "{\"com\\u0070lete\":false,")},
		{"duplicate step", mutate("\"clients\":1", "\"clients\":2,\"clients\":1")},
		{"duplicate fact", mutate("\"mac\":", "\"mac\":\"private\",\"mac\":")},
		{"bad address", mutate("192.0.2.1", "private_value")},
		{"bad UTF-8", mutate("test", "test\xff")},
		{"unpaired surrogate", mutate("test", `test\ud800`)},
		{"trailing value", append(bytes.Clone(body), []byte(" {}")...)},
		{"too deep", []byte("[[[[[[[{}]]]]]]]")},
		{"empty fact", mutate("\"bindings\":[", "\"bindings\":[{},")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := observation.Decode(t.Context(), tc.data, host, observation.Wireless, steps, parse.Limits{})
			if !errors.Is(err, observation.ErrInvalidProjection) || err.Error() != observation.ErrInvalidProjection.Error() || got.Schema != "" || len(got.Snapshot.Bindings) != 0 {
				t.Fatal("invalid document or private diagnostic escaped")
			}
		})
	}
}

func TestDecodeLimitsAndIdentity(t *testing.T) {
	t.Parallel()
	p, steps := station()
	host := p.Snapshot.Evidence[0].Device
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := observation.Decode(t.Context(), body, host, observation.Wireless, steps, parse.Limits{MaxBytes: len(body), MaxLines: 3})
	if err != nil || !got.Complete {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		body   []byte
		limits parse.Limits
		want   error
	}{
		{body, parse.Limits{MaxBytes: len(body) - 1}, parse.ErrLimit},
		{body, parse.Limits{MaxLines: 2}, parse.ErrLimit},
		{append([]byte("\r\n\r\n\r\n"), body...), parse.Limits{MaxLines: 3}, parse.ErrLimit},
		{body, parse.Limits{MaxLines: -1}, parse.ErrInvalidLimits},
	} {
		got, err := observation.Decode(t.Context(), tc.body, host, observation.Wireless, steps, tc.limits)
		if !errors.Is(err, tc.want) || got.Schema != "" {
			t.Fatal(tc.limits, err)
		}
	}
	if _, err := observation.Decode(t.Context(), body, host, observation.Fabric, steps, parse.Limits{}); !errors.Is(err, observation.ErrInvalidProjection) {
		t.Fatal("wrong producer")
	}
	if _, err := observation.Decode(t.Context(), body, netip.MustParseAddr("192.0.2.2"), observation.Wireless, steps, parse.Limits{}); !errors.Is(err, observation.ErrInvalidProjection) {
		t.Fatal("wrong device")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := observation.Decode(ctx, body, host, observation.Wireless, steps, parse.Limits{}); !errors.Is(err, context.Canceled) || got.Schema != "" {
		t.Fatal(err)
	}
	if err := p.ValidateContext(ctx, host, steps); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func fabricProjection() (observation.Projection, []observation.Step) {
	p, _ := station()
	host, at := p.Snapshot.Evidence[0].Device, p.Snapshot.At
	s := observation.Snapshot{Kind: observation.Fabric}
	var steps []observation.Step
	positions := map[evidence.Dimension]int{}
	for _, dim := range []evidence.Dimension{"configuration", "nve_peers", "nve_vnis", "vpc", "macs", "l2routes", "mac_ips"} {
		s.Evidence = append(s.Evidence, observation.Evidence{Device: host, Dimension: dim, Status: evidence.StatusComplete, At: at})
		steps = append(steps, observation.Step{At: at, Successful: true, Dimensions: map[evidence.Dimension]evidence.Status{dim: evidence.StatusComplete}})
		positions[dim] = len(steps)
	}
	s.VTEPs = []observation.VTEP{{Evidence: s.Evidence[0], Address: netip.MustParseAddr("192.0.2.2"), Domain: 1, PeerOK: true, VPCAt: at, Members: []observation.VPCMember{{ID: 10, Port: "port-channel10"}}}}
	s.Segments = []observation.Segment{{Evidence: s.Evidence[2], Layer: "L2", VLAN: 10, VNI: 10010, State: "Up"}}
	return observation.NewProjection(s, positions, nil), steps
}

func TestDecodeFabric(t *testing.T) {
	t.Parallel()
	p, steps := fabricProjection()
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	host := p.Snapshot.Evidence[0].Device
	if got, err := observation.Decode(t.Context(), body, host, observation.Fabric, steps, parse.Limits{}); err != nil || !got.Complete {
		t.Fatal(err)
	}
	for _, mutate := range []func(*observation.Snapshot){
		func(s *observation.Snapshot) { s.VTEPs[0].Primary = netip.MustParseAddr("224.0.0.1") },
		func(s *observation.Snapshot) { s.VTEPs[0].Address = netip.MustParseAddr("fe80::1%private") },
		func(s *observation.Snapshot) { s.VTEPs[0].Address = netip.Addr{} },
		func(s *observation.Snapshot) { s.VTEPs = append(s.VTEPs, s.VTEPs[0]) },
		func(s *observation.Snapshot) { s.VTEPs[0].Members = append(s.VTEPs[0].Members, s.VTEPs[0].Members[0]) },
		func(s *observation.Snapshot) { s.Segments[0].State = "UNKNOWN" },
		func(s *observation.Snapshot) { s.Segments[0].Layer = "L3" },
	} {
		p, steps := fabricProjection()
		mutate(&p.Snapshot)
		if p.ValidateContext(t.Context(), host, steps) == nil {
			t.Error("invalid VTEP or segment accepted")
		}
	}
}

func FuzzDecode(f *testing.F) {
	p, steps := station()
	body, err := json.Marshal(p)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(body)
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, b []byte) {
		host := p.Snapshot.Evidence[0].Device
		got, err := observation.Decode(t.Context(), b, host, observation.Wireless, steps, parse.Limits{MaxBytes: 65536, MaxLines: 512})
		if err != nil {
			if got.Schema != "" || len(got.Snapshot.Bindings) > 0 {
				t.Fatal("error returned facts")
			}
			return
		}
		if got.ValidateContext(t.Context(), host, steps) != nil || got.Snapshot.Kind != observation.Wireless {
			t.Fatal("invalid projection")
		}
	})
}

func TestEncodeCoverageAndScopeWitness(t *testing.T) {
	t.Parallel()
	p, steps := fabricProjection()
	host := p.Snapshot.Evidence[0].Device
	p.Snapshot.Bindings = []observation.Binding{{Evidence: p.Snapshot.Evidence[4], MAC: "02:00:00:00:00:01", VLAN: 10, VNI: 10010, VNIAt: p.Snapshot.At}}
	body, err := observation.Encode(t.Context(), p, host, observation.Fabric, steps, parse.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := observation.Decode(t.Context(), body, host, observation.Fabric, steps, parse.Limits{}); err != nil {
		t.Fatal(err)
	}
	if b, err := observation.Encode(t.Context(), p, host, observation.Fabric, steps, parse.Limits{MaxBytes: len(body) - 1}); len(b) != 0 || !errors.Is(err, parse.ErrLimit) {
		t.Fatalf("limit: %v", err)
	}
	p.Snapshot.Bindings[0].VLAN = 11
	if b, err := observation.Encode(t.Context(), p, host, observation.Fabric, steps, parse.Limits{}); len(b) != 0 || !errors.Is(err, observation.ErrInvalidProjection) {
		t.Fatal("borrowed an unrelated VLAN at the same time")
	}
	p, steps = station()
	p.Snapshot.Evidence[1].Status = evidence.StatusPartial
	p.Complete = false
	body, err = observation.Encode(t.Context(), p, host, observation.Wireless, steps, parse.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		bytes.Replace(body, []byte(`"complete":false,`), nil, 1),
		bytes.Replace(body, []byte(`"complete":false`), []byte(`"complete":null`), 1),
	} {
		if _, err := observation.Decode(t.Context(), bad, host, observation.Wireless, steps, parse.Limits{}); !errors.Is(err, observation.ErrInvalidProjection) {
			t.Fatal("accepted unspecified completeness")
		}
	}
}

func TestEncodeRejectsLossyStringsAndCancellation(t *testing.T) {
	t.Parallel()
	p, steps := station()
	host := p.Snapshot.Evidence[0].Device
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if body, err := observation.Encode(ctx, p, host, observation.Wireless, steps, parse.Limits{}); len(body) != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled validation returned data")
	}
	p.Snapshot.Bindings[0].SSID = "private\xff"
	if body, err := observation.Encode(t.Context(), p, host, observation.Wireless, steps, parse.Limits{}); len(body) != 0 || !errors.Is(err, observation.ErrInvalidProjection) {
		t.Fatal("invalid UTF-8 was silently replaced")
	}
}
