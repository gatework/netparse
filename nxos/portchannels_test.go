package nxos_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netparse/nxos"
)

const header = "Group Port- Type Protocol Member Ports\n"

func ExampleDecodePortChannels() {
	s, err := nxos.DecodePortChannels(context.Background(), parse.Lines(header+"10 Po10(SU) Eth LACP Eth1/1(P)\n   Eth1/2(s)\n"), parse.Limits{})
	if err != nil {
		panic(err)
	}
	fmt.Println(s.Complete(), s.Groups[0].Name, s.Groups[0].Members[1].Flag)
	// Output: true Po10 s
}

func TestPortChannels(t *testing.T) {
	t.Parallel()
	const row = "10 Po10(SU) Eth LACP"
	for _, tc := range []struct {
		name, body string
		issues     []int
		members    int
	}{
		{"empty", row + " --", nil, 0},
		{"wrapped empty", row + "\n    --", nil, 0},
		{"orphan after separator", row + " Eth1/1(P)\n-------\n   Eth1/2(P)", []int{4}, 1},
		{"wrap", row + "\n   Eth1/1(P)", nil, 1},
		{"truncated", row, []int{2}, 0},
		{"unfinished previous row", row + "\n20 Po20(SU) Eth LACP --", []int{2}, 0},
		{"bad flag", row + " Eth1/1(P) Eth1/2(?)", []int{2}, 1},
		{"invalid next row", row + " Eth1/1(P)\n20 Po21(SU) Eth LACP Eth1/2(P)\n   Eth1/3(P)", []int{3, 4}, 1},
		{"duplicate member", row + " Eth1/1(P)\n20 Po20(SU) Eth LACP Eth1/1(s)", []int{3}, 1},
		{"aliased member", row + " Eth1/1(P) Ethernet1/1(P)", []int{2}, 1},
		{"aliased continuation", row + " Eth1/1(P)\n  Ethernet1/1(s)", []int{3}, 1},
		{"aliased cross group", row + " Eth1/1(P)\n20 Po20(SU) Eth LACP Ethernet1/1(P)", []int{3}, 1},
		{"invalid member", row + " notaport(P)", []int{2}, 0},
		{"breakout", row + " Ethernet1/2/3(P)", nil, 1},
		{"duplicate group", row + " --\n" + row + " Eth1/1(P)", []int{3}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := decode(t, header+tc.body)
			if !s.Header || s.Complete() != (len(tc.issues) == 0) || !slices.Equal(s.IssueLines, tc.issues) || len(s.Groups) == 0 || len(s.Groups[0].Members) != tc.members {
				t.Fatal(s)
			}
		})
	}
}

func FuzzPortChannels(f *testing.F) {
	f.Add(header + "10 Po10(SU) Eth LACP Eth1/1(P)\n")
	f.Fuzz(func(t *testing.T, text string) {
		s := decode(t, text)
		if !s.Header && len(s.Groups) > 0 {
			t.Fatal("unattributed row")
		}
	})
}

func TestRejectUnknownNativeState(t *testing.T) {
	t.Parallel()
	for _, row := range []string{
		"10 Po10(UNKNOWN) Eth LACP Eth1/1(P)",
		"10 Po10(SUD) Eth LACP Eth1/1(P)",
		"10 Po10(SU) Eth BAD Eth1/1(P)",
		"10 Po10(SU) Eth LACP Eth1/1(PD)",
		"10 Po10(SU) Eth LACP Eth1/1(X)",
	} {
		s := decode(t, header+row)
		if s.Complete() || !slices.Equal(s.IssueLines, []int{2}) {
			t.Errorf("unverified state accepted for %q", row)
		}
	}
}

func decode(t *testing.T, text string) nxos.Summary {
	t.Helper()
	got, err := nxos.DecodePortChannels(t.Context(), parse.Lines(text), parse.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestNativeState(t *testing.T) {
	t.Parallel()
	s := decode(t, header+"1 Po1(SD) Eth NONE Eth1/1(D)\n2 Po2(RU) Eth LACP Eth1/2(P)")
	if !s.Complete() || len(s.Groups) != 2 || s.Groups[0].State.Up() || s.Groups[0].Protocol != nxos.Static ||
		s.Groups[0].Members[0].Flag != nxos.Down || !s.Groups[1].State.Up() || s.Groups[1].Protocol != nxos.LACP ||
		s.Groups[1].Members[0].Flag != nxos.Bundled {
		t.Fatal(s)
	}
}

func TestPortChannelBounds(t *testing.T) {
	t.Parallel()
	body := header + "1 Po1(SU) Eth LACP Eth1/1(P)\r\n"
	for _, tc := range []struct {
		limits parse.Limits
		want   error
	}{
		{parse.Limits{MaxBytes: len(body), MaxLines: 2}, nil},
		{parse.Limits{MaxBytes: len(body) - 1}, parse.ErrLimit},
		{parse.Limits{MaxLines: 1}, parse.ErrLimit},
		{parse.Limits{MaxBytes: -1}, parse.ErrInvalidLimits},
	} {
		got, err := nxos.DecodePortChannels(t.Context(), parse.Lines(body), tc.limits)
		if !errors.Is(err, tc.want) || (tc.want == nil) != got.Complete() || tc.want != nil && (got.Header || len(got.Groups) > 0) {
			t.Fatalf("%+v: %+v %v", tc.limits, got, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	lines := func(yield func(parse.Line) bool) {
		for l := range parse.Lines(body) {
			if !yield(l) {
				return
			}
		}
		cancel()
	}
	got, err := nxos.DecodePortChannels(ctx, lines, parse.Limits{})
	if !errors.Is(err, context.Canceled) || got.Header || len(got.Groups) > 0 {
		t.Fatal(got, err)
	}
	_, err = nxos.DecodePortChannels(ctx, func(func(parse.Line) bool) { t.Error("entered cancelled iterator") }, parse.Limits{})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestSummaryCoverage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status evidence.Status
		issues []int
		groups int
	}{
		{"valid", evidence.StatusComplete, nil, 2},
		{"boundary", evidence.StatusComplete, nil, 1},
		{"partial", evidence.StatusPartial, []int{3}, 2},
		{"malformed", evidence.StatusFailed, []int{1, 2}, 0},
		{"regression", evidence.StatusPartial, []int{3, 4, 5, 6}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body, err := os.ReadFile("../testdata/" + tc.name + "/port-channels.txt")
			if err != nil {
				t.Fatal(err)
			}
			got, err := nxos.DecodePortChannels(t.Context(), parse.Lines(string(body)), parse.Limits{MaxBytes: len(body)})
			if err != nil || got.Status() != tc.status || !slices.Equal(got.IssueLines, tc.issues) || len(got.Groups) != tc.groups {
				t.Fatalf("%v %v", got, err)
			}
			if tc.name == "regression" && (len(got.Groups[0].Members) != 1 || len(got.Groups[1].Members) != 1 || got.Groups[1].Members[0].Name != "Eth1/5") {
				t.Fatal("unverified members admitted or valid member discarded")
			}
		})
	}
}
