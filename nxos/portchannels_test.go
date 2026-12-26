package nxos_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/gatework/netops/parse"
	"github.com/gatework/netparse/nxos"
)

const header = "Group Port- Type Protocol Member Ports\n"

func ExampleDecodePortChannels() {
	s := nxos.DecodePortChannels(parse.Lines(header + "10 Po10(SU) Eth LACP Eth1/1(P)\n   Eth1/2(s)\n"))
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
			s := nxos.DecodePortChannels(parse.Lines(header + tc.body))
			if !s.Header || s.Complete() != (len(tc.issues) == 0) || !slices.Equal(s.IssueLines, tc.issues) || len(s.Groups) == 0 || len(s.Groups[0].Members) != tc.members {
				t.Fatal(s)
			}
		})
	}
}

func FuzzPortChannels(f *testing.F) {
	f.Add(header + "10 Po10(SU) Eth LACP Eth1/1(P)\n")
	f.Fuzz(func(t *testing.T, text string) {
		s := nxos.DecodePortChannels(parse.Lines(text))
		if !s.Header && len(s.Groups) > 0 {
			t.Fatal("unattributed row")
		}
	})
}
