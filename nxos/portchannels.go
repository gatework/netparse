// Package nxos decodes Nexus CLI output into source-attributed facts.
package nxos

import (
	"context"
	"fmt"
	"iter"
	"regexp"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"
)

// Summary retains valid facts even when a malformed or truncated row is
// encountered. IssueLines contains only source line numbers, never raw text.
type Summary struct {
	Header     bool
	Groups     []Group
	IssueLines []int
}

// Complete reports whether the summary is valid through end of input.
func (s Summary) Complete() bool { return s.Header && len(s.IssueLines) == 0 }

// Status reports syntax coverage. No header means the command body was
// never recognized. Retained facts in partial output cannot establish absence.
func (s Summary) Status() evidence.Status {
	if !s.Header {
		return evidence.StatusFailed
	}
	if !s.Complete() {
		return evidence.StatusPartial
	}
	return evidence.StatusComplete
}

type parser struct {
	Summary
	continuation bool
	pending      int
	groups       map[int]bool
	members      map[string]bool
}

// DecodePortChannels consumes the complete command body, including wrapped
// rows. An empty member column awaits a continuation; only "--" means empty.
// Limits include line terminators. Errors discard all facts; syntax issues
// keep the independently verified rows and make the summary partial.
func DecodePortChannels(ctx context.Context, lines iter.Seq[parse.Line], limits parse.Limits) (Summary, error) {
	if err := ctx.Err(); err != nil {
		return Summary{}, err
	}
	limits, err := limits.Normalize()
	if err != nil {
		return Summary{}, fmt.Errorf("nxos: %w", err)
	}
	if lines == nil {
		return Summary{}, nil
	}
	bytes, count, previous := 0, 0, 0
	p := parser{groups: map[int]bool{}, members: map[string]bool{}}
	for line := range lines {
		if err := ctx.Err(); err != nil {
			return Summary{}, err
		}
		count++
		if count > limits.MaxLines {
			return Summary{}, &parse.LimitError{Resource: "lines", Limit: limits.MaxLines, Observed: count}
		}
		bytes += max(len(line.Raw), len(line.Text))
		if bytes > limits.MaxBytes {
			return Summary{}, &parse.LimitError{Resource: "bytes", Limit: limits.MaxBytes, Observed: bytes}
		}
		if line.Number <= previous {
			p.finishRow()
			number := line.Number
			if number <= 0 {
				number = count
			}
			p.IssueLines = append(p.IssueLines, number)
			continue
		}
		previous = line.Number
		if !p.read(line) {
			p.IssueLines = append(p.IssueLines, line.Number)
		}
	}
	p.finishRow()
	if err := ctx.Err(); err != nil {
		return Summary{}, err
	}
	return p.Summary, nil
}

func (s *parser) finishRow() {
	if s.pending != 0 {
		s.IssueLines = append(s.IssueLines, s.pending)
		s.pending = 0
	}
	s.continuation = false
}

// State describes the layer and operational state reported by the switch.
type State string

// Valid native combinations. Unknown combinations are never treated as down.
const (
	SwitchingUp   State = "SU"
	SwitchingDown State = "SD"
	RoutedUp      State = "RU"
	RoutedDown    State = "RD"
)

// Up reports an explicitly operational group.
func (s State) Up() bool { return s == SwitchingUp || s == RoutedUp }

// Protocol identifies the aggregate's negotiation mode.
type Protocol string

// Supported port-channel protocols.
const (
	LACP   Protocol = "LACP"
	Static Protocol = "NONE"
)

// MemberFlag is a single verified NX-OS port state.
type MemberFlag string

// Supported native member states.
const (
	Bundled    MemberFlag = "P"
	Down       MemberFlag = "D"
	Individual MemberFlag = "I"
	Suspended  MemberFlag = "s"
	HotStandby MemberFlag = "H"
)

// Group describes an aggregate as named by the device.
type Group struct {
	Number   int
	Name     string
	State    State
	Protocol Protocol
	Line     int
	Members  []Member
}

// Member is a single physical port and its native flag.
type Member struct {
	Name string
	Flag MemberFlag
	Line int
}

var (
	headerLine  = regexp.MustCompile(`^Group\s+Port-(?:[Cc]hannel)?\s+Type\s+Protocol\s+Member\s+Ports$`)
	groupLine   = regexp.MustCompile(`^(\d+)\s+(Po\d+)\(([SR][UD])\)\s+Eth\s+(LACP|NONE)(?:\s+(.*))?$`)
	memberToken = regexp.MustCompile(`^((?i:eth(?:ernet)?)([1-9][0-9]*(?:/[1-9][0-9]*){1,2}))\(([PDIsH])\)$`)
	legendLine  = regexp.MustCompile(`^[A-Za-z]\s+-\s+`)
)

func (s *parser) read(l parse.Line) bool {
	t := strings.TrimSpace(l.Text)
	indented := strings.HasPrefix(l.Text, " ") || strings.HasPrefix(l.Text, "\t")
	switch {
	case t == "--" && indented && s.pending != 0:
		s.pending = 0
		s.continuation = false
		return true
	case t == "" || strings.Trim(t, "-") == "":
		s.finishRow()
		return true
	case t == "Channel":
		s.finishRow()
		return s.Header && len(s.Groups) == 0
	case headerLine.MatchString(t):
		s.finishRow()
		if s.Header {
			return false
		}
		s.Header = true
		return true
	case !s.Header:
		return strings.HasPrefix(t, "Flags:") || legendLine.MatchString(t)
	}
	if t[0] >= '0' && t[0] <= '9' {
		// A malformed next row must also invalidate its wrapped members.
		s.finishRow()
		m := groupLine.FindStringSubmatch(t)
		if m == nil {
			return false
		}
		n, err := strconv.Atoi(m[1])
		if err != nil || n < 1 || s.groups[n] || m[2] != "Po"+m[1] {
			return false
		}
		s.groups[n] = true
		s.Groups = append(s.Groups, Group{Number: n, Name: m[2], State: State(m[3]), Protocol: Protocol(m[4]), Line: l.Number})
		t = m[5]
		s.continuation = t != "--"
		if t == "" {
			s.pending = l.Number
		}
		if t == "--" || t == "" {
			return true
		}
	} else if !s.continuation || len(s.Groups) == 0 || !indented {
		s.finishRow()
		return false
	}
	g := &s.Groups[len(s.Groups)-1]
	valid := true
	for token := range strings.FieldsSeq(t) {
		m := memberToken.FindStringSubmatch(token)
		if m == nil || s.members[m[2]] {
			valid = false
			continue
		}
		s.pending = 0
		s.members[m[2]] = true
		g.Members = append(g.Members, Member{Name: m[1], Flag: MemberFlag(m[3]), Line: l.Number})
	}
	return valid
}
