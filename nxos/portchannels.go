// Package nxos decodes Nexus CLI output into source-attributed facts.
package nxos

import (
	"iter"
	"regexp"
	"strconv"
	"strings"

	"github.com/gatework/netops/parse"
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

type parser struct {
	Summary
	continuation bool
	pending      int
	groups       map[int]bool
	members      map[string]bool
}

// DecodePortChannels consumes the complete command body, including wrapped
// rows. An empty member column awaits a continuation; only "--" means empty.
func DecodePortChannels(lines iter.Seq[parse.Line]) Summary {
	p := parser{groups: map[int]bool{}, members: map[string]bool{}}
	for line := range lines {
		if !p.read(line) {
			p.IssueLines = append(p.IssueLines, line.Number)
		}
	}
	p.finishRow()
	return p.Summary
}

func (s *parser) finishRow() {
	if s.pending != 0 {
		s.IssueLines = append(s.IssueLines, s.pending)
		s.pending = 0
	}
	s.continuation = false
}

// Group describes an aggregate as named by the device.
type Group struct {
	Number                int
	Name, Flags, Protocol string
	Line                  int
	Members               []Member
}

// Member is a single physical port and its native flag.
type Member struct {
	Name, Flag string
	Line       int
}

var (
	groupLine   = regexp.MustCompile(`^(\d+)\s+(Po\d+)\(([A-Za-z]+)\)\s+\S+\s+(\S+)(?:\s+(.*))?$`)
	memberToken = regexp.MustCompile(`^((?i:eth(?:ernet)?)([1-9][0-9]*(?:/[1-9][0-9]*){1,2}))\(([A-Za-z]+)\)$`)
	legendLine  = regexp.MustCompile(`^[A-Za-z]\s+-\s+`)
)

func (s *parser) read(l parse.Line) bool {
	t := strings.TrimSpace(l.Text)
	switch {
	case t == "" || strings.Trim(t, "-") == "" || t == "Channel":
		return true
	case strings.HasPrefix(t, "Group ") && strings.Contains(t, "Port") && strings.Contains(t, "Protocol") && strings.Contains(t, "Member") && strings.Contains(t, "Ports"):
		s.finishRow()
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
		s.Groups = append(s.Groups, Group{Number: n, Name: m[2], Flags: m[3], Protocol: m[4], Line: l.Number})
		t = m[5]
		s.continuation = t != "--"
		if t == "" {
			s.pending = l.Number
		}
		if t == "--" || t == "" {
			return true
		}
	} else if !s.continuation || len(s.Groups) == 0 || !strings.HasPrefix(l.Text, " ") && !strings.HasPrefix(l.Text, "\t") {
		s.continuation = false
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
		g.Members = append(g.Members, Member{Name: m[1], Flag: m[3], Line: l.Number})
	}
	return valid
}
