package control

import (
	"strings"
	"testing"
)

func TestSanitizeLabel(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"report.pdf", "report.pdf"},
		{"  spaced out  ", "spaced out"},
		{"a<b>c</b>d", "abc/bd"},
		{"line\nbreak\ttab", "line break tab"},
		{"", ""},
		{"   ", ""},
		{"控制", "控制"}, // printable non-ASCII stays
		{strings.Repeat("x", 200), strings.Repeat("x", 80)},
		{strings.Repeat("x", 78) + " tail", strings.Repeat("x", 78) + " t"},
	}
	for _, tc := range cases {
		if got := sanitizeLabel(tc.in); got != tc.want {
			t.Errorf("sanitizeLabel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
