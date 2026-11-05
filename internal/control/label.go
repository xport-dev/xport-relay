package control

import "strings"

// maxLabelLen caps the dashboard title a client may attach to a
// session: long enough for file names, short enough for one table cell.
const maxLabelLen = 80

// sanitizeLabel makes a client-supplied share label safe to store and
// render: control characters and angle brackets are dropped (it is
// echoed into HTML pages), newlines and tabs become spaces, surrounding
// space is trimmed, and the result is capped. Returns "" for labels
// with no printable content.
func sanitizeLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n', r == '\r', r == '\t':
			return ' '
		case r < 0x20, r == 0x7f, r == '<', r == '>':
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxLabelLen {
		s = s[:maxLabelLen]
		s = strings.TrimRight(s, " ")
	}
	return s
}
