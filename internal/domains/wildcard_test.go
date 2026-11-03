package domains

import "testing"

func TestMapWildcardMatching(t *testing.T) {
	m := Map{
		"share.acme.com":         1,
		"*.acme.com":             2,
		"*.internal.example.org": 3,
	}

	cases := []struct {
		domain string
		want   int64
		ok     bool
	}{
		{"share.acme.com", 1, true},         // exact beats wildcard
		{"demo.acme.com", 2, true},          // single-level wildcard
		{"foo.bar.acme.com", 2, true},       // multi-level wildcard
		{"a.b.c.acme.com", 2, true},         // deep multi-level
		{"x.internal.example.org", 3, true}, // other wildcard
		{"deep.x.internal.example.org", 3, true},
		{"other.com", 0, false},
		{"acme.com", 0, false}, // the wildcard does not cover the apex
		{"fooacme.com", 0, false},
	}
	for _, tc := range cases {
		got, ok := m.Owner(tc.domain)
		if got != tc.want || ok != tc.ok {
			t.Errorf("Owner(%q) = %d, %v — want %d, %v", tc.domain, got, ok, tc.want, tc.ok)
		}
	}
}

func TestMapNormalization(t *testing.T) {
	m := Map{"*.acme.com": 7}
	if id, ok := m.Owner("Demo.ACME.com."); !ok || id != 7 {
		t.Errorf("Owner with case/trailing dot = %d, %v", id, ok)
	}
}
