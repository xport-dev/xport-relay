package control

import "testing"

func TestSanitizeKind(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"folder", "folder"},
		{"Folder", "folder"},
		{"file-request_2", "file-request2"},
		{"<script>alert(1)</script>", "scriptalert1scri"}, // capped at 16 chars
		{"a very long kind over sixteen", "averylongkindove"},
		{"---", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := sanitizeKind(c.in); got != c.want {
			t.Errorf("sanitizeKind(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestRegisterSanitizesKind(t *testing.T) {
	srv, reg := newTestServer(t)
	conn := dial(t, srv)

	writeMsg(t, conn, registerMsg{Type: msgRegister, Target: "http://localhost:3000", Kind: "<Folder>"})
	got := readMsg[registeredMsg](t, conn)
	sess, ok := reg.Lookup(got.Name)
	if !ok {
		t.Fatal("session not in registry")
	}
	if sess.Kind != "folder" {
		t.Errorf("stamped kind = %q, want folder", sess.Kind)
	}
}
