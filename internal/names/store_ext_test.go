package names

import (
	"path/filepath"
	"testing"
)

func TestListForReturnsSortedUserEntries(t *testing.T) {
	s := NewMemStore()
	mustReserve(t, s, Entry{Name: "zeta", UserID: 1, Kind: KindCustom})
	mustReserve(t, s, Entry{Name: "alpha", UserID: 1, Kind: KindFixed})
	mustReserve(t, s, Entry{Name: "other", UserID: 2, Kind: KindCustom})

	got := s.ListFor(1)
	if len(got) != 2 || got[0].Name != "alpha" || got[1].Name != "zeta" {
		t.Fatalf("ListFor(1) = %+v", got)
	}
	if got[0].Kind != KindFixed || got[1].Kind != KindCustom {
		t.Fatalf("kinds = %+v", got)
	}
	if n := len(s.ListFor(99)); n != 0 {
		t.Fatalf("ListFor(99) = %d entries", n)
	}
}

func TestReleaseOwnedName(t *testing.T) {
	s := NewMemStore()
	mustReserve(t, s, Entry{Name: "mine", UserID: 1, Kind: KindCustom})

	e, ok, err := s.Release("mine", 1)
	if err != nil || !ok {
		t.Fatalf("Release: ok=%v err=%v", ok, err)
	}
	if e.Name != "mine" {
		t.Fatalf("entry = %+v", e)
	}
	if _, found := s.Owner("mine"); found {
		t.Fatal("released name must be gone")
	}
	if _, ok, _ := s.Release("mine", 1); ok {
		t.Fatal("double release must report false")
	}
}

func TestReleaseForeignNameIsRejected(t *testing.T) {
	s := NewMemStore()
	mustReserve(t, s, Entry{Name: "foreign", UserID: 2, Kind: KindCustom})

	if _, ok, _ := s.Release("foreign", 1); ok {
		t.Fatal("releasing another user's name must fail")
	}
	if _, found := s.Owner("foreign"); !found {
		t.Fatal("foreign name must survive")
	}
}

func TestFileStoreReleasePersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "names.json")
	s, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	mustReserve(t, s, Entry{Name: "keep", UserID: 1, Kind: KindCustom})
	mustReserve(t, s, Entry{Name: "drop", UserID: 1, Kind: KindCustom})

	if _, ok, err := s.Release("drop", 1); err != nil || !ok {
		t.Fatalf("Release: ok=%v err=%v", ok, err)
	}

	reopened, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := reopened.ListFor(1)
	if len(got) != 1 || got[0].Name != "keep" {
		t.Fatalf("persisted entries = %+v", got)
	}
}

func mustReserve(t *testing.T, s Store, e Entry) {
	t.Helper()
	if err := s.Reserve(e); err != nil {
		t.Fatal(err)
	}
}
