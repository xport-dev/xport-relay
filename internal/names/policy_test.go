// Copyright (c) 2026 HostAtlas Technologies LLC, an Akyros Labs subsidiary.
// SPDX-License-Identifier: BUSL-1.1

package names

import (
	"errors"
	"fmt"
	"testing"

	"xport.dev/relay/internal/auth"
)

func testPolicy() *Policy {
	return &Policy{
		Store:         NewMemStore(),
		Blocked:       BlockedSet(nil),
		AnonRandomLen: 20,
		FreeLimit:     2,
		ProLimit:      4,
	}
}

func anonClaims() *auth.Claims {
	return &auth.Claims{Valid: true, Anonymous: true, Plan: "free"}
}

func freeClaims(id int64) *auth.Claims {
	return &auth.Claims{Valid: true, UserID: id, Plan: "free"}
}

func proClaims(id int64, fixed string) *auth.Claims {
	return &auth.Claims{Valid: true, UserID: id, Plan: "pro", Scopes: []string{"vanity"}, FixedName: fixed}
}

func TestLegacyModeUnrestricted(t *testing.T) {
	p := testPolicy()
	for _, claims := range []*auth.Claims{nil, {Valid: true}} { // token-mode claims have no identity
		dec, err := p.Decide(claims, "anything")
		if err != nil {
			t.Fatalf("legacy Decide(%v) err = %v", claims, err)
		}
		if dec.Name != "anything" || dec.RandomLen != 5 {
			t.Errorf("legacy decision = %+v", dec)
		}
	}
}

func TestAnonymousGetsLongRandom(t *testing.T) {
	p := testPolicy()
	dec, err := p.Decide(anonClaims(), "")
	if err != nil {
		t.Fatal(err)
	}
	if dec.Name != "" || dec.RandomLen != 20 {
		t.Errorf("anonymous decision = %+v, want random len 20", dec)
	}
}

func TestAnonymousCustomNameRejected(t *testing.T) {
	p := testPolicy()
	_, err := p.Decide(anonClaims(), "demo")
	if !errors.Is(err, ErrAnonymousCustomName) {
		t.Errorf("err = %v, want ErrAnonymousCustomName", err)
	}
}

func TestFreeUserClaimsName(t *testing.T) {
	p := testPolicy()
	dec, err := p.Decide(freeClaims(1), "my-demo")
	if err != nil {
		t.Fatal(err)
	}
	if dec.Name != "my-demo" {
		t.Errorf("decision = %+v", dec)
	}
	if got := p.Store.CountFor(1); got != 1 {
		t.Errorf("reservations = %d, want 1", got)
	}
}

func TestFreeUserLimitEnforced(t *testing.T) {
	p := testPolicy() // FreeLimit 2
	if _, err := p.Decide(freeClaims(1), "a1"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Decide(freeClaims(1), "a2"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Decide(freeClaims(1), "a3"); !errors.Is(err, ErrLimitReached) {
		t.Errorf("third name err = %v, want ErrLimitReached", err)
	}
	// Re-claiming an existing name does not hit the limit.
	if _, err := p.Decide(freeClaims(1), "a1"); err != nil {
		t.Errorf("reclaim own name err = %v", err)
	}
}

func TestFixedNameDoesNotCountAgainstLimit(t *testing.T) {
	p := testPolicy() // FreeLimit 2
	c := freeClaims(1)
	c.FixedName = "sascha"
	if _, err := p.Decide(c, "sascha"); err != nil {
		t.Fatal(err)
	}
	if got := p.Store.CountFor(1); got != 1 {
		t.Errorf("fixed name counted: reservations = %d, want 1", got)
	}
}

func TestFixedNameAutoAssigned(t *testing.T) {
	p := testPolicy()
	dec, err := p.Decide(proClaims(7, "acme"), "")
	if err != nil {
		t.Fatal(err)
	}
	if dec.Name != "acme" {
		t.Errorf("decision = %+v, want fixed name acme", dec)
	}
	if e, ok := p.Store.Owner("acme"); !ok || e.Kind != KindFixed || e.UserID != 7 {
		t.Errorf("fixed reservation = %+v, %v", e, ok)
	}
}

func TestOwnershipEnforced(t *testing.T) {
	p := testPolicy()
	if _, err := p.Decide(freeClaims(1), "mine"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Decide(freeClaims(2), "mine"); !errors.Is(err, ErrNameOwned) {
		t.Errorf("other user err = %v, want ErrNameOwned", err)
	}
	// Anonymous can never take a reserved name either (owned error wins
	// over the anonymous rule when a name is requested).
	if _, err := p.Decide(anonClaims(), "mine"); !errors.Is(err, ErrAnonymousCustomName) {
		t.Errorf("anonymous err = %v, want ErrAnonymousCustomName", err)
	}
}

func TestBlockedWords(t *testing.T) {
	p := testPolicy()
	for _, name := range []string{"www", "login", "paypal", "billing", "xport"} {
		if _, err := p.Decide(freeClaims(1), name); !errors.Is(err, ErrNameBlocked) {
			t.Errorf("blocked name %q err = %v, want ErrNameBlocked", name, err)
		}
	}
	// Built-in list does not block ordinary names.
	if _, err := p.Decide(freeClaims(1), "mylogin-page"); err != nil {
		t.Errorf("non-exact match must not block: %v", err)
	}
}

func TestExtraBlockedWords(t *testing.T) {
	p := testPolicy()
	p.Blocked = BlockedSet([]string{"sascha-corp"})
	if _, err := p.Decide(freeClaims(1), "sascha-corp"); !errors.Is(err, ErrNameBlocked) {
		t.Errorf("extra blocked err = %v", err)
	}
}

func TestProLimitAndScope(t *testing.T) {
	p := testPolicy() // ProLimit 4
	c := proClaims(9, "acme")
	for i, name := range []string{"n1", "n2", "n3", "n4", "n5"} {
		_, err := p.Decide(c, name)
		if i < 4 && err != nil {
			t.Fatalf("pro name %d err = %v", i, err)
		}
		if i == 4 && !errors.Is(err, ErrLimitReached) {
			t.Errorf("5th pro name err = %v, want ErrLimitReached", err)
		}
	}
}

func TestFreeLimitDisabledRejectsCustomNames(t *testing.T) {
	p := testPolicy()
	p.FreeLimit = -1 // hosted default: custom names are paid-only

	// Free users keep random names but cannot claim custom ones.
	if _, err := p.Decide(freeClaims(7), "demo"); !errors.Is(err, ErrCustomNamesRequirePaid) {
		t.Fatalf("free custom name err = %v, want ErrCustomNamesRequirePaid", err)
	}
	dec, err := p.Decide(freeClaims(7), "")
	if err != nil || dec.RandomLen == 0 {
		t.Fatalf("free random decide = %+v, %v", dec, err)
	}
	// The fixed name never counts against the custom limit.
	if dec, err := p.Decide(&auth.Claims{Valid: true, UserID: 7, Plan: "free", FixedName: "acme"}, ""); err != nil || dec.Name != "acme" {
		t.Fatalf("free fixed name = %+v, %v", dec, err)
	}
	// Paid tiers are unaffected by the disabled free limit.
	if _, err := p.Decide(proClaims(8, ""), "demo"); err != nil {
		t.Fatalf("pro custom name err = %v", err)
	}
	// Enterprise counts as paid too.
	if _, err := p.Decide(&auth.Claims{Valid: true, UserID: 9, Plan: "enterprise"}, "corp"); err != nil {
		t.Fatalf("enterprise custom name err = %v", err)
	}
}

func TestEnterpriseHasVanity(t *testing.T) {
	if !HasVanity(&auth.Claims{Valid: true, UserID: 9, Plan: "enterprise"}) {
		t.Error("enterprise must count as vanity (paid) tier")
	}
}

func TestEnterpriseUnlimitedNames(t *testing.T) {
	p := testPolicy() // ProLimit 4
	ent := &auth.Claims{Valid: true, UserID: 9, Plan: "enterprise"}
	for i := 0; i < 7; i++ { // beyond the pro limit of 4
		if _, err := p.Decide(ent, fmt.Sprintf("ent%d", i)); err != nil {
			t.Fatalf("enterprise name %d err = %v, want unlimited", i, err)
		}
	}
}

// Session recovery re-proposes the previously assigned random name, so
// random-shape names must be reclaimable without paid/custom rights.

func TestAnonRandomShapeReclaim(t *testing.T) {
	p := testPolicy()
	// The name from a real anonymous share: 20 chars, alphabet-only.
	const old = "zsxvrrjbyeaw5xay9rh4"
	dec, err := p.Decide(anonClaims(), old)
	if err != nil {
		t.Fatalf("anon reclaim err = %v", err)
	}
	if dec.Name != old {
		t.Errorf("decision = %+v, want reclaim of %q", dec, old)
	}
}

func TestAnonRandomShapeMustMatchExactly(t *testing.T) {
	p := testPolicy()
	for _, name := range []string{
		"zsxvrrjbyeaw5xay9rh",   // 19 chars
		"zsxvrrjbyeaw5xay9rh44", // 21 chars
		"zsxvrrjbyeaw5xay9rh-",  // hyphen: valid name, not random shape
		"zsxvrrjbyeaw5xay9ri4",  // 'i' not in the random alphabet
		"Zsxvrrjbyeaw5xay9rh4",  // uppercase
	} {
		if _, err := p.Decide(anonClaims(), name); !errors.Is(err, ErrAnonymousCustomName) {
			t.Errorf("Decide(anon, %q) err = %v, want ErrAnonymousCustomName", name, err)
		}
	}
}

func TestAnonReclaimHonorsBlocklist(t *testing.T) {
	p := testPolicy()
	p.Blocked = BlockedSet([]string{"zzzzzzzzzzzzzzzzzzzz"})
	_, err := p.Decide(anonClaims(), "zzzzzzzzzzzzzzzzzzzz")
	if !errors.Is(err, ErrNameBlocked) {
		t.Errorf("err = %v, want ErrNameBlocked", err)
	}
}

func TestFreeUserRandomReclaimBypassesPaidGate(t *testing.T) {
	p := testPolicy()
	p.FreeLimit = -1 // hosted default: custom names paid-only

	const old = "abc12" // 5-char random assignment from an earlier session
	dec, err := p.Decide(freeClaims(7), old)
	if err != nil {
		t.Fatalf("free reclaim err = %v", err)
	}
	if dec.Name != old {
		t.Errorf("decision = %+v, want %q", dec, old)
	}
	// A reclaim is not a custom name: nothing reserved, nothing counted.
	if got := p.Store.CountFor(7); got != 0 {
		t.Errorf("reservations = %d, want 0", got)
	}
	// Custom names stay paid-only.
	if _, err := p.Decide(freeClaims(7), "demo"); !errors.Is(err, ErrCustomNamesRequirePaid) {
		t.Fatalf("free custom name err = %v, want ErrCustomNamesRequirePaid", err)
	}
}

func TestFreeUserReclaimForeignNameRejected(t *testing.T) {
	p := testPolicy()
	p.FreeLimit = -1
	if err := p.Store.Reserve(Entry{Name: "abc12", UserID: 99, Kind: KindCustom}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Decide(freeClaims(7), "abc12"); !errors.Is(err, ErrNameOwned) {
		t.Errorf("err = %v, want ErrNameOwned", err)
	}
}
