package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSanitizeBranding(t *testing.T) {
	tests := []struct {
		name string
		in   *Branding
		want *Branding
	}{
		{"nil stays nil", nil, nil},
		{"valid hex accent", &Branding{Name: "Acme", Accent: "#2563eb"}, &Branding{Name: "Acme", Accent: "#2563eb"}},
		{"valid oklch accent", &Branding{Accent: "oklch(0.6 0.13 230)"}, &Branding{Accent: "oklch(0.6 0.13 230)"}},
		{"name trimmed and capped", &Branding{Name: "  " + strings.Repeat("a", 60) + "  "}, &Branding{Name: strings.Repeat("a", 40)}},
		{"control chars stripped", &Branding{Name: "ac\nme<script>"}, &Branding{Name: "acme<script>"}},
		{"http logo rejected", &Branding{LogoURL: "http://evil.example/x.png"}, nil},
		{"https logo kept", &Branding{LogoURL: "https://app.xport.dev/storage/branding/1/logo.png"}, &Branding{LogoURL: "https://app.xport.dev/storage/branding/1/logo.png"}},
		{"logo with quote rejected", &Branding{LogoURL: `https://x.example/a.png"onerror="1`}, nil},
		{"css injection accent rejected", &Branding{Accent: "red;}</style>"}, nil},
		{"bare word accent rejected", &Branding{Accent: "blue"}, nil},
		{"empty after sanitize becomes nil", &Branding{Name: "   "}, nil},
		{"partial keeps valid fields", &Branding{Name: "Acme", LogoURL: "notaurl", Accent: "#fff000"}, &Branding{Name: "Acme", Accent: "#fff000"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SanitizeBranding(tt.in)
			if tt.want == nil {
				if got != nil {
					t.Fatalf("want nil, got %+v", got)
				}
				return
			}
			if got == nil || *got != *tt.want {
				t.Fatalf("want %+v, got %+v", tt.want, got)
			}
		})
	}
}

// brandingIntrospectServer returns a fixed introspection body with the
// given branding object raw-marshalled into it.
func brandingIntrospectServer(t *testing.T, branding map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := map[string]any{
			"active": true, "user_id": 7, "plan": "pro",
			"scopes": []string{"vanity"}, "fixed_name": "sascha",
		}
		for k, v := range branding {
			body[k] = v
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// bearerRequest builds an authenticated in-memory request for direct
// Validate calls.
func bearerRequest(t *testing.T, token string) *http.Request {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://relay.example/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

func TestOAuthBrandingFlowsIntoClaims(t *testing.T) {
	srv := brandingIntrospectServer(t, map[string]any{
		"branding": map[string]any{
			"name":     "Acme Corp",
			"logo_url": "https://app.xport.dev/storage/branding/7/logo.png",
			"accent":   "#16a34a",
		},
	})
	v := NewOAuthValidator(srv.URL, time.Minute)
	claims, err := v.Validate(bearerRequest(t, "tok"))
	if err != nil {
		t.Fatal(err)
	}
	want := &Branding{Name: "Acme Corp", LogoURL: "https://app.xport.dev/storage/branding/7/logo.png", Accent: "#16a34a"}
	if claims.Branding == nil || *claims.Branding != *want {
		t.Fatalf("want %+v, got %+v", want, claims.Branding)
	}
}

func TestOAuthBrandingSanitizedFromClaims(t *testing.T) {
	srv := brandingIntrospectServer(t, map[string]any{
		"branding": map[string]any{
			"name":     "Bad\nActor",
			"logo_url": "javascript:alert(1)",
			"accent":   "url(evil)",
		},
	})
	v := NewOAuthValidator(srv.URL, time.Minute)
	claims, err := v.Validate(bearerRequest(t, "tok"))
	if err != nil {
		t.Fatal(err)
	}
	if claims.Branding == nil {
		t.Fatal("name survived, branding must not be nil")
	}
	if claims.Branding.Name != "BadActor" {
		t.Fatalf("control chars must be stripped, got %q", claims.Branding.Name)
	}
	if claims.Branding.LogoURL != "" || claims.Branding.Accent != "" {
		t.Fatalf("invalid fields must be dropped, got %+v", claims.Branding)
	}
}

func TestOAuthNoBrandingKeyLeavesClaimsNil(t *testing.T) {
	srv := brandingIntrospectServer(t, map[string]any{})
	v := NewOAuthValidator(srv.URL, time.Minute)
	claims, err := v.Validate(bearerRequest(t, "tok"))
	if err != nil {
		t.Fatal(err)
	}
	if claims.Branding != nil {
		t.Fatalf("want nil branding, got %+v", claims.Branding)
	}
}
