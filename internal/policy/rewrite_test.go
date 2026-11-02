package policy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCustomResponseAction(t *testing.T) {
	wire := []byte(`{"on_http_request":[
	  {"name":"teapot","expressions":["req.URL.Path == '/tea'"],
	   "actions":[{"type":"custom_response","config":{"status_code":418,"content_type":"text/plain","body":"short and stout"}}]},
	  {"name":"mock","expressions":["req.URL.Path.startsWith('/api/mock')"],
	   "actions":[{"type":"custom_response","config":{"status_code":200,"content_type":"application/json","body":"{\"ok\":true}","headers":{"X-Mock":"1"}}}]}
	]}`)
	p, err := Parse(wire)
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://demo.xport.sh/tea", nil)
	if !p.RunRequest(rec, req, nil) {
		t.Fatal("custom_response must end the request")
	}
	if rec.Code != http.StatusTeapot || rec.Body.String() != "short and stout" {
		t.Errorf("response = %d %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/plain" {
		t.Errorf("Content-Type = %q", ct)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "https://demo.xport.sh/api/mock/x", nil)
	if !p.RunRequest(rec, req, nil) {
		t.Fatal("mock must end the request")
	}
	if rec.Code != 200 || rec.Body.String() != `{"ok":true}` || rec.Header().Get("X-Mock") != "1" {
		t.Errorf("mock response = %d %q", rec.Code, rec.Body.String())
	}
}

func TestCustomResponseRejectsBadStatus(t *testing.T) {
	wire := []byte(`{"on_http_request":[{"actions":[{"type":"custom_response","config":{"status_code":99}}]}]}`)
	if _, err := Parse(wire); err == nil || !strings.Contains(err.Error(), "status_code") {
		t.Errorf("err = %v, want status_code rejection", err)
	}
}

func TestURLRewriteAction(t *testing.T) {
	wire := []byte(`{"on_http_request":[
	  {"name":"strip-api","expressions":["req.URL.Path.startsWith('/api')"],
	   "actions":[{"type":"url_rewrite","config":{"from":"/api","to":""}}]}
	]}`)
	p, err := Parse(wire)
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]string{
		"/api/users": "/users",
		"/api":       "/",
		"/api/":      "/",
		"/other":     "/other",
	}
	for in, want := range cases {
		req := httptest.NewRequest(http.MethodGet, "https://demo.xport.sh"+in, nil)
		rec := httptest.NewRecorder()
		if p.RunRequest(rec, req, nil) {
			t.Fatalf("%s: url_rewrite must never end the request", in)
		}
		if req.URL.Path != want {
			t.Errorf("rewrite %s = %s, want %s", in, req.URL.Path, want)
		}
	}
}

func TestURLRewriteConfigValidation(t *testing.T) {
	for name, config := range map[string]string{
		"missing from": `{"from":"","to":"/x"}`,
		"not a path":   `{"from":"api","to":"/x"}`,
		"same":         `{"from":"/api","to":"/api"}`,
	} {
		t.Run(name, func(t *testing.T) {
			wire := []byte(`{"on_http_request":[{"actions":[{"type":"url_rewrite","config":` + config + `}]}]}`)
			if _, err := Parse(wire); err == nil {
				t.Errorf("config %s: want rejection", config)
			}
		})
	}
}
