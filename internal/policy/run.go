package policy

import (
	"io"
	"net/http"
	"strings"
)

// RunRequest evaluates the on_http_request rules. It reports true when
// an action wrote a final response (deny, redirect, rate limit, basic
// auth challenge) — the caller must not forward the request.
func (p *Policy) RunRequest(w http.ResponseWriter, r *http.Request, logf func(string, ...any)) bool {
	if p == nil || len(p.Request) == 0 {
		return false
	}
	vars := requestVars(r)
	ctx := &execContext{
		vars:       vars,
		clientIP:   ClientIP(r),
		reqHeader:  r.Header,
		respHeader: w.Header(),
		reqURL:     r.URL,
		logf:       logf,
	}
	for i := range p.Request {
		rule := &p.Request[i]
		if !rule.matches(vars) {
			continue
		}
		for _, act := range rule.actions {
			if v := act.run(ctx); v != nil && v.stop {
				writeVerdict(w, v)
				return true
			}
		}
	}
	return false
}

// RunResponse evaluates the on_http_response rules and mutates the
// upstream response in place (headers always; status/body for deny).
// Runs before the response is written to the client.
func (p *Policy) RunResponse(resp *http.Response, r *http.Request, logf func(string, ...any)) {
	if p == nil || len(p.Response) == 0 {
		return
	}
	vars := requestVars(r)
	vars["res"] = map[string]any{
		"StatusCode": resp.StatusCode,
		"Headers":    celHeaders(resp.Header),
	}
	ctx := &execContext{
		vars:       vars,
		clientIP:   ClientIP(r),
		reqHeader:  r.Header,
		respHeader: resp.Header,
		logf:       logf,
	}
	for i := range p.Response {
		rule := &p.Response[i]
		if !rule.matches(vars) {
			continue
		}
		for _, act := range rule.actions {
			if v := act.run(ctx); v != nil && v.stop {
				resp.StatusCode = v.status
				resp.Header = http.Header{}
				for k, val := range v.headers {
					resp.Header.Set(k, val)
				}
				resp.Body = io.NopCloser(strings.NewReader(v.body))
				return
			}
		}
	}
}

func writeVerdict(w http.ResponseWriter, v *verdict) {
	for k, val := range v.headers {
		w.Header().Set(k, val)
	}
	w.WriteHeader(v.status)
	_, _ = io.WriteString(w, v.body)
}

// requestVars builds the CEL activation for a request.
func requestVars(r *http.Request) map[string]any {
	return map[string]any{
		"req": map[string]any{
			"Method": r.Method,
			"URL": map[string]any{
				"Path":     r.URL.Path,
				"RawPath":  r.URL.RawPath,
				"RawQuery": r.URL.RawQuery,
			},
			"Host":    r.Host,
			"Proto":   r.Proto,
			"Headers": celHeaders(r.Header),
		},
		"conn": map[string]any{
			"ClientIP": ClientIP(r),
		},
	}
}

// celHeaders exposes headers as canonical-name → list-of-values, so
// `'x-forwarded-for' in req.Headers` and `req.Headers['X-Key'][0]`
// both work.
func celHeaders(h http.Header) map[string]any {
	out := make(map[string]any, len(h))
	for k, vals := range h {
		out[http.CanonicalHeaderKey(k)] = vals
	}
	return out
}
