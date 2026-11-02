package policy

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
)

// execContext carries everything an action needs at request time.
// respHeader is the writer's header map on the request phase and the
// upstream response's header map on the response phase.
type execContext struct {
	vars       map[string]any // CEL activation
	clientIP   string
	reqHeader  http.Header
	respHeader http.Header
	reqURL     *url.URL // request phase only (url_rewrite)
	logf       func(string, ...any)
}

func addHeadersAction(config map[string]any) (func(*execContext) *verdict, error) {
	headers, err := headerMap(config, "headers")
	if err != nil {
		return nil, err
	}
	if len(headers) == 0 {
		return nil, fmt.Errorf("config.headers is empty")
	}
	return func(ctx *execContext) *verdict {
		for k, v := range headers {
			ctx.respHeader.Set(k, v)
		}
		return nil
	}, nil
}

func removeHeadersAction(config map[string]any) (func(*execContext) *verdict, error) {
	names := strSlice(config, "headers")
	if len(names) == 0 {
		return nil, fmt.Errorf("config.headers must list header names")
	}
	if len(names) > MaxHeaders {
		return nil, fmt.Errorf("at most %d headers per action", MaxHeaders)
	}
	return func(ctx *execContext) *verdict {
		for _, k := range names {
			ctx.respHeader.Del(k)
		}
		return nil
	}, nil
}

func logAction(config map[string]any) func(*execContext) *verdict {
	message := str(config, "message")
	return func(ctx *execContext) *verdict {
		if ctx.logf != nil {
			ctx.logf("policy match", "client_ip", ctx.clientIP, "message", message)
		}
		return nil
	}
}

func base64Of(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

// httpCanonicalHeaderKey normalizes a header name for config maps.
func httpCanonicalHeaderKey(k string) string {
	return http.CanonicalHeaderKey(k)
}
