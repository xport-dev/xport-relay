package policy

import (
	"fmt"
	"net/http"
	"strings"
)

// customResponseAction answers the request from the policy itself —
// mock responses, maintenance pages, health probes — without anything
// reaching the client. Request phase only.
func customResponseAction(config map[string]any) (func(*execContext) *verdict, error) {
	status := intConfig(config, "status_code", http.StatusOK)
	if status < 100 || status > 599 {
		return nil, fmt.Errorf("config.status_code must be between 100 and 599")
	}
	contentType := str(config, "content_type")
	if contentType == "" {
		contentType = "text/plain; charset=utf-8"
	}
	headers := map[string]string{"Content-Type": contentType}
	if extra, err := optionalHeaderMap(config, "headers"); err != nil {
		return nil, err
	} else {
		for k, v := range extra {
			headers[k] = v
		}
	}
	body := str(config, "body")
	return func(*execContext) *verdict {
		return &verdict{stop: true, status: status, headers: headers, body: body}
	}, nil
}

// urlRewriteAction rewrites the request path prefix before the request
// is tunneled: every path starting with `from` gets that prefix replaced
// by `to` (so /api/users with from=/api to= becomes /users). Request
// phase only; a trailing-slash from is treated without the slash.
func urlRewriteAction(config map[string]any) (func(*execContext) *verdict, error) {
	from := strings.TrimSuffix(str(config, "from"), "/")
	to := str(config, "to")
	if from == "" || !strings.HasPrefix(from, "/") {
		return nil, fmt.Errorf(`config.from must be a path starting with "/"`)
	}
	if from == to {
		return nil, fmt.Errorf("config.from and config.to must differ")
	}
	return func(ctx *execContext) *verdict {
		if ctx.reqURL == nil {
			return nil
		}
		p := ctx.reqURL.Path
		var next string
		switch {
		case p == from:
			next = to
		case strings.HasPrefix(p, from):
			next = to + p[len(from):]
		default:
			return nil
		}
		if next == "" {
			next = "/"
		}
		if !strings.HasPrefix(next, "/") {
			next = "/" + next
		}
		ctx.reqURL.Path = next
		ctx.reqURL.RawPath = ""
		return nil
	}, nil
}

func intConfig(config map[string]any, key string, def int) int {
	if v, ok := config[key].(float64); ok {
		return int(v)
	}
	return def
}

// optionalHeaderMap reads a header map that may be absent entirely.
func optionalHeaderMap(config map[string]any, key string) (map[string]string, error) {
	if _, ok := config[key]; !ok {
		return nil, nil
	}
	return headerMap(config, key)
}

