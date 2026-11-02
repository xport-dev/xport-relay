package policy

import (
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"strings"
)

func denyAction(config map[string]any) func(*execContext) *verdict {
	status := int(num(config, "status_code", http.StatusForbidden))
	body := str(config, "body")
	if body == "" {
		body = http.StatusText(status)
	}
	return func(*execContext) *verdict {
		return &verdict{stop: true, status: status, body: body}
	}
}

func ipRestrictionAction(config map[string]any) (func(*execContext) *verdict, error) {
	allow, err := cidrList(config, "allow")
	if err != nil {
		return nil, err
	}
	deny, err := cidrList(config, "deny")
	if err != nil {
		return nil, err
	}
	if len(allow) == 0 && len(deny) == 0 {
		return nil, fmt.Errorf("config needs allow or deny CIDRs")
	}
	return func(ctx *execContext) *verdict {
		ip := net.ParseIP(ctx.clientIP)
		if ip == nil {
			return &verdict{stop: true, status: http.StatusForbidden, body: "forbidden"}
		}
		for _, n := range deny {
			if n.Contains(ip) {
				return &verdict{stop: true, status: http.StatusForbidden, body: "forbidden"}
			}
		}
		if len(allow) > 0 {
			for _, n := range allow {
				if n.Contains(ip) {
					return nil
				}
			}
			return &verdict{stop: true, status: http.StatusForbidden, body: "forbidden"}
		}
		return nil
	}, nil
}

func cidrList(config map[string]any, key string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, c := range strSlice(config, key) {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			// Accept bare IPs as a single-host network.
			if ip := net.ParseIP(c); ip != nil {
				bits := 128
				if ip.To4() != nil {
					bits = 32
				}
				n = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
			} else {
				return nil, fmt.Errorf("config.%s: invalid CIDR %q", key, c)
			}
		}
		out = append(out, n)
	}
	return out, nil
}

func basicAuthAction(config map[string]any) (func(*execContext) *verdict, error) {
	user := str(config, "username")
	pass := str(config, "password")
	if user == "" || pass == "" {
		return nil, fmt.Errorf("config needs username and password")
	}
	realm := str(config, "realm")
	if realm == "" {
		realm = "xport"
	}
	want := "Basic " + base64Of(user+":"+pass)
	return func(ctx *execContext) *verdict {
		got := ctx.reqHeader.Get("Authorization")
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
			return nil
		}
		return &verdict{
			stop:    true,
			status:  http.StatusUnauthorized,
			headers: map[string]string{"WWW-Authenticate": `Basic realm="` + realm + `"`},
			body:    "authentication required",
		}
	}, nil
}

func redirectAction(config map[string]any) (func(*execContext) *verdict, error) {
	target := str(config, "url")
	if !strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "http") {
		return nil, fmt.Errorf("config.url must be an absolute URL or a path")
	}
	status := int(num(config, "status_code", http.StatusFound))
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return nil, fmt.Errorf("config.status_code must be a redirect (301, 302, 303, 307, 308)")
	}
	return func(*execContext) *verdict {
		return &verdict{stop: true, status: status, headers: map[string]string{"Location": target}}
	}, nil
}

func num(config map[string]any, key string, def float64) float64 {
	if v, ok := config[key].(float64); ok {
		return v
	}
	return def
}
