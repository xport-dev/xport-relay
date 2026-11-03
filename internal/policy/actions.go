package policy

import (
	"fmt"
	"strings"
)

// Known action types, both phases where sensible. Request-phase actions
// decide whether the request reaches the client; response-phase actions
// mutate the response before it leaves the relay.
const (
	ActionDeny          = "deny"
	ActionIPRestrict    = "ip_restrictions"
	ActionRateLimit     = "rate_limit"
	ActionBasicAuth     = "basic_auth"
	ActionRedirect      = "redirect"
	ActionAddHeaders    = "add_headers"
	ActionRemoveHeaders = "remove_headers"
	ActionLog           = "log"
	ActionCustomResp    = "custom_response"
	ActionURLRewrite    = "url_rewrite"
)

// action is one compiled action bound to its implementation.
type action struct {
	typ string
	run func(*execContext) *verdict
}

// verdict is what an action decides. A nil verdict means "continue".
type verdict struct {
	stop    bool
	status  int
	headers map[string]string
	body    string
}

// execContext is defined in actions_headers.go.

func compileAction(p phase, rule string, wa wireAction) (*action, error) {
	allowed := map[phase][]string{
		phaseRequest:  {ActionDeny, ActionIPRestrict, ActionRateLimit, ActionBasicAuth, ActionRedirect, ActionAddHeaders, ActionRemoveHeaders, ActionLog, ActionCustomResp, ActionURLRewrite},
		phaseResponse: {ActionAddHeaders, ActionRemoveHeaders, ActionLog, ActionDeny},
	}
	ok := false
	for _, t := range allowed[p] {
		if wa.Type == t {
			ok = true
			break
		}
	}
	if !ok {
		return nil, fmt.Errorf("rule %q: action %q not allowed in this phase", rule, wa.Type)
	}

	a := &action{typ: wa.Type}
	var err error
	switch wa.Type {
	case ActionDeny:
		a.run = denyAction(wa.Config)
	case ActionIPRestrict:
		a.run, err = ipRestrictionAction(wa.Config)
	case ActionRateLimit:
		a.run, err = rateLimitAction(wa.Config)
	case ActionBasicAuth:
		a.run, err = basicAuthAction(wa.Config)
	case ActionRedirect:
		a.run, err = redirectAction(wa.Config)
	case ActionAddHeaders:
		a.run, err = addHeadersAction(wa.Config)
	case ActionRemoveHeaders:
		a.run, err = removeHeadersAction(wa.Config)
	case ActionLog:
		a.run = logAction(wa.Config)
	case ActionCustomResp:
		a.run, err = customResponseAction(wa.Config)
	case ActionURLRewrite:
		a.run, err = urlRewriteAction(wa.Config)
	}
	if err != nil {
		return nil, fmt.Errorf("rule %q action %q: %w", rule, wa.Type, err)
	}
	return a, nil
}

func str(config map[string]any, key string) string {
	if v, ok := config[key].(string); ok {
		return v
	}
	return ""
}

func strSlice(config map[string]any, key string) []string {
	raw, ok := config[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func headerMap(config map[string]any, key string) (map[string]string, error) {
	raw, ok := config[key].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("config.%s must be a map of header names to values", key)
	}
	if len(raw) > MaxHeaders {
		return nil, fmt.Errorf("at most %d headers per action", MaxHeaders)
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("header %q value must be a string", k)
		}
		if strings.ContainsAny(k, "\r\n:") {
			return nil, fmt.Errorf("invalid header name %q", k)
		}
		out[httpCanonicalHeaderKey(k)] = s
	}
	return out, nil
}
