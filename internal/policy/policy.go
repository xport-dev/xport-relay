// Package policy implements ngrok-style traffic policies: a small set
// of CEL-guarded rules with actions, enforced by the relay's public
// data plane. The CLI parses YAML and sends the policy as JSON in the
// register message; the relay compiles it per session and evaluates it
// per request (and per response for response-phase rules). Self-hosters
// get the same engine — the policy file is the single source of truth.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Abuse caps: a policy must stay small enough to evaluate per request
// and to audit by reading the register message.
const (
	// MaxBytes caps the wire representation of one policy.
	MaxBytes = 24 << 10
	// MaxRules caps rules per phase.
	MaxRules = 16
	// MaxExpressions caps CEL expressions per rule (ANDed).
	MaxExpressions = 8
	// MaxActions caps actions per rule.
	MaxActions = 8
	// MaxHeaders caps header mutations per rule.
	MaxHeaders = 16
	// maxCELCost bounds the evaluation cost of one expression.
	maxCELCost = 10000
)

// ErrTooLarge is returned when the wire representation exceeds MaxBytes.
var ErrTooLarge = errors.New("policy exceeds the size limit")

// wirePolicy mirrors the JSON the CLI sends in the register message
// (and the YAML the user writes — same shape).
type wirePolicy struct {
	OnHTTPRequest  []wireRule `json:"on_http_request"`
	OnHTTPResponse []wireRule `json:"on_http_response"`
}

type wireRule struct {
	Name        string       `json:"name"`
	Expressions []string     `json:"expressions"`
	Actions     []wireAction `json:"actions"`
}

type wireAction struct {
	Type   string         `json:"type"`
	Config map[string]any `json:"config"`
}

// Policy is a compiled, ready-to-run traffic policy.
type Policy struct {
	Request  []Rule
	Response []Rule
}

// Parse compiles a wire (JSON) policy. It fails closed: any unknown
// action type, malformed expression, or oversized rule rejects the
// whole policy, and the relay rejects the register with the reason.
func Parse(data []byte) (*Policy, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("%w (%d > %d bytes)", ErrTooLarge, len(data), MaxBytes)
	}
	var wire wirePolicy
	if err := json.Unmarshal(data, &wire); err != nil {
		return nil, fmt.Errorf("decoding policy: %w", err)
	}
	if len(wire.OnHTTPRequest) == 0 && len(wire.OnHTTPResponse) == 0 {
		return nil, nil
	}

	req, err := compileRules(phaseRequest, wire.OnHTTPRequest)
	if err != nil {
		return nil, err
	}
	res, err := compileRules(phaseResponse, wire.OnHTTPResponse)
	if err != nil {
		return nil, err
	}

	return &Policy{Request: req, Response: res}, nil
}
