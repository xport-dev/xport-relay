package policy

import (
	"fmt"

	"cel.dev/cel-go/cel"
)

type phase int

const (
	phaseRequest phase = iota
	phaseResponse
)

// Rule is one compiled if-then: all expressions must hold (AND) for
// the actions to run, in order.
type Rule struct {
	Name    string
	exprs   []cel.Program
	actions []*action
}

// newEnv builds the CEL environment for a phase. Variables mirror
// ngrok's: req (method, URL, headers, host), conn (client IP), and res
// (status, headers) on the response phase. Bodies are deliberately not
// exposed — policies decide on metadata, never on content.
func newEnv(p phase) (*cel.Env, error) {
	opts := []cel.EnvOption{
		cel.Variable("req", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("conn", cel.MapType(cel.StringType, cel.DynType)),
	}
	if p == phaseResponse {
		opts = append(opts, cel.Variable("res", cel.MapType(cel.StringType, cel.DynType)))
	}
	return cel.NewEnv(opts...)
}

func compileRules(p phase, wire []wireRule) ([]Rule, error) {
	if len(wire) > MaxRules {
		return nil, fmt.Errorf("phase has %d rules, at most %d allowed", len(wire), MaxRules)
	}
	env, err := newEnv(p)
	if err != nil {
		return nil, err
	}

	rules := make([]Rule, 0, len(wire))
	for _, wr := range wire {
		if len(wr.Expressions) > MaxExpressions {
			return nil, fmt.Errorf("rule %q has %d expressions, at most %d", wr.Name, len(wr.Expressions), MaxExpressions)
		}
		if len(wr.Actions) == 0 || len(wr.Actions) > MaxActions {
			return nil, fmt.Errorf("rule %q needs between 1 and %d actions", wr.Name, MaxActions)
		}
		rule := Rule{Name: wr.Name}
		for _, expr := range wr.Expressions {
			ast, iss := env.Compile(expr)
			if iss.Err() != nil {
				return nil, fmt.Errorf("rule %q expression %q: %w", wr.Name, expr, iss.Err())
			}
			if ast.OutputType() != cel.BoolType {
				return nil, fmt.Errorf("rule %q expression %q must return bool", wr.Name, expr)
			}
			prg, err := env.Program(ast, cel.CostLimit(maxCELCost))
			if err != nil {
				return nil, fmt.Errorf("rule %q: %w", wr.Name, err)
			}
			rule.exprs = append(rule.exprs, prg)
		}
		for _, wa := range wr.Actions {
			act, err := compileAction(p, wr.Name, wa)
			if err != nil {
				return nil, err
			}
			rule.actions = append(rule.actions, act)
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// matches reports whether all expressions of the rule hold.
func (r *Rule) matches(vars map[string]any) bool {
	for _, expr := range r.exprs {
		out, _, err := expr.Eval(vars)
		if err != nil {
			return false
		}
		holds, ok := out.Value().(bool)
		if err != nil || !ok || !holds {
			return false
		}
	}
	return true
}
