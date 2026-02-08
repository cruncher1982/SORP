package policy

type Decision struct {
	Allow  bool
	Reason string
}

type Evaluator interface {
	Eval(sender, recipient, intent, cap, risk string) Decision
}

// Default allowlist policy example
type Allowlist struct {
	AllowedCaps map[string]bool
}

func (a Allowlist) Eval(sender, recipient, intent, cap, risk string) Decision {
	if a.AllowedCaps[cap] {
		return Decision{Allow: true, Reason: "cap allowed"}
	}
	return Decision{Allow: false, Reason: "cap denied"}
}
