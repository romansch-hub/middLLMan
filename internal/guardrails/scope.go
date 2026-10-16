package guardrails

import "sort"

// Scope identifies what a policy applies to. Type is one of "global",
// "upstream", "team", "key". ID is nil for global policies.
type Scope struct {
	Type string
	ID   *int64
}

// Policy is a named, scoped bundle of guardrail rules.
type Policy struct {
	ID       int64
	Name     string
	Scope    Scope
	Enabled  bool
	Priority int
	Rules    []Rule
}

// RequestScope identifies the dimensions of a proxied request that policies
// can target. TeamID is 0 when the virtual key is not owned by a team.
type RequestScope struct {
	KeyID      int64
	TeamID     int64
	UpstreamID int64
}

// scopeRank orders scopes by precedence: the most specific scope wins.
var scopeRank = map[string]int{
	"key":      0,
	"team":     1,
	"upstream": 2,
	"global":   3,
}

// appliesTo reports whether a policy in this scope is in effect for the
// request.
func (s Scope) appliesTo(req RequestScope) bool {
	switch s.Type {
	case "global":
		return true
	case "key":
		return s.ID != nil && *s.ID == req.KeyID
	case "team":
		return req.TeamID != 0 && s.ID != nil && *s.ID == req.TeamID
	case "upstream":
		return s.ID != nil && *s.ID == req.UpstreamID
	default:
		return false
	}
}

// ruleIdentity deduplicates rules across the policy chain: built-in
// detectors by type+kind, custom rules by type+pattern.
func ruleIdentity(r Rule) string {
	key := r.Kind
	if key == "" {
		key = r.Pattern
	}
	return r.Type + "\x00" + key
}

type policyRule struct {
	rank     int
	priority int
	policyID int64
	ruleID   int64
	rule     Rule
}

// ResolveRules flattens the enabled policies that apply to req into a single
// effective rule set.
//
// Precedence: policy scope (key > team > upstream > global), then higher
// policy priority. Rules are deduplicated by identity (type+kind for
// built-in detectors, type+pattern for custom rules). The effective action
// of a deduplicated rule is the MOST SEVERE action across all its occurrences
// in the chain (block > mask > warn > log) — a more specific policy can
// strengthen enforcement but never weaken it, so a key or team admin cannot
// downgrade a global block. Config (mask_with, target) and the rule ID come
// from the highest-precedence occurrence.
func ResolveRules(policies []Policy, req RequestScope) []Rule {
	var chain []policyRule
	for _, p := range policies {
		if !p.Enabled || !p.Scope.appliesTo(req) {
			continue
		}
		rank, ok := scopeRank[p.Scope.Type]
		if !ok {
			continue
		}
		for _, r := range p.Rules {
			if !r.Enabled {
				continue
			}
			chain = append(chain, policyRule{
				rank:     rank,
				priority: p.Priority,
				policyID: p.ID,
				ruleID:   r.ID,
				rule:     r,
			})
		}
	}
	// Highest precedence first: scope rank asc, priority desc, then stable IDs.
	sort.SliceStable(chain, func(i, j int) bool {
		a, b := chain[i], chain[j]
		if a.rank != b.rank {
			return a.rank < b.rank
		}
		if a.priority != b.priority {
			return a.priority > b.priority
		}
		if a.policyID != b.policyID {
			return a.policyID < b.policyID
		}
		return a.ruleID < b.ruleID
	})

	byIdentity := map[string]int{} // identity -> index into out
	var out []Rule
	for _, pr := range chain {
		id := ruleIdentity(pr.rule)
		if idx, ok := byIdentity[id]; ok {
			// Severity floor: keep the most severe action seen so far.
			if actionSeverity(pr.rule.Action) > actionSeverity(out[idx].Action) {
				out[idx].Action = pr.rule.Action
			}
			continue
		}
		byIdentity[id] = len(out)
		out = append(out, pr.rule)
	}
	return out
}
