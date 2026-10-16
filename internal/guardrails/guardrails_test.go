package guardrails

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func mustEngine(t *testing.T, rules []Rule) *Engine {
	t.Helper()
	e, err := NewEngine(rules)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e
}

func ptr64(v int64) *int64 { return &v }

func TestVerdictString(t *testing.T) {
	cases := map[Verdict]string{
		VerdictAllow: "allowed",
		VerdictWarn:  "warned",
		VerdictMask:  "masked",
		VerdictBlock: "blocked",
	}
	for v, want := range cases {
		if got := v.String(); got != want {
			t.Errorf("Verdict(%d).String() = %q, want %q", int(v), got, want)
		}
	}
}

func TestKindsOf(t *testing.T) {
	findings := []Finding{
		{RuleType: "secret", Kind: "aws_access_key"},
		{RuleType: "pii", Kind: "email"},
		{RuleType: "secret", Kind: "aws_access_key"}, // duplicate
		{RuleType: "custom_regex"},                   // falls back to type
	}
	got := KindsOf(findings)
	want := []string{"aws_access_key", "email", "custom_regex"}
	if len(got) != len(want) {
		t.Fatalf("KindsOf = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("KindsOf = %v, want %v", got, want)
		}
	}
}

func TestInspectBlock(t *testing.T) {
	e := mustEngine(t, []Rule{
		{ID: 1, Type: "custom_regex", Pattern: `AKIA[0-9A-Z]{16}`, Target: "both", Action: "block", Enabled: true},
	})
	body := []byte(`{"model":"gpt-x","messages":[{"role":"user","content":"key AKIAIOSFODNN7EXAMPLE here"}]}`)
	verdict, findings, masked := e.InspectRequest(body)
	if verdict != VerdictBlock {
		t.Fatalf("verdict = %v, want block", verdict)
	}
	if masked != nil {
		t.Fatalf("masked = %q, want nil on block", masked)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	f := findings[0]
	if f.RuleID != 1 || f.RuleType != "custom_regex" || f.Field != "messages[0].content" {
		t.Errorf("finding = %+v", f)
	}
	if strings.Contains(f.Detail, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("finding detail leaks matched material: %q", f.Detail)
	}
}

func TestInspectMaskJSON(t *testing.T) {
	e := mustEngine(t, []Rule{
		{ID: 1, Type: "custom_regex", Pattern: `AKIA[0-9A-Z]{16}`, Target: "both", Action: "mask", Enabled: true},
	})
	body := []byte(`{"model":"gpt-x","temperature":0.7,"messages":[{"role":"user","content":"my key is AKIAIOSFODNN7EXAMPLE please help"}]}`)
	verdict, findings, masked := e.InspectRequest(body)
	if verdict != VerdictMask {
		t.Fatalf("verdict = %v, want mask", verdict)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	if bytes.Contains(masked, []byte("AKIAIOSFODNN7EXAMPLE")) {
		t.Fatalf("masked body still contains the secret: %s", masked)
	}
	var decoded map[string]any
	if err := json.Unmarshal(masked, &decoded); err != nil {
		t.Fatalf("masked body is not valid JSON: %v", err)
	}
	msg := decoded["messages"].([]any)[0].(map[string]any)
	if got := msg["content"].(string); got != "my key is [REDACTED] please help" {
		t.Errorf("masked content = %q", got)
	}
	if decoded["model"] != "gpt-x" || decoded["temperature"] != 0.7 {
		t.Errorf("non-text fields not preserved: %v", decoded)
	}
	// The input body must not be mutated.
	if !bytes.Contains(body, []byte("AKIAIOSFODNN7EXAMPLE")) {
		t.Errorf("input body was mutated")
	}
}

func TestInspectMaskCustomMaskWith(t *testing.T) {
	e := mustEngine(t, []Rule{
		{ID: 1, Type: "keyword", Pattern: "hunter2", Target: "both", Action: "mask", MaskWith: "***", Enabled: true},
	})
	_, _, masked := e.InspectRequest([]byte(`{"messages":[{"content":"pw is hunter2 ok"}]}`))
	if !strings.Contains(string(masked), `"pw is *** ok"`) {
		t.Fatalf("masked = %s", masked)
	}
}

func TestInspectMaskNonJSON(t *testing.T) {
	e := mustEngine(t, []Rule{
		{ID: 1, Type: "custom_regex", Pattern: `AKIA[0-9A-Z]{16}`, Target: "both", Action: "mask", Enabled: true},
	})
	body := []byte("plain text with AKIAIOSFODNN7EXAMPLE inside")
	verdict, findings, masked := e.InspectRequest(body)
	if verdict != VerdictMask {
		t.Fatalf("verdict = %v, want mask", verdict)
	}
	if len(findings) != 1 || findings[0].Field != "" {
		t.Fatalf("findings = %+v, want one fieldless finding", findings)
	}
	if got := string(masked); got != "plain text with [REDACTED] inside" {
		t.Fatalf("masked = %q", got)
	}
}

func TestInspectWarnAndLog(t *testing.T) {
	e := mustEngine(t, []Rule{
		{ID: 1, Type: "keyword", Pattern: "hunter2", Target: "both", Action: "warn", Enabled: true},
		{ID: 2, Type: "keyword", Pattern: "zebra", Target: "both", Action: "log", Enabled: true},
	})
	body := []byte(`{"messages":[{"content":"pw hunter2 and zebra"}]}`)

	verdict, findings, masked := e.InspectRequest(body)
	if verdict != VerdictWarn {
		t.Fatalf("verdict = %v, want warn", verdict)
	}
	if !bytes.Equal(masked, body) {
		t.Fatalf("warn must not modify the body: %s", masked)
	}
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2 (warn + log both recorded)", len(findings))
	}

	// log-only: findings recorded, verdict stays allow.
	e2 := mustEngine(t, []Rule{{ID: 2, Type: "keyword", Pattern: "zebra", Target: "both", Action: "log", Enabled: true}})
	verdict, findings, masked = e2.InspectRequest(body)
	if verdict != VerdictAllow {
		t.Fatalf("log verdict = %v, want allow", verdict)
	}
	if len(findings) != 1 {
		t.Fatalf("log findings = %d, want 1", len(findings))
	}
	if !bytes.Equal(masked, body) {
		t.Fatalf("log must not modify the body")
	}
}

func TestInspectTargetFiltering(t *testing.T) {
	e := mustEngine(t, []Rule{
		{ID: 1, Type: "keyword", Pattern: "hunter2", Target: "response", Action: "block", Enabled: true},
	})
	body := []byte(`{"messages":[{"content":"hunter2"}]}`)
	if verdict, _, _ := e.InspectRequest(body); verdict != VerdictAllow {
		t.Fatalf("request verdict = %v, want allow (rule targets response)", verdict)
	}
	if verdict, _, _ := e.InspectResponse(body); verdict != VerdictBlock {
		t.Fatalf("response verdict = %v, want block", verdict)
	}
	if e.HasMaskRules("request") || e.HasMaskRules("response") {
		t.Fatalf("HasMaskRules wrong for block-only rule")
	}
}

func TestNewEngineInvalidRules(t *testing.T) {
	if _, err := NewEngine([]Rule{{ID: 1, Type: "custom_regex", Pattern: "([", Target: "both", Action: "block", Enabled: true}}); err == nil {
		t.Fatalf("expected error for invalid regex")
	}
	if _, err := NewEngine([]Rule{{ID: 1, Type: "custom_regex", Target: "both", Action: "block", Enabled: true}}); err == nil {
		t.Fatalf("expected error for missing pattern")
	}
	if _, err := NewEngine([]Rule{{ID: 1, Type: "secret", Kind: "no_such_kind", Target: "both", Action: "block", Enabled: true}}); err == nil {
		t.Fatalf("expected error for unknown kind")
	}
	// Disabled rules are skipped without error.
	if _, err := NewEngine([]Rule{{ID: 1, Type: "custom_regex", Pattern: "([", Action: "block", Enabled: false}}); err != nil {
		t.Fatalf("disabled invalid rule must not error: %v", err)
	}
}

func TestMaskTextOverlaps(t *testing.T) {
	// Overlapping edits: the rightmost wins, the overlapping one is skipped.
	got := maskText("abcdefghij", []maskEdit{
		{span: [2]int{0, 10}, with: "A"},
		{span: [2]int{5, 15}, with: "B"}, // extends past end: skipped (end > len)
		{span: [2]int{2, 6}, with: "C"},
	})
	// [2,6) applied (rightmost valid), [0,10) overlaps it -> skipped, [5,15) out of range -> skipped.
	want := "abCghij"
	if got != want {
		t.Fatalf("maskText = %q, want %q", got, want)
	}
}

func TestExtractTextFields(t *testing.T) {
	body := []byte(`{
		"model": "gpt-x",
		"messages": [
			{"role": "user", "content": "hello"},
			{"role": "assistant", "content": "hi", "meta": {"content": "nested not collected as message but is a text key"}}
		],
		"prompt": "top-level prompt",
		"count": 3,
		"content_is_number": 42
	}`)
	fields, isJSON := extractTextFields(body)
	if !isJSON {
		t.Fatalf("expected JSON")
	}
	byPath := map[string]string{}
	for _, f := range fields {
		byPath[f.path] = f.text
	}
	if byPath["messages[0].content"] != "hello" {
		t.Errorf("messages[0].content = %q", byPath["messages[0].content"])
	}
	if byPath["prompt"] != "top-level prompt" {
		t.Errorf("prompt = %q", byPath["prompt"])
	}
	for _, f := range fields {
		if f.path == "model" || f.path == "count" || f.path == "content_is_number" {
			t.Errorf("non-text key extracted: %q", f.path)
		}
	}
	if _, isJSON := extractTextFields([]byte("not json")); isJSON {
		t.Fatalf("non-JSON body reported as JSON")
	}
}

func TestJSONMaskPreservesNumberLiterals(t *testing.T) {
	e := mustEngine(t, []Rule{
		{ID: 1, Type: "custom_regex", Pattern: `AKIA[0-9A-Z]{16}`, Target: "both", Action: "mask", Enabled: true},
	})
	// 9007199254740993 loses precision as float64; json.Number must keep it.
	body := []byte(`{"id":9007199254740993,"f":0.1,"messages":[{"content":"key AKIAIOSFODNN7EXAMPLE"}]}`)
	_, _, masked := e.InspectRequest(body)

	numOf := func(b []byte, key string) string {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		var node map[string]any
		if err := dec.Decode(&node); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return node[key].(json.Number).String()
	}
	if got := numOf(masked, "id"); got != "9007199254740993" {
		t.Errorf("id literal = %q, want exact", got)
	}
	if got := numOf(masked, "f"); got != "0.1" {
		t.Errorf("f literal = %q, want 0.1", got)
	}
}

func TestFindingsNeverContainMatchedMaterial(t *testing.T) {
	e := mustEngine(t, []Rule{
		{ID: 1, Type: "custom_regex", Pattern: `supersecretvalue123`, Target: "both", Action: "mask", Enabled: true},
	})
	body := []byte(`{"messages":[{"content":"the token supersecretvalue123 is here"}]}`)
	_, findings, masked := e.InspectRequest(body)
	for _, f := range findings {
		blob, _ := json.Marshal(f)
		if strings.Contains(string(blob), "supersecretvalue123") {
			t.Errorf("finding leaks material: %s", blob)
		}
	}
	if strings.Contains(string(masked), "supersecretvalue123") {
		t.Errorf("masked body leaks material: %s", masked)
	}
}

// ── Scope resolution ─────────────────────────────────────────────────

func policyWithRule(id int64, scopeType string, scopeID *int64, priority int, rule Rule) Policy {
	return Policy{ID: id, Name: "p", Scope: Scope{Type: scopeType, ID: scopeID}, Enabled: true, Priority: priority, Rules: []Rule{rule}}
}

func findRule(rules []Rule, id int64) *Rule {
	for i := range rules {
		if rules[i].ID == id {
			return &rules[i]
		}
	}
	return nil
}

func TestResolveRulesScopePrecedenceAndSeverityFloor(t *testing.T) {
	// Same rule identity (custom_regex "secret") at global (block), team
	// (mask), key (warn): effective action must be block — the most severe.
	// A key admin cannot weaken a global block.
	policies := []Policy{
		policyWithRule(1, "global", nil, 0, Rule{ID: 10, Type: "custom_regex", Pattern: "secret", Target: "both", Action: "block", Enabled: true}),
		policyWithRule(2, "team", ptr64(7), 0, Rule{ID: 11, Type: "custom_regex", Pattern: "secret", Target: "both", Action: "mask", MaskWith: "[TEAM]", Enabled: true}),
		policyWithRule(3, "key", ptr64(42), 0, Rule{ID: 12, Type: "custom_regex", Pattern: "secret", Target: "both", Action: "warn", Enabled: true}),
	}
	rules := ResolveRules(policies, RequestScope{KeyID: 42, TeamID: 7, UpstreamID: 1})
	if len(rules) != 1 {
		t.Fatalf("rules = %d, want 1 (deduplicated by identity)", len(rules))
	}
	if rules[0].Action != "block" {
		t.Errorf("effective action = %q, want block (severity floor)", rules[0].Action)
	}
	// Config comes from the highest-precedence occurrence (the key rule).
	if rules[0].ID != 12 {
		t.Errorf("rule ID = %d, want 12 (highest-precedence occurrence)", rules[0].ID)
	}
}

func TestResolveRulesStrengthenOnly(t *testing.T) {
	// Global warn + key block on the same identity: key can strengthen.
	policies := []Policy{
		policyWithRule(1, "global", nil, 0, Rule{ID: 10, Type: "custom_regex", Pattern: "secret", Target: "both", Action: "warn", Enabled: true}),
		policyWithRule(2, "key", ptr64(42), 0, Rule{ID: 11, Type: "custom_regex", Pattern: "secret", Target: "both", Action: "block", Enabled: true}),
	}
	rules := ResolveRules(policies, RequestScope{KeyID: 42})
	if len(rules) != 1 || rules[0].Action != "block" {
		t.Fatalf("rules = %+v, want single block", rules)
	}
}

func TestResolveRulesPriorityTiebreak(t *testing.T) {
	// Two key-scope policies, same rule identity, different priority:
	// higher priority supplies the config.
	policies := []Policy{
		policyWithRule(1, "key", ptr64(42), 0, Rule{ID: 10, Type: "custom_regex", Pattern: "secret", Target: "both", Action: "mask", MaskWith: "[LOW]", Enabled: true}),
		policyWithRule(2, "key", ptr64(42), 5, Rule{ID: 11, Type: "custom_regex", Pattern: "secret", Target: "both", Action: "mask", MaskWith: "[HIGH]", Enabled: true}),
	}
	rules := ResolveRules(policies, RequestScope{KeyID: 42})
	if len(rules) != 1 {
		t.Fatalf("rules = %d, want 1", len(rules))
	}
	if rules[0].MaskWith != "[HIGH]" || rules[0].ID != 11 {
		t.Errorf("rule = %+v, want mask_with [HIGH] from priority-5 policy", rules[0])
	}
}

func TestResolveRulesScopeMatching(t *testing.T) {
	policies := []Policy{
		policyWithRule(1, "global", nil, 0, Rule{ID: 10, Type: "keyword", Pattern: "a", Target: "both", Action: "log", Enabled: true}),
		policyWithRule(2, "key", ptr64(99), 0, Rule{ID: 11, Type: "keyword", Pattern: "b", Target: "both", Action: "log", Enabled: true}),     // other key
		policyWithRule(3, "team", ptr64(7), 0, Rule{ID: 12, Type: "keyword", Pattern: "c", Target: "both", Action: "log", Enabled: true}),     // our team
		policyWithRule(4, "upstream", ptr64(1), 0, Rule{ID: 13, Type: "keyword", Pattern: "d", Target: "both", Action: "log", Enabled: true}), // our upstream
		policyWithRule(5, "upstream", ptr64(2), 0, Rule{ID: 14, Type: "keyword", Pattern: "e", Target: "both", Action: "log", Enabled: true}), // other upstream
		{ID: 6, Name: "disabled", Scope: Scope{Type: "global"}, Enabled: false, Rules: []Rule{{ID: 15, Type: "keyword", Pattern: "f", Target: "both", Action: "log", Enabled: true}}},
		policyWithRule(7, "global", nil, 0, Rule{ID: 16, Type: "keyword", Pattern: "g", Target: "both", Action: "log", Enabled: false}),
	}
	rules := ResolveRules(policies, RequestScope{KeyID: 42, TeamID: 7, UpstreamID: 1})
	var ids []int64
	for _, r := range rules {
		ids = append(ids, r.ID)
	}
	want := map[int64]bool{10: true, 12: true, 13: true}
	if len(ids) != len(want) {
		t.Fatalf("rule IDs = %v, want exactly %v", ids, want)
	}
	for _, id := range ids {
		if !want[id] {
			t.Fatalf("rule IDs = %v, want exactly %v", ids, want)
		}
	}

	// Team policy must not apply when the key has no team (TeamID == 0).
	rules = ResolveRules(policies, RequestScope{KeyID: 42, TeamID: 0, UpstreamID: 1})
	for _, r := range rules {
		if r.ID == 12 {
			t.Fatalf("team policy applied without a team")
		}
	}
}

func TestResolveRulesDedupeCustomByPattern(t *testing.T) {
	// Different kinds/types never merge; identical custom patterns across
	// scopes merge; distinct patterns stay distinct.
	policies := []Policy{
		policyWithRule(1, "global", nil, 0, Rule{ID: 10, Type: "custom_regex", Pattern: "x", Target: "both", Action: "log", Enabled: true}),
		policyWithRule(2, "global", nil, 0, Rule{ID: 11, Type: "keyword", Pattern: "x", Target: "both", Action: "log", Enabled: true}), // different type: no merge
		policyWithRule(3, "key", ptr64(1), 0, Rule{ID: 12, Type: "custom_regex", Pattern: "x", Target: "both", Action: "block", Enabled: true}),
		policyWithRule(4, "global", nil, 0, Rule{ID: 13, Type: "custom_regex", Pattern: "y", Target: "both", Action: "log", Enabled: true}),
	}
	rules := ResolveRules(policies, RequestScope{KeyID: 1})
	if len(rules) != 3 {
		t.Fatalf("rules = %d, want 3", len(rules))
	}
	if r := findRule(rules, 12); r == nil || r.Action != "block" {
		t.Errorf("custom_regex x = %+v, want block via severity floor", r)
	}
}

// ── Performance ──────────────────────────────────────────────────────

func largeBody(tb testing.TB, messages int) []byte {
	tb.Helper()
	var sb strings.Builder
	sb.WriteString(`{"model":"gpt-x","messages":[`)
	chunk := strings.Repeat("lorem ipsum dolor sit amet ", 20) // ~540 chars
	for i := 0; i < messages; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`{"role":"user","content":"` + chunk + `"}`)
	}
	sb.WriteString(`]}`)
	return []byte(sb.String())
}

// defaultRules returns one warn/both rule per built-in detector kind — the
// full set the migration seeds as the default policy (at log), so the perf
// test measures the real default configuration.
func defaultRules() []Rule {
	var rules []Rule
	for typ, kinds := range Kinds() {
		for _, k := range kinds {
			rules = append(rules, Rule{
				ID: int64(len(rules) + 1), Type: typ, Kind: k.Kind,
				Target: "both", Action: "warn", Enabled: true,
			})
		}
	}
	return rules
}

func TestInspectRequestLargeBodyPerformance(t *testing.T) {
	body := largeBody(t, 2000) // ~1 MiB
	if len(body) < 900000 {
		t.Fatalf("test body too small: %d bytes", len(body))
	}
	rules := defaultRules()
	e := mustEngine(t, rules)
	start := time.Now()
	verdict, _, _ := e.InspectRequest(body)
	elapsed := time.Since(start)
	t.Logf("1 MiB inspection with %d default rules: %v (verdict %v)", len(rules), elapsed, verdict)
	// The plan's perf budget is p99 < 20ms; the test uses a conservative
	// bound so it never flakes on loaded CI machines. Under -race the
	// detector's instrumentation dominates, so the bound is loosened.
	bound := 500 * time.Millisecond
	if raceDetectorEnabled {
		bound = 15 * time.Second
	}
	if elapsed > bound {
		t.Fatalf("inspection took %v, want < %v", elapsed, bound)
	}
}

func BenchmarkInspectRequest(b *testing.B) {
	body := largeBody(b, 2000)
	e, err := NewEngine(defaultRules())
	if err != nil {
		b.Fatalf("NewEngine: %v", err)
	}
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.InspectRequest(body)
	}
}
