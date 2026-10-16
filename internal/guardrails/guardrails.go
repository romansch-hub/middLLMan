// Package guardrails implements middLLMan's in-process guardrail engine:
// rule matching, JSON-aware masking, and policy scope resolution for the v2
// security feature set (docs/plan-v2-guardrails.md). The engine is pure Go
// and stdlib-only — middLLMan ships as one static binary, so there is no
// Python/Presidio sidecar.
//
// Performance: the engine is on the proxy hot path, so the inspection
// strategy is built around Go regexp's literal-prefix fast path and avoids
// the slow NFA/backtracker paths: field texts are concatenated into one
// buffer and each rule scans it once (never per field), phrase lists share
// a single-pass scanner, class-leading PII detectors use byte-wise manual
// scanners, and JSON text extraction streams tokens instead of building a
// decoded tree. Measured (BenchmarkInspectRequest, shared vCPU): the full
// 27-rule default policy inspects a 1 MiB body in ~23ms (~48 MB/s, ~2.9 MB
// allocated); typical bodies under 100 KiB inspect in ~1-2ms. Design budget:
// p99 < 20ms for bodies < 1 MiB on server hardware.
package guardrails

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// Verdict is the aggregate outcome of inspecting a body.
type Verdict int

const (
	VerdictAllow Verdict = iota
	VerdictWarn
	VerdictMask
	VerdictBlock
)

// String returns the audit-log vocabulary for the verdict (the audit_events
// CHECK constraint uses exactly these strings).
func (v Verdict) String() string {
	switch v {
	case VerdictWarn:
		return "warned"
	case VerdictMask:
		return "masked"
	case VerdictBlock:
		return "blocked"
	default:
		return "allowed"
	}
}

// DefaultMask is the replacement text used when a rule does not set mask_with.
const DefaultMask = "[REDACTED]"

// Rule is one guardrail rule. Type is one of "secret", "pii", "injection",
// "toxicity", "custom_regex", "keyword". Kind names a built-in detector
// (e.g. "aws_access_key"); it is empty for custom rules, which carry their
// own Pattern (a regex for custom_regex, a keyword for keyword).
type Rule struct {
	ID       int64  `json:"id"`
	Type     string `json:"type"`
	Kind     string `json:"kind"`
	Pattern  string `json:"pattern"`
	Target   string `json:"target"` // "request" | "response" | "both"
	Action   string `json:"action"` // "block" | "mask" | "warn" | "log"
	MaskWith string `json:"mask_with"`
	Enabled  bool   `json:"enabled"`
}

// Finding is one rule match. It never contains the matched material — only
// the rule identity, a human-readable detail, and the byte span within the
// inspected text field.
type Finding struct {
	RuleID   int64  `json:"rule_id"`
	RuleType string `json:"rule_type"`
	Kind     string `json:"kind"`
	Field    string `json:"field,omitempty"` // JSON path of the inspected text
	Detail   string `json:"detail"`
	Span     [2]int `json:"span"` // byte offsets within the field text
}

// KindOrType returns the finding's kind, falling back to the rule type for
// custom rules (which have no kind).
func (f Finding) KindOrType() string {
	if f.Kind != "" {
		return f.Kind
	}
	return f.RuleType
}

// KindsOf returns the deduplicated, order-preserved list of rule kinds in
// the findings (for the X-middLLMan-Guardrails header and audit rows).
func KindsOf(findings []Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		k := f.KindOrType()
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

// ── Engine ───────────────────────────────────────────────────────────

// Engine inspects bodies against a resolved rule set.
type Engine struct {
	rules  []compiledRule
	phrase *phraseSet // union of all phrase-based rules; nil when none
}

type compiledRule struct {
	rule     Rule
	matcher  func(text string) [][2]int // nil for phrase-only rules
	phrases  []string                   // phrase-list detectors (toxicity, injection)
	boundary bool                       // require word boundaries around phrases
	detail   string                     // human-readable matcher description (never secret material)
	severity Verdict
}

// NewEngine compiles the rule set. Rules that fail to compile are skipped
// and reported in the error; the caller decides fail-open vs fail-closed.
func NewEngine(rules []Rule) (*Engine, error) {
	e := &Engine{}
	var errs []string
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr, err := compileRule(r)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		e.rules = append(e.rules, cr)
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("skipped %d invalid rules: %s", len(errs), strings.Join(errs, "; "))
	}
	for i := range e.rules {
		if len(e.rules[i].phrases) > 0 {
			if e.phrase == nil {
				e.phrase = newPhraseSet()
			}
			for _, p := range e.rules[i].phrases {
				e.phrase.add(i, p, e.rules[i].boundary)
			}
		}
	}
	return e, nil
}

// compileRule binds a rule to its matcher: the built-in detector registry for
// typed rules, a compiled regex / keyword matcher for custom rules.
func compileRule(r Rule) (compiledRule, error) {
	cr := compiledRule{rule: r, severity: actionSeverity(r.Action)}
	switch r.Type {
	case "custom_regex":
		if r.Pattern == "" {
			return cr, fmt.Errorf("rule %d: custom_regex requires a pattern", r.ID)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return cr, fmt.Errorf("rule %d: invalid regex: %w", r.ID, err)
		}
		cr.matcher = regexMatcher(re)
		cr.detail = "custom regex"
	case "keyword":
		if r.Pattern == "" {
			return cr, fmt.Errorf("rule %d: keyword requires a pattern", r.ID)
		}
		cr.matcher = keywordMatcher(r.Pattern)
		cr.detail = "keyword"
	default:
		d, ok := lookupDetector(r.Type, r.Kind)
		if !ok {
			return cr, fmt.Errorf("rule %d: unknown %s kind %q", r.ID, r.Type, r.Kind)
		}
		cr.matcher = d.match
		cr.phrases = d.phrases
		cr.boundary = d.boundary
		cr.detail = d.description
	}
	return cr, nil
}

// actionSeverity maps a rule action to its verdict contribution. "log"
// records findings (audit) without changing the verdict.
func actionSeverity(action string) Verdict {
	switch action {
	case "block":
		return VerdictBlock
	case "mask":
		return VerdictMask
	case "warn":
		return VerdictWarn
	default:
		return VerdictAllow
	}
}

// regexMatcher returns spans for every match. When the regex has a capture
// group, the span covers the first group (context patterns keep the secret
// out of the span's surroundings); otherwise it covers the whole match.
// Group-less patterns use FindAllStringIndex: with submatches Go's regexp
// falls back to the backtracker, which dominates inspection time on large
// bodies.
func regexMatcher(re *regexp.Regexp) func(text string) [][2]int {
	if re.NumSubexp() == 0 {
		return func(text string) [][2]int {
			var spans [][2]int
			for _, m := range re.FindAllStringIndex(text, -1) {
				spans = append(spans, [2]int{m[0], m[1]})
			}
			return spans
		}
	}
	return func(text string) [][2]int {
		var spans [][2]int
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			s, e := m[0], m[1]
			if len(m) >= 4 && m[2] >= 0 {
				s, e = m[2], m[3]
			}
			spans = append(spans, [2]int{s, e})
		}
		return spans
	}
}

// wordBounded wraps a matcher with \b semantics: matches touching a word
// byte on either side are dropped. This keeps patterns on the regexp
// literal-prefix fast path (\b itself forces the slow NFA path).
func wordBounded(match func(text string) [][2]int) func(text string) [][2]int {
	return func(text string) [][2]int {
		var spans [][2]int
		for _, s := range match(text) {
			if s[0] > 0 && isWordByte(text[s[0]-1]) {
				continue
			}
			if s[1] < len(text) && isWordByte(text[s[1]]) {
				continue
			}
			spans = append(spans, s)
		}
		return spans
	}
}

// keywordMatcher is a case-insensitive substring matcher (custom keyword
// rules). It scans with ASCII case folding — no regex, no lowered copy.
func keywordMatcher(kw string) func(text string) [][2]int {
	lower := lowerASCII(kw)
	return func(text string) [][2]int {
		var spans [][2]int
		start := 0
		for {
			i := foldIndex(text, lower, start)
			if i < 0 {
				break
			}
			spans = append(spans, [2]int{i, i + len(lower)})
			start = i + len(lower)
		}
		return spans
	}
}

// ruleTargets reports whether a rule applies to the given inspection target.
func ruleTargets(r Rule, target string) bool {
	return r.Target == "both" || r.Target == target
}

// HasRules reports whether the engine has any enabled rule for the target,
// regardless of action. The proxy uses this to decide whether a streaming
// response needs the guardrail pass at all.
func (e *Engine) HasRules(target string) bool {
	for _, cr := range e.rules {
		if ruleTargets(cr.rule, target) {
			return true
		}
	}
	return false
}

// HasMaskRules reports whether the engine has any enabled mask-action rule
// for the target. The proxy uses this before writing response headers (an
// SSE response that will be masked must not keep its Content-Length).
func (e *Engine) HasMaskRules(target string) bool {
	return e.hasRulesWithAction(target, "mask")
}

// HasBlockRules reports whether the engine has any enabled block-action rule
// for the target. The proxy uses this with HasMaskRules to decide whether a
// streaming response must drop its Content-Length (both actions change the
// byte stream).
func (e *Engine) HasBlockRules(target string) bool {
	return e.hasRulesWithAction(target, "block")
}

func (e *Engine) hasRulesWithAction(target, action string) bool {
	for _, cr := range e.rules {
		if cr.rule.Action == action && ruleTargets(cr.rule, target) {
			return true
		}
	}
	return false
}

// InspectRequest inspects a request body. Returns the aggregate verdict, the
// findings, and the masked body: the input unchanged when nothing was masked,
// nil when the verdict is block.
func (e *Engine) InspectRequest(body []byte) (Verdict, []Finding, []byte) {
	return e.inspect(body, "request")
}

// InspectResponse inspects a response body (same semantics as InspectRequest).
func (e *Engine) InspectResponse(body []byte) (Verdict, []Finding, []byte) {
	return e.inspect(body, "response")
}

type textField struct {
	path string
	text string
}

type maskEdit struct {
	span [2]int
	with string
}

type hit struct {
	rule compiledRule
	span [2]int // offsets within the concatenated field buffer
}

func (e *Engine) inspect(body []byte, target string) (Verdict, []Finding, []byte) {
	if len(body) == 0 || len(e.rules) == 0 {
		return VerdictAllow, nil, body
	}

	fields, isJSON := extractTextFields(body)
	if !isJSON {
		// Non-JSON body: inspect and mask the raw text.
		fields = []textField{{path: "", text: string(body)}}
	}
	if len(fields) == 0 {
		return VerdictAllow, nil, body
	}

	// Concatenate field texts with NUL separators and scan each rule once
	// over the whole buffer (instead of once per field) — this keeps the
	// per-rule cost independent of the field count. No built-in detector
	// matches NUL, so spans never cross fields; a pathological custom regex
	// could produce a cross-field span, which maskText clamps safely.
	var sb strings.Builder
	sb.Grow(len(body))
	offsets := make([]int, 0, len(fields)+1)
	for _, f := range fields {
		offsets = append(offsets, sb.Len())
		sb.WriteString(f.text)
		sb.WriteByte(0)
	}
	offsets = append(offsets, sb.Len())
	text := sb.String() // zero-copy view of the builder's buffer

	var hits []hit
	if e.phrase != nil {
		for _, ph := range e.phrase.scan(text) {
			cr := &e.rules[ph.rule]
			if !ruleTargets(cr.rule, target) {
				continue
			}
			hits = append(hits, hit{rule: *cr, span: ph.span})
		}
	}
	for ri := range e.rules {
		cr := &e.rules[ri]
		if cr.matcher == nil || !ruleTargets(cr.rule, target) {
			continue
		}
		for _, span := range cr.matcher(text) {
			hits = append(hits, hit{rule: *cr, span: span})
		}
	}
	if len(hits) == 0 {
		return VerdictAllow, nil, body
	}

	verdict := VerdictAllow
	findings := make([]Finding, 0, len(hits))
	editsByField := map[int][]maskEdit{}
	for _, h := range hits {
		fi := fieldOf(offsets, h.span[0])
		rel := [2]int{h.span[0] - offsets[fi], h.span[1] - offsets[fi]}
		detail := h.rule.detail
		if n := rel[1] - rel[0]; n > 0 {
			detail = fmt.Sprintf("%s (%d chars)", h.rule.detail, n)
		}
		findings = append(findings, Finding{
			RuleID:   h.rule.rule.ID,
			RuleType: h.rule.rule.Type,
			Kind:     h.rule.rule.Kind,
			Field:    fields[fi].path,
			Detail:   detail,
			Span:     rel,
		})
		if h.rule.severity > verdict {
			verdict = h.rule.severity
		}
		if h.rule.rule.Action == "mask" {
			with := h.rule.rule.MaskWith
			if with == "" {
				with = DefaultMask
			}
			editsByField[fi] = append(editsByField[fi], maskEdit{span: rel, with: with})
		}
	}

	if verdict == VerdictBlock {
		return verdict, findings, nil
	}
	if len(editsByField) == 0 {
		return verdict, findings, body
	}

	var masked []byte
	if isJSON {
		editsByPath := map[string][]maskEdit{}
		for fi, edits := range editsByField {
			editsByPath[fields[fi].path] = edits
		}
		masked = applyJSONMasks(body, editsByPath)
	} else {
		var all []maskEdit
		for _, edits := range editsByField {
			all = append(all, edits...)
		}
		masked = []byte(maskText(string(body), all))
	}
	return verdict, findings, masked
}

// fieldOf maps a buffer offset back to its field index. offsets has
// len(fields)+1 entries; field i covers [offsets[i], offsets[i+1]).
func fieldOf(offsets []int, pos int) int {
	i := sort.Search(len(offsets)-1, func(i int) bool { return offsets[i+1] > pos }) - 1
	if i < 0 {
		return 0
	}
	return i
}

// ── Phrase sets (toxicity / injection / keyword lists) ───────────────

// phraseSet matches many phrases in a single pass over the text, bucketed
// by (case-folded) first byte. Phrases are ASCII; matching uses ASCII case
// folding, which is exact for ASCII needles in UTF-8 text (UTF-8 is
// self-synchronizing, so an ASCII needle can never match mid-rune).
type phraseSet struct {
	byFirst [256][]int32
	refs    []phraseRef
}

type phraseRef struct {
	rule     int
	phrase   string // lowered
	second   byte   // lowered second byte (0 when the phrase has one byte)
	boundary bool
}

type phraseHit struct {
	rule int
	span [2]int
}

func newPhraseSet() *phraseSet { return &phraseSet{} }

// add registers a phrase under both cases of its first byte, so the scan
// loop needs no per-byte case folding.
func (ps *phraseSet) add(rule int, phrase string, boundary bool) {
	p := lowerASCII(phrase)
	if p == "" {
		return
	}
	var second byte
	if len(p) > 1 {
		second = p[1]
	}
	ps.refs = append(ps.refs, phraseRef{rule: rule, phrase: p, second: second, boundary: boundary})
	idx := int32(len(ps.refs) - 1)
	ps.byFirst[p[0]] = append(ps.byFirst[p[0]], idx)
	if p[0] >= 'a' && p[0] <= 'z' {
		ps.byFirst[p[0]-32] = append(ps.byFirst[p[0]-32], idx)
	}
}

func (ps *phraseSet) scan(text string) []phraseHit {
	var hits []phraseHit
	for i := 0; i < len(text); i++ {
		refs := ps.byFirst[text[i]]
		if len(refs) == 0 {
			continue
		}
		// Fold the second byte once per position; the per-phrase precheck
		// below filters almost all candidates before the folded compare.
		var b1 byte
		if i+1 < len(text) {
			b1 = lowerByte(text[i+1])
		}
		for _, ri := range refs {
			ref := ps.refs[ri]
			p := ref.phrase
			if i+len(p) > len(text) {
				continue
			}
			if ref.second != 0 && b1 != ref.second {
				continue
			}
			if !eqFoldASCII(text[i:i+len(p)], p) {
				continue
			}
			e := i + len(p)
			if ref.boundary {
				if i > 0 && isWordByte(text[i-1]) {
					continue
				}
				if e < len(text) && isWordByte(text[e]) {
					continue
				}
			}
			hits = append(hits, phraseHit{rule: ref.rule, span: [2]int{i, e}})
		}
	}
	return hits
}

// ── ASCII case folding helpers ───────────────────────────────────────

func lowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 32
	}
	return b
}

func lowerASCII(s string) string {
	b := []byte(s)
	changed := false
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
			changed = true
		}
	}
	if !changed {
		return s
	}
	return string(b)
}

// isWordByte reports whether b is a \b word byte (ASCII).
func isWordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// eqFoldASCII compares s against a lowered phrase with ASCII case folding.
func eqFoldASCII(s, lowered string) bool {
	for k := 0; k < len(s); k++ {
		if lowerByte(s[k]) != lowered[k] {
			return false
		}
	}
	return true
}

// foldIndex returns the first index >= start at which lowered matches text
// under ASCII case folding, or -1. Candidates for both cases of the first
// byte are found with strings.IndexByte (SIMD memchr); each case stream
// advances monotonically, so the total scan is O(len(text)) — re-scanning
// the tail per candidate would be quadratic when one case is rare.
func foldIndex(text, lowered string, start int) int {
	if len(lowered) == 0 || len(text)-start < len(lowered) {
		return -1
	}
	first := lowered[0]
	upper := first
	if first >= 'a' && first <= 'z' {
		upper = first - 32
	}
	next := func(from int, b byte) int {
		if i := strings.IndexByte(text[from:], b); i >= 0 {
			return from + i
		}
		return -1
	}
	p1 := next(start, first)
	p2 := -1
	if upper != first {
		p2 = next(start, upper)
	}
	for {
		var i int
		switch {
		case p1 < 0 && p2 < 0:
			return -1
		case p1 < 0:
			i = p2
		case p2 < 0:
			i = p1
		default:
			i = min(p1, p2)
		}
		if i+len(lowered) > len(text) {
			return -1 // candidate too close to the end to fit the needle
		}
		if eqFoldASCII(text[i:i+len(lowered)], lowered) {
			return i
		}
		if p1 == i {
			p1 = next(i+1, first)
		}
		if p2 == i {
			p2 = next(i+1, upper)
		}
	}
}

// ── Text extraction and masking ──────────────────────────────────────

// textFieldKeys are the JSON keys whose string values are conversational
// text: message content, prompts, inputs, instructions (request shapes) and
// choice content/text (response shapes). Masking rewrites JSON structurally
// — only these fields are rewritten, then the body is re-encoded — so JSON
// validity and non-text fields (numbers, URLs, metadata) are preserved.
var textFieldKeys = map[string]bool{
	"content":      true,
	"text":         true,
	"prompt":       true,
	"input":        true,
	"instructions": true,
}

// extractTextFields streams the JSON tokens of a body and returns its
// conversational text fields (path + text). Streaming avoids building a
// decoded tree — on large bodies Decode-into-any costs ~3x more and
// allocates megabytes. The second return is false when the body is not a
// single valid JSON value.
func extractTextFields(body []byte) ([]textField, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()

	type frame struct {
		key    string
		hasKey bool
		idx    int // arrays only
		isArr  bool
	}
	var stack []frame
	framePath := func() string {
		var sb strings.Builder
		for _, f := range stack {
			if f.isArr {
				fmt.Fprintf(&sb, "[%d]", f.idx)
			} else {
				if sb.Len() > 0 {
					sb.WriteByte('.')
				}
				sb.WriteString(f.key)
			}
		}
		return sb.String()
	}

	var fields []textField
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				if len(stack) > 0 {
					top := &stack[len(stack)-1]
					if top.isArr {
						top.idx++
					} else {
						top.hasKey = false // the pending key's value is a container
					}
				}
				stack = append(stack, frame{isArr: t == '[', idx: -1})
			default: // '}' or ']'
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			}
		case string:
			if len(stack) == 0 {
				// The whole body is a JSON string: valid JSON, no text fields.
				return nil, true
			}
			top := &stack[len(stack)-1]
			if top.isArr {
				top.idx++ // string element of an array is not a text field
				continue
			}
			if !top.hasKey {
				top.key = t
				top.hasKey = true
				continue
			}
			if textFieldKeys[top.key] {
				fields = append(fields, textField{path: framePath(), text: t})
			}
			top.hasKey = false
		default:
			// number, bool, null: consume the value slot
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				if top.isArr {
					top.idx++
				} else {
					top.hasKey = false
				}
			}
		}
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false // trailing garbage after the root value
	}
	return fields, true
}

// applyJSONMasks re-encodes the decoded body with the edited text fields.
// When re-encoding fails the original body is returned (fail-safe: the
// caller still has valid bytes).
func applyJSONMasks(body []byte, editsByPath map[string][]maskEdit) []byte {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var node any
	if err := dec.Decode(&node); err != nil {
		return body
	}
	rewritten := rewriteNode(node, "", editsByPath)
	out, err := json.Marshal(rewritten)
	if err != nil {
		return body
	}
	return out
}

func rewriteNode(node any, path string, editsByPath map[string][]maskEdit) any {
	switch n := node.(type) {
	case map[string]any:
		out := make(map[string]any, len(n))
		for k, v := range n {
			p := k
			if path != "" {
				p = path + "." + k
			}
			if s, ok := v.(string); ok && textFieldKeys[k] {
				if edits, ok := editsByPath[p]; ok {
					s = maskText(s, edits)
				}
				out[k] = s
				continue
			}
			out[k] = rewriteNode(v, p, editsByPath)
		}
		return out
	case []any:
		out := make([]any, len(n))
		for i, v := range n {
			out[i] = rewriteNode(v, fmt.Sprintf("%s[%d]", path, i), editsByPath)
		}
		return out
	default:
		return node
	}
}

// maskText applies non-overlapping edits, last-to-first so earlier offsets
// stay valid.
func maskText(text string, edits []maskEdit) string {
	sort.SliceStable(edits, func(i, j int) bool { return edits[i].span[0] > edits[j].span[0] })
	lastStart := len(text) + 1
	for _, e := range edits {
		s, end := e.span[0], e.span[1]
		if s < 0 || end > len(text) || s > end {
			continue
		}
		if end > lastStart {
			continue // overlaps an already-applied edit
		}
		text = text[:s] + e.with + text[end:]
		lastStart = s
	}
	return text
}
