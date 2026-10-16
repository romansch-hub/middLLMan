package guardrails

import (
	"regexp"
	"sort"
	"strings"
)

// This file holds the byte-wise manual scanners and prefilter+window
// helpers. Go's regexp is only fast for patterns with a literal prefix (the
// prefix optimization skips straight to candidates); class-leading patterns,
// \b, (?i) and alternation all fall back to the slow NFA (~20-30 MB/s, i.e.
// 40-200ms per MiB). The default guardrail policy runs on every proxied
// request, so the PII/secret detectors that lack a usable literal prefix
// are implemented as single-pass byte scanners (~1-3ms per MiB) or as
// prefilter + windowed regex (microseconds per candidate).

func isDigit(c byte) bool      { return c >= '0' && c <= '9' }
func isLetter(c byte) bool     { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isAlnum(c byte) bool      { return isDigit(c) || isLetter(c) }
func isUpper(c byte) bool      { return c >= 'A' && c <= 'Z' }
func isUpperAlnum(c byte) bool { return isDigit(c) || isUpper(c) }
func isPhoneSep(c byte) bool   { return c == ' ' || c == '.' || c == '-' }
func isEmailLocal(c byte) bool {
	return isAlnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'
}

// dedupeSpans sorts spans and drops duplicates/overlaps (spans from
// overlapping prefilter windows repeat the same match).
func dedupeSpans(spans [][2]int) [][2]int {
	if len(spans) < 2 {
		return spans
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i][0] != spans[j][0] {
			return spans[i][0] < spans[j][0]
		}
		return spans[i][1] < spans[j][1]
	})
	out := spans[:1]
	for _, s := range spans[1:] {
		if s[0] >= out[len(out)-1][1] {
			out = append(out, s)
		}
	}
	return out
}

// contextKeyMatch scans for configuration literals (case-insensitive) and
// validates a window around each hit with a capture-group regex. The regex
// runs on a ~90-byte window, so the backtracker cost is negligible.
func contextKeyMatch(text string, literals []string, re *regexp.Regexp) [][2]int {
	match := regexMatcher(re)
	var spans [][2]int
	for _, lit := range literals {
		lower := lowerASCII(lit)
		start := 0
		for {
			i := foldIndex(text, lower, start)
			if i < 0 {
				break
			}
			wStart := i - 8
			if wStart < 0 {
				wStart = 0
			}
			wEnd := i + len(lower) + 72
			if wEnd > len(text) {
				wEnd = len(text)
			}
			for _, span := range match(text[wStart:wEnd]) {
				spans = append(spans, [2]int{wStart + span[0], wStart + span[1]})
			}
			start = i + 1
		}
	}
	return dedupeSpans(spans)
}

// ── Secrets ──────────────────────────────────────────────────────────

// awsAccessKeyMatch: (AKIA|ASIA|ABIA|ACCA) + exactly 16 [0-9A-Z], word-bounded.
func awsAccessKeyMatch(text string) [][2]int {
	var spans [][2]int
	for _, prefix := range []string{"AKIA", "ASIA", "ABIA", "ACCA"} {
		start := 0
		for {
			i := strings.Index(text[start:], prefix)
			if i < 0 {
				break
			}
			i += start
			e := i + 4
			for e < len(text) && e-i < 20 && isUpperAlnum(text[e]) {
				e++
			}
			if e-i == 20 && (i == 0 || !isWordByte(text[i-1])) && (e == len(text) || !isWordByte(text[e])) {
				spans = append(spans, [2]int{i, e})
			}
			start = i + 1
		}
	}
	return dedupeSpans(spans)
}

// githubTokenMatch: gh[pousr]_ + 36 [0-9A-Za-z], or github_pat_ + 22 [0-9A-Za-z_].
func githubTokenMatch(text string) [][2]int {
	var spans [][2]int
	start := 0
	for {
		i := strings.Index(text[start:], "gh")
		if i < 0 {
			break
		}
		i += start
		if i+4 < len(text) && strings.IndexByte("pousr", text[i+2]) >= 0 && text[i+3] == '_' {
			e := i + 4
			for e < len(text) && e-i < 40 && isAlnum(text[e]) {
				e++
			}
			if e-i == 40 && (i == 0 || !isWordByte(text[i-1])) && (e == len(text) || !isWordByte(text[e])) {
				spans = append(spans, [2]int{i, e})
			}
		}
		start = i + 1
	}
	start = 0
	for {
		i := strings.Index(text[start:], "github_pat_")
		if i < 0 {
			break
		}
		i += start
		e := i + 11
		for e < len(text) && e-i < 33 && (isAlnum(text[e]) || text[e] == '_') {
			e++
		}
		if e-i == 33 && (i == 0 || !isWordByte(text[i-1])) && (e == len(text) || !isWordByte(text[e])) {
			spans = append(spans, [2]int{i, e})
		}
		start = i + 1
	}
	return dedupeSpans(spans)
}

// stripeKeyMatch: [sr]k_(live|test)_ + 16+ [0-9A-Za-z], word-bounded.
func stripeKeyMatch(text string) [][2]int {
	var spans [][2]int
	for _, prefix := range []string{"sk_live_", "sk_test_", "rk_live_", "rk_test_"} {
		start := 0
		for {
			i := strings.Index(text[start:], prefix)
			if i < 0 {
				break
			}
			i += start
			e := i + len(prefix)
			for e < len(text) && isAlnum(text[e]) {
				e++
			}
			if e-i > len(prefix)+15 && (i == 0 || !isWordByte(text[i-1])) && (e == len(text) || !isWordByte(text[e])) {
				spans = append(spans, [2]int{i, e})
			}
			start = i + 1
		}
	}
	return dedupeSpans(spans)
}

var awsSecretRe = regexp.MustCompile(`(?i)(?:aws_secret_access_key|aws_secret|secret_access_key)["']?\s*[:=]\s*["']?([0-9A-Za-z/+=]{40})["']?`)
var genericKeyRe = regexp.MustCompile(`(?i)(?:api_key|api-key|access_token|auth_token|secret_key|client_secret)["']?\s*[:=]\s*["']([0-9A-Za-z/+_=-]{16,})["']?`)
var azureKeyRe = regexp.MustCompile(`(?i)account_?key["']?\s*[:=]\s*["']?([0-9A-Za-z/+=]{40,})["']?`)

func awsSecretMatch(text string) [][2]int {
	return contextKeyMatch(text,
		[]string{"aws_secret_access_key", "aws_secret", "secret_access_key"}, awsSecretRe)
}

func genericKeyMatch(text string) [][2]int {
	return contextKeyMatch(text,
		[]string{"api_key", "api-key", "access_token", "auth_token", "secret_key", "client_secret"}, genericKeyRe)
}

func azureKeyMatch(text string) [][2]int {
	return contextKeyMatch(text, []string{"accountkey", "account_key"}, azureKeyRe)
}

var connStrRe = regexp.MustCompile(`(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://[^\s"']+`)

// connectionStringMatch: prefilter "://", validate a window (scheme + URL).
func connectionStringMatch(text string) [][2]int {
	match := regexMatcher(connStrRe)
	var spans [][2]int
	start := 0
	for {
		i := strings.Index(text[start:], "://")
		if i < 0 {
			break
		}
		i += start
		wStart := i - 12 // longest scheme is "mongodb+srv" (11 chars)
		if wStart < 0 {
			wStart = 0
		}
		wEnd := i + 120
		if wEnd > len(text) {
			wEnd = len(text)
		}
		for _, span := range match(text[wStart:wEnd]) {
			spans = append(spans, [2]int{wStart + span[0], wStart + span[1]})
		}
		start = i + 1
	}
	return dedupeSpans(spans)
}

// ── PII ──────────────────────────────────────────────────────────────

// emailMatch: prefilter '@', expand local part and domain, require a
// dot-separated TLD of 2+ letters.
func emailMatch(text string) [][2]int {
	var spans [][2]int
	for i := 0; i < len(text); i++ {
		if text[i] != '@' {
			continue
		}
		s := i
		for s > 0 && isEmailLocal(text[s-1]) {
			s--
		}
		if s == i {
			continue // empty local part
		}
		e := i + 1
		for e < len(text) && (isEmailLocal(text[e]) || text[e] == '.') {
			e++
		}
		domain := text[i+1 : e]
		dot := strings.LastIndexByte(domain, '.')
		if dot < 1 || len(domain)-dot-1 < 2 {
			continue
		}
		tldOK := true
		for k := dot + 1; k < len(domain); k++ {
			if !isLetter(domain[k]) {
				tldOK = false
				break
			}
		}
		if !tldOK {
			continue
		}
		spans = append(spans, [2]int{s, e})
		i = e - 1
	}
	return spans
}

// phoneMatch: single pass; at each '+' or digit, try the international or
// US shape. Manual parsing avoids the alternation-heavy regex (which falls
// off the regexp fast path).
func phoneMatch(text string) [][2]int {
	var spans [][2]int
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c != '+' && !isDigit(c) {
			continue
		}
		var end int
		if c == '+' {
			end = parseIntlPhone(text, i)
			if end < 0 {
				end = parseUSPhone(text, i)
			}
		} else {
			end = parseUSPhone(text, i)
		}
		if end < 0 {
			continue
		}
		if i > 0 && (isDigit(text[i-1]) || (c != '+' && isWordByte(text[i-1]))) {
			continue
		}
		if end < len(text) && isWordByte(text[end]) {
			continue
		}
		spans = append(spans, [2]int{i, end})
		i = end - 1
	}
	return spans
}

// parseUSPhone parses [country][area][sep]ddd[sep]ddd[sep]dddd starting at i
// and returns the end offset, or -1.
func parseUSPhone(text string, i int) int {
	n := len(text)
	j := i
	if j < n && text[j] == '+' {
		j++
		d := 0
		for j < n && isDigit(text[j]) && d < 3 {
			j++
			d++
		}
		if d == 0 {
			return -1
		}
		if j < n && isPhoneSep(text[j]) {
			j++
		}
	}
	if j < n && text[j] == '(' {
		if j+4 < n && isDigit(text[j+1]) && isDigit(text[j+2]) && isDigit(text[j+3]) && text[j+4] == ')' {
			j += 5
		} else {
			return -1
		}
	} else {
		if j+3 > n || !isDigit(text[j]) || !isDigit(text[j+1]) || !isDigit(text[j+2]) {
			return -1
		}
		j += 3
	}
	if j >= n || !isPhoneSep(text[j]) {
		return -1
	}
	j++
	if j+3 > n || !isDigit(text[j]) || !isDigit(text[j+1]) || !isDigit(text[j+2]) {
		return -1
	}
	j += 3
	if j >= n || !isPhoneSep(text[j]) {
		return -1
	}
	j++
	if j+4 > n || !isDigit(text[j]) || !isDigit(text[j+1]) || !isDigit(text[j+2]) || !isDigit(text[j+3]) {
		return -1
	}
	j += 4
	return j
}

// parseIntlPhone parses +cc[sep]dddd… (4-14 digits) starting at i.
func parseIntlPhone(text string, i int) int {
	n := len(text)
	j := i + 1 // skip '+'
	d := 0
	for j < n && isDigit(text[j]) && d < 3 {
		j++
		d++
	}
	if d == 0 {
		return -1
	}
	if j < n && isPhoneSep(text[j]) {
		j++
	}
	d = 0
	for j < n && isDigit(text[j]) && d < 14 {
		j++
		d++
	}
	if d < 4 {
		return -1
	}
	return j
}

// ssnMatch: ddd-dd-dddd (11 chars), word-bounded.
func ssnMatch(text string) [][2]int {
	var spans [][2]int
	for i := 0; i+11 <= len(text); i++ {
		if !isDigit(text[i]) || !isDigit(text[i+1]) || !isDigit(text[i+2]) ||
			text[i+3] != '-' ||
			!isDigit(text[i+4]) || !isDigit(text[i+5]) ||
			text[i+6] != '-' ||
			!isDigit(text[i+7]) || !isDigit(text[i+8]) || !isDigit(text[i+9]) || !isDigit(text[i+10]) {
			continue
		}
		if i > 0 && isWordByte(text[i-1]) {
			continue
		}
		if i+11 < len(text) && isWordByte(text[i+11]) {
			continue
		}
		spans = append(spans, [2]int{i, i + 11})
	}
	return spans
}

// creditCardMatch: 13-19 digits with optional single ' '/'-' separators,
// Luhn-validated, word-bounded.
func creditCardMatch(text string) [][2]int {
	var spans [][2]int
	i := 0
	for i < len(text) {
		if !isDigit(text[i]) {
			i++
			continue
		}
		start := i
		digits := 0
		j := i
		for j < len(text) {
			if isDigit(text[j]) {
				digits++
				j++
				continue
			}
			if (text[j] == ' ' || text[j] == '-') && j+1 < len(text) && isDigit(text[j+1]) {
				j++ // consume the separator
				continue
			}
			break
		}
		for j > start && (text[j-1] == ' ' || text[j-1] == '-') {
			j-- // trim trailing separator
		}
		if digits >= 13 && digits <= 19 &&
			(start == 0 || !isWordByte(text[start-1])) &&
			(j == len(text) || !isWordByte(text[j])) {
			var sb strings.Builder
			sb.Grow(digits)
			for k := start; k < j; k++ {
				if isDigit(text[k]) {
					sb.WriteByte(text[k])
				}
			}
			if luhnValid(sb.String()) {
				spans = append(spans, [2]int{start, j})
			}
		}
		if j > i {
			i = j
		} else {
			i++
		}
	}
	return spans
}

// ibanMatch: [A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}, mod-97-validated.
func ibanMatch(text string) [][2]int {
	var spans [][2]int
	for i := 0; i+15 <= len(text); i++ {
		if !isUpper(text[i]) || !isUpper(text[i+1]) || !isDigit(text[i+2]) || !isDigit(text[i+3]) {
			continue
		}
		j := i + 4
		for j < len(text) && j-i < 34 && isUpperAlnum(text[j]) {
			j++
		}
		if j-i < 15 || j-i > 34 {
			continue
		}
		if i > 0 && isUpperAlnum(text[i-1]) {
			continue
		}
		if j < len(text) && isUpperAlnum(text[j]) {
			continue
		}
		if validIBAN(text[i:j]) {
			spans = append(spans, [2]int{i, j})
		}
		i = j - 1
	}
	return spans
}

// ipMatch: four dot-separated octets of 1-3 digits each <= 255.
func ipMatch(text string) [][2]int {
	var spans [][2]int
	for i := 0; i < len(text); i++ {
		if !isDigit(text[i]) {
			continue
		}
		j := i
		ok := true
		for octet := 0; octet < 4; octet++ {
			dStart := j
			val := 0
			for j < len(text) && isDigit(text[j]) && j-dStart < 3 {
				val = val*10 + int(text[j]-'0')
				j++
			}
			if j == dStart || val > 255 {
				ok = false
				break
			}
			if octet < 3 {
				if j >= len(text) || text[j] != '.' {
					ok = false
					break
				}
				j++
			}
		}
		if !ok {
			continue
		}
		if i > 0 && (isDigit(text[i-1]) || text[i-1] == '.') {
			continue
		}
		if j < len(text) && (isDigit(text[j]) || text[j] == '.') {
			continue
		}
		spans = append(spans, [2]int{i, j})
		i = j - 1
	}
	return spans
}
