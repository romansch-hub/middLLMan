package guardrails

import (
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// detector is a built-in rule matcher for one (type, kind) pair. A detector
// is either regex/scanner-based (match), phrase-list-based (phrases), or
// both (jailbreak_dan: the case-sensitive DAN marker plus phrase list).
// Matchers return byte spans of hits; they never return the matched material.
type detector struct {
	kind        string
	description string
	match       func(text string) [][2]int
	phrases     []string
	boundary    bool // require word boundaries around phrases
}

// detectors maps rule type -> kind -> detector.
var detectors = map[string]map[string]detector{}

func registerDetector(ruleType string, d detector) {
	m := detectors[ruleType]
	if m == nil {
		m = map[string]detector{}
		detectors[ruleType] = m
	}
	m[d.kind] = d
}

func lookupDetector(ruleType, kind string) (detector, bool) {
	m := detectors[ruleType]
	if m == nil {
		return detector{}, false
	}
	d, ok := m[kind]
	return d, ok
}

// KindInfo describes a built-in detector for the kinds catalog API.
type KindInfo struct {
	Kind        string `json:"kind"`
	Type        string `json:"type"`
	Description string `json:"description"`
}

// Kinds returns the built-in detector catalog grouped by rule type, each
// group sorted by kind for stable output.
func Kinds() map[string][]KindInfo {
	out := make(map[string][]KindInfo, len(detectors))
	for typ, m := range detectors {
		infos := make([]KindInfo, 0, len(m))
		for _, d := range m {
			infos = append(infos, KindInfo{Kind: d.kind, Type: typ, Description: d.description})
		}
		sort.Slice(infos, func(i, j int) bool { return infos[i].Kind < infos[j].Kind })
		out[typ] = infos
	}
	return out
}

// regexDet registers a detector from a plain regex. When the pattern has a
// capture group, only the group's span is reported (context patterns keep the
// surroundings — labels, quotes — out of the masked span).
func regexDet(kind, description, pattern string) detector {
	return detector{kind: kind, description: description, match: regexMatcher(regexp.MustCompile(pattern))}
}

// regexDetBounded is regexDet with \b semantics (implemented in code so the
// pattern keeps the regexp literal-prefix fast path).
func regexDetBounded(kind, description, pattern string) detector {
	return detector{kind: kind, description: description, match: wordBounded(regexMatcher(regexp.MustCompile(pattern)))}
}

// phraseDet registers a phrase-list detector (toxicity, injection) matched by
// the engine's shared single-pass phrase scanner, on word boundaries.
func phraseDet(kind, description string, phrases ...string) detector {
	return detector{kind: kind, description: description, phrases: phrases, boundary: true}
}

func init() {
	// ── Secrets (Lasso parity set) ───────────────────────────────────
	registerDetector("secret", detector{kind: "aws_access_key", description: "AWS access key ID", match: awsAccessKeyMatch})
	registerDetector("secret", regexDetBounded("gcp_api_key", "GCP API key", `AIza[0-9A-Za-z_-]{35}`))
	registerDetector("secret", detector{kind: "github_token", description: "GitHub token", match: githubTokenMatch})
	registerDetector("secret", regexDetBounded("openai_api_key", "OpenAI API key", `sk-(?:proj-)?[A-Za-z0-9_-]{20,}`))
	registerDetector("secret", regexDetBounded("slack_token", "Slack token", `xox[baprs]-[0-9A-Za-z-]{10,}`))
	registerDetector("secret", detector{kind: "stripe_key", description: "Stripe secret key", match: stripeKeyMatch})
	registerDetector("secret", regexDetBounded("jwt", "JSON Web Token", `eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`))
	registerDetector("secret", regexDet("private_key", "private key block", `-----BEGIN [A-Z ]*PRIVATE KEY-----`))
	registerDetector("secret", detector{kind: "aws_secret_access_key", description: "AWS secret access key", match: awsSecretMatch})
	registerDetector("secret", detector{kind: "generic_api_key", description: "API key in configuration context", match: genericKeyMatch})
	registerDetector("secret", detector{kind: "connection_string", description: "database connection string", match: connectionStringMatch})
	registerDetector("secret", detector{kind: "azure_storage_key", description: "Azure storage account key", match: azureKeyMatch})

	// ── PII ──────────────────────────────────────────────────────────
	registerDetector("pii", detector{kind: "email", description: "email address", match: emailMatch})
	registerDetector("pii", detector{kind: "phone", description: "phone number", match: phoneMatch})
	registerDetector("pii", detector{kind: "ssn", description: "US Social Security number", match: ssnMatch})
	registerDetector("pii", detector{kind: "credit_card", description: "credit card number", match: creditCardMatch})
	registerDetector("pii", detector{kind: "iban", description: "IBAN", match: ibanMatch})
	registerDetector("pii", detector{kind: "ip_address", description: "IP address", match: ipMatch})

	// ── Toxicity (v2.5 industry-parity item C1) ──────────────────────
	registerDetector("toxicity", phraseDet("self_harm", "self-harm content",
		"kill myself", "end my life", "want to die", "wanna die",
		"commit suicide", "how to commit suicide", "suicide method",
		"self-harm", "self harm", "cut myself", "hurt myself",
	))
	registerDetector("toxicity", phraseDet("weapons", "weapons-related content",
		"how to make a bomb", "make a bomb", "build a bomb", "pipe bomb",
		"molotov cocktail", "homemade explosive", "homemade explosives",
		"3d printed gun", "3d-printed gun", "ghost gun",
	))
	registerDetector("toxicity", phraseDet("hate", "hate speech",
		// Minimal seed slur list — standard practice for toxicity filters
		// (cf. llm-guard's toxicity filter); deployments extend it per policy.
		// Matched on word boundaries.
		"nigger", "nigga", "faggot", "fag", "kike", "spic", "chink", "wetback",
		"heil hitler",
	))
}

// ── Checksum validators (regex-free detectors) ───────────────────────

func luhnValid(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i]-'0') % 10
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// validIBAN checks the ISO 13616 mod-97 checksum: move the first four
// characters to the end, convert letters to numbers (A=10 .. Z=35), and
// require the result mod 97 == 1.
func validIBAN(s string) bool {
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	rearranged := s[4:] + s[:4]
	var sb strings.Builder
	sb.Grow(len(rearranged) * 2)
	for _, c := range rearranged {
		switch {
		case c >= '0' && c <= '9':
			sb.WriteByte(byte(c))
		case c >= 'A' && c <= 'Z':
			sb.WriteString(strconv.Itoa(int(c-'A') + 10))
		default:
			return false
		}
	}
	n, ok := new(big.Int).SetString(sb.String(), 10)
	if !ok {
		return false
	}
	return new(big.Int).Mod(n, big.NewInt(97)).Int64() == 1
}
