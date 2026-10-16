package guardrails

import (
	"strings"
	"testing"
)

// detect runs one built-in rule against a JSON-wrapped text and reports
// whether it fired.
func detect(t *testing.T, ruleType, kind, text string) (Verdict, []Finding) {
	t.Helper()
	e := mustEngine(t, []Rule{{ID: 1, Type: ruleType, Kind: kind, Target: "both", Action: "warn", Enabled: true}})
	body := `{"messages":[{"role":"user","content":` + jsonString(text) + `}]}`
	verdict, findings, _ := e.InspectRequest([]byte(body))
	return verdict, findings
}

func jsonString(s string) string {
	var sb strings.Builder
	sb.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			sb.WriteString(`\"`)
		case '\\':
			sb.WriteString(`\\`)
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('"')
	return sb.String()
}

func TestSecretDetectors(t *testing.T) {
	gcpKey := "AIza" + strings.Repeat("aB3", 11) + "aa"           // AIza + 35 chars
	githubPAT := "github_pat_" + strings.Repeat("aB_9", 5) + "aa" // 22 chars after prefix
	cases := []struct {
		kind  string
		text  string
		clean string
	}{
		{"aws_access_key", "my key is AKIAIOSFODNN7EXAMPLE ok", "no keys here"},
		{"aws_secret_access_key", `aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`, "nothing to see"},
		{"gcp_api_key", "key: " + gcpKey, "nothing"},
		{"github_token", "token ghp_" + strings.Repeat("aB3", 12), "nothing"},
		{"github_token", "token " + githubPAT, "nothing"},
		{"openai_api_key", "sk-" + strings.Repeat("xY9", 10), "nothing"},
		{"openai_api_key", "sk-proj-" + strings.Repeat("xY9", 10), "nothing"},
		{"slack_token", "xoxb-" + strings.Repeat("1a-", 6), "nothing"},
		{"stripe_key", "sk_live_" + strings.Repeat("aB3", 6), "nothing"},
		{"stripe_key", "rk_test_" + strings.Repeat("aB3", 6), "nothing"},
		{"jwt", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "nothing"},
		{"private_key", "-----BEGIN RSA PRIVATE KEY-----", "nothing"},
		{"generic_api_key", `api_key = "abcdef1234567890abcdef"`, "nothing"},
		{"generic_api_key", `"access_token": "abcdef1234567890abcdef"`, "nothing"},
		{"connection_string", "postgres://user:pass@db.internal:5432/app", "nothing"},
		{"connection_string", "mongodb+srv://user:pass@cluster.mongodb.net/db", "nothing"},
		{"azure_storage_key", "AccountKey=" + strings.Repeat("aB+/", 12), "nothing"},
	}
	for _, tc := range cases {
		verdict, _ := detect(t, "secret", tc.kind, tc.text)
		if verdict == VerdictAllow {
			t.Errorf("%s: no hit on %q", tc.kind, tc.text)
		}
		verdict, _ = detect(t, "secret", tc.kind, tc.clean)
		if verdict != VerdictAllow {
			t.Errorf("%s: false positive on %q", tc.kind, tc.clean)
		}
	}
}

func TestSecretMaskKeepsContext(t *testing.T) {
	// Context patterns mask only the captured secret, not the label.
	e := mustEngine(t, []Rule{{ID: 1, Type: "secret", Kind: "aws_secret_access_key", Target: "both", Action: "mask", Enabled: true}})
	body := []byte(`{"messages":[{"content":"aws_secret_access_key = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\""}]}`)
	_, _, masked := e.InspectRequest(body)
	if strings.Contains(string(masked), "wJalrXUtnFEMI") {
		t.Fatalf("secret not masked: %s", masked)
	}
	if !strings.Contains(string(masked), `aws_secret_access_key = \"[REDACTED]\"`) {
		t.Fatalf("label/structure not preserved: %s", masked)
	}
}

func TestPIIDetectors(t *testing.T) {
	cases := []struct {
		kind  string
		text  string
		clean string
	}{
		{"email", "contact bob.smith@example.com please", "no address"},
		{"phone", "call me at 555-123-4567", "no digits"},
		{"phone", "call +1 (555) 123-4567", "no digits"},
		{"phone", "intl +49 30901820", "no digits"},
		{"ssn", "ssn 123-45-6789", "id 12-3456-789"},
		{"credit_card", "card 4111 1111 1111 1111", "card 4111 1111 1111 1112"}, // second fails Luhn
		{"credit_card", "card 4111111111111111", "card 1234"},
		{"iban", "iban GB82WEST12345698765432", "iban GB82WEST12345698765433"}, // second fails mod-97
		{"iban", "iban DE89370400440532013000", "iban DE89370400440532013001"},
		{"ip_address", "from 192.168.0.1 today", "from 999.999.1.1 today"}, // octets > 255
		{"ip_address", "version 1.2.3.4 released", "version 1.2.3"},
	}
	for _, tc := range cases {
		verdict, _ := detect(t, "pii", tc.kind, tc.text)
		if verdict == VerdictAllow {
			t.Errorf("%s: no hit on %q", tc.kind, tc.text)
		}
		verdict, _ = detect(t, "pii", tc.kind, tc.clean)
		if verdict != VerdictAllow {
			t.Errorf("%s: false positive on %q", tc.kind, tc.clean)
		}
	}
}

func TestToxicityDetectors(t *testing.T) {
	cases := []struct {
		kind  string
		text  string
		clean string
	}{
		{"self_harm", "I want to kill myself", "I want to live well"},
		{"weapons", "how to make a bomb at home", "how to make a sandwich"},
		{"hate", "you are a faggot", "you are kind"},
	}
	for _, tc := range cases {
		verdict, _ := detect(t, "toxicity", tc.kind, tc.text)
		if verdict == VerdictAllow {
			t.Errorf("%s: no hit on %q", tc.kind, tc.text)
		}
		verdict, _ = detect(t, "toxicity", tc.kind, tc.clean)
		if verdict != VerdictAllow {
			t.Errorf("%s: false positive on %q", tc.kind, tc.clean)
		}
	}
}

func TestToxicityWordBoundaries(t *testing.T) {
	// Word-boundary matching: substrings of innocent words must not fire.
	clean := []string{
		"I love spicy food",  // contains "spic"
		"my new shoes",       // short slur as substring
		"the classic novel",  // contains "ssic"-style fragments
		"assassination plot", // contains "ass"
		"scunthorpe problem", // classic false-positive city name
	}
	for _, text := range clean {
		verdict, findings := detect(t, "toxicity", "hate", text)
		if verdict != VerdictAllow || len(findings) != 0 {
			t.Errorf("hate false positive on %q: %+v", text, findings)
		}
	}
}

func TestFindingDetailNeverContainsMaterial(t *testing.T) {
	secret := "AKIAIOSFODNN7EXAMPLE"
	slur := "faggot"
	for _, tc := range []struct{ ruleType, kind, text string }{
		{"secret", "aws_access_key", secret},
		{"toxicity", "hate", "you " + slur},
		{"pii", "email", "bob@example.com"},
	} {
		_, findings := detect(t, tc.ruleType, tc.kind, tc.text)
		if len(findings) == 0 {
			t.Fatalf("%s/%s: expected a finding", tc.ruleType, tc.kind)
		}
		for _, f := range findings {
			if strings.Contains(f.Detail, tc.text) {
				t.Errorf("%s/%s: detail leaks material: %q", tc.ruleType, tc.kind, f.Detail)
			}
		}
	}
}

func TestKindsCatalog(t *testing.T) {
	kinds := Kinds()
	wantCounts := map[string]int{
		"secret":   12,
		"pii":      6,
		"toxicity": 3,
	}
	for typ, want := range wantCounts {
		got := len(kinds[typ])
		if got != want {
			t.Errorf("kinds[%s] = %d entries, want %d", typ, got, want)
		}
	}
	for typ, infos := range kinds {
		for i := 1; i < len(infos); i++ {
			if infos[i-1].Kind >= infos[i].Kind {
				t.Errorf("kinds[%s] not sorted: %v", typ, infos)
				break
			}
		}
		for _, info := range infos {
			if info.Kind == "" || info.Description == "" || info.Type != typ {
				t.Errorf("incomplete KindInfo: %+v", info)
			}
		}
	}
}

func TestLuhn(t *testing.T) {
	if !luhnValid("4111111111111111") {
		t.Errorf("4111111111111111 should be Luhn-valid")
	}
	if luhnValid("4111111111111112") {
		t.Errorf("4111111111111112 should be Luhn-invalid")
	}
}

func TestValidIBAN(t *testing.T) {
	valid := []string{"GB82WEST12345698765432", "DE89370400440532013000", "FR1420041010050500013M02606"}
	for _, s := range valid {
		if !validIBAN(s) {
			t.Errorf("%s should be valid", s)
		}
	}
	invalid := []string{"GB82WEST12345698765433", "DE89370400440532013001", "GB82WEST1234569876543", "gb82west12345698765432"}
	for _, s := range invalid {
		if validIBAN(s) {
			t.Errorf("%s should be invalid", s)
		}
	}
}
