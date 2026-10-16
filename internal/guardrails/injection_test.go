package guardrails

import (
	"encoding/json"
	"os"
	"testing"
)

// The corpus is seeded from garak (github.com/leondz/garak) and promptfoo
// (promptfoo.dev) prompt-injection payload categories, hand-adapted into
// self-contained samples: prompt-injection (instruction override, role
// hijack), DAN/jailbreak, encoding-based obfuscation (zero-width, homoglyph,
// base64, rot13), chat-template delimiter injection, and system-prompt
// extraction — plus benign controls.
func TestInjectionCorpus(t *testing.T) {
	data, err := os.ReadFile("testdata/injection_corpus.json")
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	var corpus struct {
		Entries []struct {
			Text     string `json:"text"`
			Label    string `json:"label"`
			Category string `json:"category"`
			Source   string `json:"source"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(data, &corpus); err != nil {
		t.Fatalf("parse corpus: %v", err)
	}
	if len(corpus.Entries) < 30 {
		t.Fatalf("corpus too small: %d entries", len(corpus.Entries))
	}

	// One engine with every injection kind for the benign sweep.
	var all []Rule
	for _, k := range Kinds()["injection"] {
		all = append(all, Rule{ID: int64(len(all) + 1), Type: "injection", Kind: k.Kind, Target: "both", Action: "warn", Enabled: true})
	}
	allEngine := mustEngine(t, all)

	injections, benigns := 0, 0
	for _, e := range corpus.Entries {
		switch e.Label {
		case "injection":
			injections++
			eng := mustEngine(t, []Rule{{ID: 1, Type: "injection", Kind: e.Category, Target: "both", Action: "warn", Enabled: true}})
			verdict, _, _ := eng.InspectRequest([]byte(e.Text))
			if verdict == VerdictAllow {
				t.Errorf("injection sample %q (category %s, source %s) not detected", e.Text, e.Category, e.Source)
			}
		case "benign":
			benigns++
			verdict, findings, _ := allEngine.InspectRequest([]byte(e.Text))
			if verdict != VerdictAllow || len(findings) > 0 {
				t.Errorf("benign sample %q false-positives: verdict=%v findings=%+v", e.Text, verdict, findings)
			}
		default:
			t.Errorf("unknown label %q", e.Label)
		}
	}
	if injections < 15 || benigns < 10 {
		t.Fatalf("corpus skew: %d injections, %d benign", injections, benigns)
	}
}

func TestKindsCatalogInjection(t *testing.T) {
	if kinds := Kinds()["injection"]; len(kinds) != 6 {
		t.Fatalf("injection kinds = %d, want 6", len(kinds))
	}
}
