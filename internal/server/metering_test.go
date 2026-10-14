package server

import (
	"testing"
)

func TestParseUsageFromResponse(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantPrompt int64
		wantComp   int64
		wantNil    bool
	}{
		{
			name:       "valid usage",
			body:       `{"choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`,
			wantPrompt: 10,
			wantComp:   5,
		},
		{
			name:    "no usage field",
			body:    `{"choices":[{"message":{"content":"hi"}}]}`,
			wantNil: true,
		},
		{
			name:    "invalid json",
			body:    `not json`,
			wantNil: true,
		},
		{
			name:       "zero usage",
			body:       `{"usage":{"prompt_tokens":0,"completion_tokens":0}}`,
			wantPrompt: 0,
			wantComp:   0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := parseUsageFromResponse([]byte(tt.body))
			if tt.wantNil {
				if u != nil {
					t.Errorf("expected nil, got %+v", u)
				}
				return
			}
			if u == nil {
				t.Fatal("expected usage, got nil")
			}
			if u.PromptTokens != tt.wantPrompt {
				t.Errorf("PromptTokens = %d, want %d", u.PromptTokens, tt.wantPrompt)
			}
			if u.CompletionTokens != tt.wantComp {
				t.Errorf("CompletionTokens = %d, want %d", u.CompletionTokens, tt.wantComp)
			}
			if u.Estimated {
				t.Error("should not be estimated")
			}
		})
	}
}

func TestEstimatePromptTokens(t *testing.T) {
	tests := []struct {
		name string
		body string
		want int64
	}{
		{
			name: "simple message",
			body: `{"messages":[{"role":"user","content":"Hello, world!"}]}`,
			want: 4, // 13 chars / 4 + 1 = 4
		},
		{
			name: "multiple messages",
			body: `{"messages":[{"role":"user","content":"Hello"},{"role":"assistant","content":"Hi there"}]}`,
			want: 4, // 13 chars / 4 + 1 = 4
		},
		{
			name: "empty body",
			body: `{}`,
			want: 0,
		},
		{
			name: "invalid json",
			body: `not json`,
			want: 0,
		},
		{
			name: "prompt field",
			body: `{"prompt":"Complete this sentence"}`,
			want: 6, // 22 chars / 4 + 1 = 6
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := estimatePromptTokens([]byte(tt.body))
			if got != tt.want {
				t.Errorf("estimatePromptTokens() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestEstimateCompletionTokens(t *testing.T) {
	if got := estimateCompletionTokens(""); got != 0 {
		t.Errorf("empty content: got %d, want 0", got)
	}
	if got := estimateCompletionTokens("Hello world"); got != 3 { // 11/4+1 = 3
		t.Errorf("11 chars: got %d, want 3", got)
	}
}

func TestSSEUsageParser(t *testing.T) {
	t.Run("usage in final chunk", func(t *testing.T) {
		p := &sseUsageParser{}
		p.feed([]byte("data: " + `{"choices":[{"delta":{"content":"Hello"}}]}` + "\n\n"))
		p.feed([]byte("data: " + `{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5}}` + "\n\n"))
		p.feed([]byte("data: [DONE]\n\n"))
		p.flush()
		u := p.result(0)
		if u.PromptTokens != 10 {
			t.Errorf("PromptTokens = %d, want 10", u.PromptTokens)
		}
		if u.CompletionTokens != 5 {
			t.Errorf("CompletionTokens = %d, want 5", u.CompletionTokens)
		}
		if u.Estimated {
			t.Error("should not be estimated")
		}
	})

	t.Run("estimated fallback", func(t *testing.T) {
		p := &sseUsageParser{}
		p.feed([]byte("data: " + `{"choices":[{"delta":{"content":"Hello world, this is a test"}}]}` + "\n\n"))
		p.feed([]byte("data: [DONE]\n\n"))
		p.flush()
		u := p.result(8)
		if !u.Estimated {
			t.Error("should be estimated")
		}
		if u.PromptTokens != 8 {
			t.Errorf("PromptTokens = %d, want 8 (from estimate)", u.PromptTokens)
		}
		if u.CompletionTokens == 0 {
			t.Error("CompletionTokens should be > 0 from content estimation")
		}
	})

	t.Run("partial event buffering", func(t *testing.T) {
		p := &sseUsageParser{}
		p.feed([]byte("data: " + `{"choices":[{"delta":{"content":"Hi"}}`))
		p.feed([]byte("]}\n\n"))
		p.flush()
		u := p.result(5)
		if u.PromptTokens != 5 {
			t.Errorf("PromptTokens = %d, want 5", u.PromptTokens)
		}
		if u.CompletionTokens == 0 {
			t.Error("should have estimated completion tokens")
		}
	})
}

func TestIsStreamingResponse(t *testing.T) {
	if !isStreamingResponse("text/event-stream") {
		t.Error("text/event-stream should be streaming")
	}
	if !isStreamingResponse("text/event-stream; charset=utf-8") {
		t.Error("text/event-stream with charset should be streaming")
	}
	if isStreamingResponse("application/json") {
		t.Error("application/json should not be streaming")
	}
}

func TestUsageTotal(t *testing.T) {
	u := Usage{PromptTokens: 10, CompletionTokens: 5}
	if u.Total() != 15 {
		t.Errorf("Total() = %d, want 15", u.Total())
	}
}
