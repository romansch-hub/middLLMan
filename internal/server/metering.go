package server

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Usage represents token usage for one proxied request.
type Usage struct {
	PromptTokens     int64
	CompletionTokens int64
	Estimated        bool
}

// Total returns prompt + completion tokens.
func (u Usage) Total() int64 {
	return u.PromptTokens + u.CompletionTokens
}

// recordUsage inserts a usage event into the database. Errors are logged but
// not fatal — metering must never break the proxy. keyID 0 (or an empty
// model) is stored as NULL: red-team runs (v3) meter against a pseudo-owner
// with no virtual key, and old rows predate per-model attribution.
func recordUsage(ctx context.Context, pool *pgxpool.Pool, keyID int64, ownerType string, ownerID int64, upstreamID int64, model string, usage Usage) {
	var modelVal any
	if model != "" {
		modelVal = model
	}
	_, err := pool.Exec(ctx,
		`INSERT INTO usage_events (virtual_key_id, owner_type, owner_id, upstream_server_id,
		   prompt_tokens, completion_tokens, estimated, model)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		nullableID(keyID), ownerType, ownerID, nullableID(upstreamID),
		usage.PromptTokens, usage.CompletionTokens, usage.Estimated, modelVal,
	)
	if err != nil {
		log.Printf("metering: failed to record usage: %v", err)
	}
}

// parseUsageFromResponse extracts the usage field from a non-streaming JSON
// response body. Returns nil if no usage field is present.
func parseUsageFromResponse(body []byte) *Usage {
	var resp struct {
		Usage *struct {
			PromptTokens     int64 `json:"prompt_tokens"`
			CompletionTokens int64 `json:"completion_tokens"`
			TotalTokens      int64 `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.Usage == nil {
		return nil
	}
	return &Usage{
		PromptTokens:     resp.Usage.PromptTokens,
		CompletionTokens: resp.Usage.CompletionTokens,
		Estimated:        false,
	}
}

// estimatePromptTokens estimates prompt tokens from the request body using
// ~4 characters per token (rough heuristic).
func estimatePromptTokens(requestBody []byte) int64 {
	var req struct {
		Messages []struct {
			Content any `json:"content"`
		} `json:"messages"`
		Prompt any `json:"prompt"`
	}
	if err := json.Unmarshal(requestBody, &req); err != nil {
		return 0
	}
	totalChars := 0
	for _, m := range req.Messages {
		switch c := m.Content.(type) {
		case string:
			totalChars += len(c)
		case []any:
			// Multi-modal content: array of parts.
			for _, part := range c {
				if p, ok := part.(map[string]any); ok {
					if text, ok := p["text"].(string); ok {
						totalChars += len(text)
					}
				}
			}
		}
	}
	if s, ok := req.Prompt.(string); ok {
		totalChars += len(s)
	}
	if totalChars == 0 {
		return 0
	}
	return int64(totalChars/4 + 1)
}

// estimateCompletionTokens estimates completion tokens from streamed content
// using ~4 characters per token.
func estimateCompletionTokens(content string) int64 {
	if content == "" {
		return 0
	}
	return int64(len(content)/4 + 1)
}

// sseUsageParser parses SSE events from a streaming response and extracts
// the usage field from the final chunk (when stream_options.include_usage
// is set). It also accumulates completion content for estimation fallback.
type sseUsageParser struct {
	usage          *Usage
	contentChars   int
	buffer         []byte
}

// feed processes a chunk of SSE data. Returns the data to forward to the client
// (unchanged) and updates internal state.
func (p *sseUsageParser) feed(chunk []byte) []byte {
	p.buffer = append(p.buffer, chunk...)
	// Process complete SSE events (separated by \n\n).
	for {
		idx := indexOf(p.buffer, []byte("\n\n"))
		if idx < 0 {
			break
		}
		event := p.buffer[:idx]
		p.buffer = p.buffer[idx+2:]
		p.processEvent(event)
	}
	return chunk
}

// flush processes any remaining buffered data (called at end of stream).
func (p *sseUsageParser) flush() {
	if len(p.buffer) > 0 {
		p.processEvent(p.buffer)
		p.buffer = nil
	}
}

// result returns the final usage, using estimation if no usage field was found.
func (p *sseUsageParser) result(promptEstimate int64) Usage {
	if p.usage != nil {
		return *p.usage
	}
	return Usage{
		PromptTokens:     promptEstimate,
		CompletionTokens: estimateCompletionTokens(strings.Repeat("x", p.contentChars)),
		Estimated:        true,
	}
}

// processEvent parses one SSE event for a usage field or content.
func (p *sseUsageParser) processEvent(event []byte) {
	lines := strings.Split(string(event), "\n")
	for _, line := range lines {
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		data := strings.TrimPrefix(line, "data: ")
		if data == "[DONE]" {
			continue
		}
		var chunk struct {
			Usage *struct {
				PromptTokens     int64 `json:"prompt_tokens"`
				CompletionTokens int64 `json:"completion_tokens"`
			} `json:"usage"`
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
				Text string `json:"text"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			continue
		}
		// Check for usage field (final chunk with include_usage).
		if chunk.Usage != nil && chunk.Usage.PromptTokens > 0 {
			p.usage = &Usage{
				PromptTokens:     chunk.Usage.PromptTokens,
				CompletionTokens: chunk.Usage.CompletionTokens,
				Estimated:        false,
			}
		}
		// Accumulate content for estimation.
		for _, choice := range chunk.Choices {
			p.contentChars += len(choice.Delta.Content) + len(choice.Text)
		}
	}
}

func indexOf(haystack, needle []byte) int {
	for i := 0; i <= len(haystack)-len(needle); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// isStreamingResponse reports whether the response is SSE (text/event-stream).
func isStreamingResponse(contentType string) bool {
	return strings.Contains(contentType, "text/event-stream")
}

// readAllLimited reads up to maxBytes from r. Used for non-streaming responses
// to parse usage before forwarding.
func readAllLimited(r io.Reader, maxBytes int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, maxBytes))
}
