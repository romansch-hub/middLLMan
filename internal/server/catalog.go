package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/romansch-hub/middLLMan/internal/crypto"
)

// This file implements the v2 unified model catalog (milestone 7,
// docs/plan-v2-guardrails.md): one admin endpoint listing every upstream
// with its risk/quarantine flags and the models it serves. Models come from
// two sources, merged per upstream:
//
//   - live: a GET <base_url>/v1/models per upstream (parallel, 3s timeout);
//     many LLM APIs do not implement /v1/models, so a failure is reported
//     per upstream, not fatal;
//   - observed: the model names the proxy has seen in traffic, kept in a
//     bounded in-memory registry (modelRegistry) — these show even when the
//     upstream does not implement /v1/models.

// modelRegistryCap bounds the distinct model names remembered per upstream.
const modelRegistryCap = 1000

// modelRegistry records the distinct model names observed per upstream in
// proxied traffic. Bounded (modelRegistryCap per upstream); once full, new
// names are dropped.
type modelRegistry struct {
	mu         sync.Mutex
	byUpstream map[int64]map[string]struct{}
}

func newModelRegistry() *modelRegistry {
	return &modelRegistry{byUpstream: map[int64]map[string]struct{}{}}
}

// observe records one sighting of model on upstreamID.
func (r *modelRegistry) observe(upstreamID int64, model string) {
	if model == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	set, ok := r.byUpstream[upstreamID]
	if !ok {
		set = map[string]struct{}{}
		r.byUpstream[upstreamID] = set
	}
	if len(set) < modelRegistryCap {
		set[model] = struct{}{}
	}
}

// list returns the observed model names for an upstream, sorted.
func (r *modelRegistry) list(upstreamID int64) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	set := r.byUpstream[upstreamID]
	out := make([]string, 0, len(set))
	for m := range set {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

// catalogModel is one model in the unified catalog.
type catalogModel struct {
	ID string `json:"id"`
	// Observed is true when the model was seen in proxied traffic (as
	// opposed to only listed by the upstream's /v1/models).
	Observed bool `json:"observed"`
}

// catalogUpstream is one upstream's catalog entry.
type catalogUpstream struct {
	ID          int64          `json:"id"`
	Name        string         `json:"name"`
	Quarantined bool           `json:"quarantined"`
	RiskScore   *int           `json:"risk_score"`
	RiskNotes   *string        `json:"risk_notes"`
	Models      []catalogModel `json:"models"`
	// LiveFetch is true when the upstream's /v1/models answered; FetchError
	// carries the failure reason otherwise.
	LiveFetch  bool   `json:"live_fetch"`
	FetchError string `json:"fetch_error,omitempty"`
}

// catalogFetchTimeout bounds one upstream's /v1/models call.
const catalogFetchTimeout = 3 * time.Second

// catalogClient fetches /v1/models from upstreams (separate from proxyClient:
// a bounded timeout — an admin page load must not hang on a dead upstream).
var catalogClient = &http.Client{Timeout: catalogFetchTimeout}

// modelCatalog serves GET /api/admin/catalog/models.
func (s *Server) modelCatalog(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT id, name, base_url, api_key_encrypted, quarantined, risk_score, risk_notes
		 FROM upstream_servers ORDER BY id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()
	type upstreamRow struct {
		id       int64
		name     string
		baseURL  string
		apiKey   *string
		quar     bool
		risk     *int
		riskNote *string
	}
	var upstreams []upstreamRow
	for rows.Next() {
		var u upstreamRow
		if err := rows.Scan(&u.id, &u.name, &u.baseURL, &u.apiKey, &u.quar, &u.risk, &u.riskNote); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		upstreams = append(upstreams, u)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	// Live-fetch /v1/models from every upstream in parallel.
	live := make([][]string, len(upstreams))
	liveErr := make([]string, len(upstreams))
	var wg sync.WaitGroup
	for i := range upstreams {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			models, err := s.fetchUpstreamModels(r.Context(), upstreams[i].baseURL, upstreams[i].apiKey)
			if err != nil {
				liveErr[i] = err.Error()
				return
			}
			live[i] = models
		}(i)
	}
	wg.Wait()

	out := make([]catalogUpstream, 0, len(upstreams))
	for i, u := range upstreams {
		observed := s.models.list(u.id)
		seen := map[string]bool{}
		entry := catalogUpstream{
			ID: u.id, Name: u.name, Quarantined: u.quar,
			RiskScore: u.risk, RiskNotes: u.riskNote,
			Models:     []catalogModel{},
			LiveFetch:  liveErr[i] == "",
			FetchError: liveErr[i],
		}
		// Live models first (sorted), then observed-only models.
		liveModels := append([]string(nil), live[i]...)
		sort.Strings(liveModels)
		for _, m := range liveModels {
			if seen[m] {
				continue
			}
			seen[m] = true
			entry.Models = append(entry.Models, catalogModel{ID: m})
		}
		for _, m := range observed {
			if seen[m] {
				continue
			}
			seen[m] = true
			entry.Models = append(entry.Models, catalogModel{ID: m, Observed: true})
		}
		out = append(out, entry)
	}
	writeJSON(w, http.StatusOK, map[string]any{"upstreams": out})
}

// fetchUpstreamModels queries one upstream's /v1/models and returns the
// model IDs (nil on any failure — the caller records the error).
func (s *Server) fetchUpstreamModels(ctx context.Context, baseURL string, apiKeyEncrypted *string) ([]string, error) {
	var apiKey string
	if apiKeyEncrypted != nil {
		dec, err := crypto.Decrypt(s.cfg.EncryptionKey, *apiKeyEncrypted)
		if err != nil {
			return nil, fmt.Errorf("decrypt api key: %w", err)
		}
		apiKey = dec
	}
	ctx, cancel := context.WithTimeout(ctx, catalogFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/models", nil)
	if err != nil {
		return nil, err
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := catalogClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream returned %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode /v1/models: %w", err)
	}
	out := make([]string, 0, len(list.Data))
	for _, m := range list.Data {
		if m.ID != "" {
			out = append(out, m.ID)
		}
	}
	return out, nil
}
