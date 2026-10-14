// Command mockupstream is a tiny test upstream server for manual proxy testing.
// It echoes the request path, Authorization header, and body as JSON.
// Listens on :9999.
package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var parsed any
		if len(body) > 0 {
			json.Unmarshal(body, &parsed)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Upstream", "mock")
		json.NewEncoder(w).Encode(map[string]any{
			"method": r.Method,
			"path":   r.URL.Path,
			"auth":   r.Header.Get("Authorization"),
			"body":   parsed,
		})
	})
	log.Println("mock upstream listening on :9999")
	log.Fatal(http.ListenAndServe(":9999", mux))
}
