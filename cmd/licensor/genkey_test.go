package main

// This file is a test helper — run with `go test -run TestGenKey -v ./cmd/licensor/`
// to generate a development key pair and print the public key for embedding.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"testing"
)

func TestGenKey(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping key generation in short mode")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("\n=== DEVELOPMENT KEY PAIR ===\n")
	fmt.Printf("Private key (base64): %s\n", base64.StdEncoding.EncodeToString(priv))
	fmt.Printf("Public key (base64):  %s\n", base64.StdEncoding.EncodeToString(pub))
	fmt.Printf("=== Embed the public key in internal/license/pubkey.go ===\n\n")
}
