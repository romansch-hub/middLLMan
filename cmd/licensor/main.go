// Command licensor is the vendor tool for generating key pairs and issuing
// enterprise licenses.
//
// Usage:
//
//	licensor init                          # generate a new Ed25519 key pair
//	licensor issue --customer "Acme" --email billing@acme.com \
//	    --expires 2027-12-31 --features sso,personal_keys --key licensor.key
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/romansch-hub/middLLMan/internal/license"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: licensor <init|issue> [flags]")
		os.Exit(1)
	}
	switch os.Args[1] {
	case "init":
		cmdInit()
	case "issue":
		cmdIssue(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q (expected init or issue)\n", os.Args[1])
		os.Exit(1)
	}
}

// cmdInit generates a new Ed25519 key pair, writes the private key to
// licensor.key (0600), and prints the public key for embedding in the binary.
func cmdInit() {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fatal("generate key: %v", err)
	}
	privB64 := base64.StdEncoding.EncodeToString(priv)
	if err := os.WriteFile("licensor.key", []byte(privB64+"\n"), 0o600); err != nil {
		fatal("write licensor.key: %v", err)
	}
	fmt.Printf("Private key written to licensor.key (keep secret!)\n")
	fmt.Printf("Embed this public key in internal/license/pubkey.go:\n\n")
	fmt.Printf("  const vendorPublicKeyB64 = %q\n", base64.StdEncoding.EncodeToString(pub))
}

// cmdIssue signs a license with the private key and prints the license string.
func cmdIssue(args []string) {
	fs := flag.NewFlagSet("issue", flag.ExitOnError)
	customer := fs.String("customer", "", "customer name")
	email := fs.String("email", "", "customer billing email")
	expires := fs.String("expires", "", "expiry date (YYYY-MM-DD)")
	features := fs.String("features", "sso,personal_keys", "comma-separated feature list")
	keyFile := fs.String("key", "licensor.key", "path to the vendor private key")
	edition := fs.String("edition", "enterprise", "license edition")
	fs.Parse(args)

	if *customer == "" || *expires == "" {
		fatal("--customer and --expires are required")
	}
	exp, err := time.Parse("2006-01-02", *expires)
	if err != nil {
		fatal("invalid --expires date (use YYYY-MM-DD): %v", err)
	}

	privRaw, err := os.ReadFile(*keyFile)
	if err != nil {
		fatal("read key file: %v", err)
	}
	privBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(privRaw)))
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		fatal("invalid private key file (expected base64-encoded Ed25519 private key)")
	}

	featList := []string{}
	for _, f := range strings.Split(*features, ",") {
		if f = strings.TrimSpace(f); f != "" {
			featList = append(featList, f)
		}
	}

	p := &license.Payload{
		Customer:      *customer,
		CustomerEmail: *email,
		Edition:       *edition,
		IssuedAt:      time.Now().UTC(),
		ExpiresAt:     exp.Add(24*time.Hour - time.Second).UTC(), // end of day
		Features:      featList,
	}

	lic, err := license.Sign(p, ed25519.PrivateKey(privBytes))
	if err != nil {
		fatal("sign license: %v", err)
	}

	// Print the payload as JSON for reference, then the license string.
	payloadJSON, _ := json.MarshalIndent(p, "", "  ")
	fmt.Printf("License payload:\n%s\n\n", payloadJSON)
	fmt.Printf("License string (set via MLLM_LICENSE or MLLM_LICENSE_FILE):\n%s\n", lic)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "licensor: "+format+"\n", args...)
	os.Exit(1)
}
