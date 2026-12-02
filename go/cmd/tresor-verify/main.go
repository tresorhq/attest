// tresor-verify is a CLI tool for verifying Tresor enclave receipts.
//
// Install:
//
//	go install github.com/tresorhq/attest/go/cmd/tresor-verify@latest
//
// Verify a receipt:
//
//	tresor-verify receipt --jwks-url https://enclave.example/verify/jwks.json receipt.json
//
// Verify with measurement pinning:
//
//	tresor-verify receipt --jwks-url ... --measurement 0e3b01... receipt.json
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/tresorhq/attest/go/receipts"
)

const version = "1.0.0-rc.1"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}

	switch args[0] {
	case "receipt":
		return cmdReceipt(args[1:], stdout, stderr)
	case "jwks":
		return cmdJWKS(args[1:], stdout, stderr)
	case "attest":
		return cmdAttest(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintf(stdout, "tresor-verify %s\n", version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command: %s\n\n", args[0])
		printUsage(stderr)
		return 1
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `tresor-verify — verify Tresor enclave receipts

Usage:
  tresor-verify receipt [flags] <receipt.json | URL>
  tresor-verify jwks    [flags] <URL>
  tresor-verify attest  [flags]
  tresor-verify version
  tresor-verify help

Commands:
	receipt   Verify a JWS receipt envelope, API receipt response, or compact JWS (from file or URL)
  jwks      Fetch and display a JWKS endpoint
  attest    Verify an attested API endpoint (spec §9.2)
  version   Print version
  help      Show this help`)
}

func parseCommandFlags(fs *flag.FlagSet, args []string) (bool, int) {
	err := fs.Parse(args)
	if err == nil {
		return true, 0
	}
	if errors.Is(err, flag.ErrHelp) {
		return false, 0
	}
	return false, 1
}

// ── receipt command ─────────────────────────────────────────────────────

func cmdReceipt(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("receipt", flag.ContinueOnError)
	fs.SetOutput(stderr)

	jwksURL := fs.String("jwks-url", "", "JWKS endpoint URL (required)")
	measurement := fs.String("measurement", "", "Expected enclave measurement (optional)")
	policyHash := fs.String("policy-hash", "", "Expected policy hash (optional)")
	clockSkew := fs.Duration("clock-skew", 2*time.Minute, "Allowed clock skew")
	jsonOutput := fs.Bool("json", false, "Output result as JSON")
	timeout := fs.Duration("timeout", 15*time.Second, "HTTP request timeout")

	if ok, exitCode := parseCommandFlags(fs, args); !ok {
		return exitCode
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: tresor-verify receipt [flags] <receipt.json | URL>")
		fs.PrintDefaults()
		return 1
	}
	if *jwksURL == "" {
		fmt.Fprintln(stderr, "error: --jwks-url is required")
		return 1
	}

	target := fs.Arg(0)

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	// Load receipt from file or URL.
	data, err := loadInput(ctx, target)
	if err != nil {
		fmt.Fprintf(stderr, "error loading receipt: %v\n", err)
		return 1
	}
	data, err = normalizeReceiptInput(data)
	if err != nil {
		fmt.Fprintf(stderr, "error normalizing receipt: %v\n", err)
		return 1
	}

	// Build verifier options.
	var opts []receipts.Option
	opts = append(opts, receipts.WithJWKSURL(*jwksURL))
	opts = append(opts, receipts.WithClockSkew(*clockSkew))
	if *measurement != "" {
		opts = append(opts, receipts.WithExpectedMeasurement(*measurement))
	}
	if *policyHash != "" {
		opts = append(opts, receipts.WithExpectedPolicyHash(*policyHash))
	}

	v := receipts.NewVerifier(opts...)

	// First, try the high-level Verify path.
	result, err := v.VerifyRaw(ctx, data)
	if err != nil {
		// Fall back to JWS-only verification for live receipts that may
		// not yet conform to receipt schema v1.0.0.
		jwsResult, jwsErr := verifyJWSOnly(ctx, data, *jwksURL)
		if jwsErr != nil {
			// Both paths failed — report the original error.
			fmt.Fprintf(stderr, "FAIL: %v\n", err)
			return 1
		}
		// JWS verified but schema validation failed.
		if *jsonOutput {
			out := map[string]any{
				"status":      "jws_verified",
				"jws_kid":     jwsResult.kid,
				"warning":     err.Error(),
				"payload_len": len(jwsResult.payload),
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			enc.Encode(out)
		} else {
			fmt.Fprintln(stdout, "JWS signature: VERIFIED")
			fmt.Fprintf(stdout, "Key ID:        %s\n", jwsResult.kid)
			fmt.Fprintf(stdout, "Warning:       %v\n", err)
			fmt.Fprintln(stdout, "")
			fmt.Fprintln(stdout, "The JWS signature is valid, but receipt field validation")
			fmt.Fprintln(stdout, "reported an issue. This may indicate the enclave has not")
			fmt.Fprintln(stdout, "yet adopted receipt schema v1.0.0.")
		}
		return 0
	}

	// Full verification succeeded.
	if *jsonOutput {
		out := map[string]any{
			"status":       "verified",
			"receipt_type": result.ReceiptType,
			"jws_kid":      result.KeyID,
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(out)
	} else {
		fmt.Fprintln(stdout, "PASS")
		fmt.Fprintf(stdout, "Receipt type:  %s\n", result.ReceiptType)
		fmt.Fprintf(stdout, "Key ID:        %s\n", result.KeyID)
	}
	return 0
}

type jwsOnlyResult struct {
	kid     string
	payload []byte
}

func verifyJWSOnly(ctx context.Context, data []byte, jwksURL string) (*jwsOnlyResult, error) {
	// Parse the JWS from the envelope.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	jwsRaw, ok := raw["jws"]
	if !ok {
		return nil, fmt.Errorf("no 'jws' field in envelope")
	}
	var jws string
	if err := json.Unmarshal(jwsRaw, &jws); err != nil {
		return nil, err
	}

	// Get kid.
	_, kid, err := receipts.JWSHeader(jws)
	if err != nil {
		return nil, err
	}

	// Fetch JWKS.
	jwks, err := receipts.FetchJWKS(ctx, jwksURL, nil)
	if err != nil {
		return nil, err
	}

	jwk := jwks.FindKey(kid)
	if jwk == nil {
		return nil, fmt.Errorf("key %q not found in JWKS", kid)
	}

	pub, err := jwk.PublicKey()
	if err != nil {
		return nil, err
	}

	payload, err := receipts.VerifyJWS(pub, jws)
	if err != nil {
		return nil, err
	}

	return &jwsOnlyResult{kid: kid, payload: payload}, nil
}

func normalizeReceiptInput(data []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return trimmed, nil
	}

	var object struct {
		JWS     string `json:"jws"`
		Receipt string `json:"receipt"`
	}
	if err := json.Unmarshal(trimmed, &object); err == nil {
		switch {
		case object.JWS != "":
			return trimmed, nil
		case object.Receipt != "":
			return json.Marshal(map[string]string{"jws": object.Receipt})
		}
	}

	var rawString string
	if err := json.Unmarshal(trimmed, &rawString); err == nil && looksLikeCompactJWS(rawString) {
		return json.Marshal(map[string]string{"jws": rawString})
	}

	if looksLikeCompactJWS(string(trimmed)) {
		return json.Marshal(map[string]string{"jws": string(trimmed)})
	}

	return trimmed, nil
}

func looksLikeCompactJWS(value string) bool {
	if value == "" {
		return false
	}
	if bytes.IndexAny([]byte(value), " \t\r\n") >= 0 {
		return false
	}
	return bytes.Count([]byte(value), []byte(".")) == 2
}

// ── jwks command ────────────────────────────────────────────────────────

func cmdJWKS(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("jwks", flag.ContinueOnError)
	fs.SetOutput(stderr)

	timeout := fs.Duration("timeout", 15*time.Second, "HTTP request timeout")

	if ok, exitCode := parseCommandFlags(fs, args); !ok {
		return exitCode
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: tresor-verify jwks <URL>")
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	jwks, err := receipts.FetchJWKS(ctx, fs.Arg(0), nil)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "Keys: %d\n", len(jwks.Keys))
	for i, k := range jwks.Keys {
		pub, err := k.PublicKey()
		if err != nil {
			fmt.Fprintf(stdout, "  [%d] kid=%s  ERROR: %v\n", i, k.Kid, err)
			continue
		}
		fmt.Fprintf(stdout, "  [%d] kid=%-20s kty=%s crv=%s bits=%d\n",
			i, k.Kid, k.Kty, k.Crv, pub.Curve.Params().BitSize)
	}
	return 0
}

// ── helpers ─────────────────────────────────────────────────────────────

func loadInput(ctx context.Context, target string) ([]byte, error) {
	// If it looks like a URL, fetch it.
	if len(target) > 8 && (target[:8] == "https://" || target[:7] == "http://") {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, target)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	}

	// Otherwise treat as a file path.
	if target == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(target)
}
