// tresor-verify is a CLI tool for verifying Tresor enclave receipts.
//
// Install:
//
//	go install github.com/tresorhq/attest/go/cmd/tresor-verify@latest
//
// Verify a receipt:
//
//	tresor-verify receipt receipt.json
//
// The receipt is verified end to end: its signature, the trust bundle it
// embeds against the release-root key, the workload manifest, the hardware
// measurement and the upstream attestation outcome. Pass --jwks-url to also
// check the signature against a live key set, and --strict to fail when the
// receipt lacks the material for any of these checks.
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

	jwksURL := fs.String("jwks-url", "", "JWKS endpoint URL; default: use the receipt key listed in the receipt's trust bundle")
	rootKeyPath := fs.String("release-root", "", "Path to release root Ed25519 public key (raw 32 bytes, hex or PEM); default: the key built into this binary")
	strict := fs.Bool("strict", false, "Fail when a check cannot be performed because the receipt lacks the material for it")
	fresh := fs.Bool("fresh", false, "Fail when the receipt's expires_at has passed; by default a receipt is verified as of when it was issued")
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
	releaseRoot, err := loadReleaseRootKey(*rootKeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: load release root: %v\n", err)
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
	opts := []receipts.Option{
		receipts.WithClockSkew(*clockSkew),
		receipts.WithReleaseRoot(releaseRoot),
	}
	if *jwksURL != "" {
		opts = append(opts, receipts.WithJWKSURL(*jwksURL))
	}
	if *strict {
		opts = append(opts, receipts.WithStrict())
	}
	if *fresh {
		opts = append(opts, receipts.WithRequireFresh())
	}
	if *measurement != "" {
		opts = append(opts, receipts.WithExpectedMeasurement(*measurement))
	}
	if *policyHash != "" {
		opts = append(opts, receipts.WithExpectedPolicyHash(*policyHash))
	}

	v := receipts.NewVerifier(opts...)

	result, err := v.VerifyRaw(ctx, data)
	if *jsonOutput {
		out := map[string]any{"status": "verified"}
		if err != nil {
			out["status"] = "failed"
			out["error"] = err.Error()
		}
		if result != nil {
			out["receipt_type"] = result.ReceiptType
			out["jws_kid"] = result.KeyID
			out["checks"] = result.Checks
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(out)
	} else if result != nil {
		printChecks(stdout, result.Checks)
	}
	if err != nil {
		fmt.Fprintf(stderr, "FAIL: %v\n", err)
		if errors.Is(err, receipts.ErrNoVerificationKey) && *jwksURL == "" {
			fmt.Fprintln(stderr, "hint: pass --jwks-url with the endpoint's key set, e.g. https://<api-host>/.well-known/jwks.json")
		}
		return 1
	}
	if !*jsonOutput {
		passed, skipped := 0, 0
		for _, c := range result.Checks {
			switch c.Status {
			case receipts.CheckPassed:
				passed++
			case receipts.CheckSkipped:
				skipped++
			}
		}
		summary := fmt.Sprintf("%d checks passed", passed)
		if skipped > 0 {
			summary += fmt.Sprintf(", %d not performed; --strict fails on these", skipped)
		}
		fmt.Fprintf(stdout, "\nResult:        PASS (%s)\n", summary)
		fmt.Fprintf(stdout, "Receipt type:  %s\n", result.ReceiptType)
		fmt.Fprintf(stdout, "Key ID:        %s\n", result.KeyID)
	}
	return 0
}

// printChecks writes one line per verification step.
func printChecks(w io.Writer, checks []receipts.Check) {
	width := 0
	for _, c := range checks {
		if len(c.Name) > width {
			width = len(c.Name)
		}
	}
	labels := map[receipts.CheckStatus]string{
		receipts.CheckPassed:  "PASS",
		receipts.CheckFailed:  "FAIL",
		receipts.CheckSkipped: "SKIP",
	}
	for _, c := range checks {
		fmt.Fprintf(w, "%s  %-*s  %s\n", labels[c.Status], width, c.Name, c.Detail)
	}
}

func normalizeReceiptInput(data []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return trimmed, nil
	}

	var object struct {
		JWS     string `json:"jws"`
		Receipt string `json:"receipt"`
		ID      string `json:"id"`
	}
	if err := json.Unmarshal(trimmed, &object); err == nil {
		switch {
		case object.JWS != "":
			return trimmed, nil
		case object.Receipt != "":
			return json.Marshal(map[string]string{"jws": object.Receipt, "id": object.ID})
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
