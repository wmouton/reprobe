package build

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/reprobe-dev/reprobe/internal/attest"
	"github.com/reprobe-dev/reprobe/internal/diff"
	"github.com/reprobe-dev/reprobe/internal/hashing"
)

type Config struct {
	Flake, Attribute      string
	Builders              int
	OutputDir, SigningKey string
	KeepWork              bool
	RemoteBuilders        []string
}
type result struct {
	builder   nixBuilder
	path      string
	storePath string
	tree      hashing.Tree
	err       error
}

func Verify(ctx context.Context, c Config) error {
	if c.Builders < 2 {
		return fmt.Errorf("at least two builders are required")
	}
	out, err := filepath.Abs(c.OutputDir)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "reprobe-builders-*")
	if err != nil {
		return err
	}
	if !c.KeepWork {
		defer os.RemoveAll(work)
	}
	roots := make([]string, c.Builders)
	for i := range roots {
		roots[i] = filepath.Join(work, fmt.Sprintf("store-%02d", i+1))
	}
	builders, flakeDir, sourceStorePath, drvPath, err := prepare(ctx, c.Flake, c.Attribute, roots, c.RemoteBuilders)
	if err != nil {
		return err
	}
	lockHash, err := attest.FileSHA256(filepath.Join(flakeDir, "flake.lock"))
	if err != nil {
		return err
	}
	results := make([]result, len(builders))
	var wg sync.WaitGroup
	for i, b := range builders {
		wg.Add(1)
		go func(i int, b nixBuilder) {
			defer wg.Done()
			r := result{builder: b}
			r.path, r.storePath, r.err = b.build(ctx, flakeDir, c.Attribute)
			if r.err == nil {
				r.tree, r.err = hashing.Directory(r.path)
			}
			results[i] = r
		}(i, b)
	}
	wg.Wait()
	for _, r := range results {
		if r.err != nil {
			return fmt.Errorf("%s failed: %w", r.builder.ID, r.err)
		}
	}
	comparison := diff.Compare(results[0].tree, results[1].tree, results[0].path, results[1].path)
	for i := 2; i < len(results); i++ {
		next := diff.Compare(results[0].tree, results[i].tree, results[0].path, results[i].path)
		if !next.Equal {
			comparison.Equal = false
			comparison.Changes = append(comparison.Changes, next.Changes...)
		}
	}
	mode := "same-host-isolated-stores"
	if len(c.RemoteBuilders) > 0 {
		mode = "distinct-remote-builder-hosts"
	}
	networkDisabled, networkVerified := len(c.RemoteBuilders) == 0, false
	networkEvidence := "local Nix sandbox required; sandbox fallback disabled; substitutions disabled; isolation not independently measured"
	if len(c.RemoteBuilders) > 0 {
		networkEvidence = "remote Nix daemon sandbox policy is required but is not independently attested by this controller"
	}
	payload := attest.Payload{BuilderIndependence: mode, Schema: "https://reprobe.dev/attestation/v1", Tool: "reprobe/0.1.0", CreatedAt: time.Now().UTC(), Flake: flakeDir, SourceStorePath: sourceStorePath, DerivationPath: drvPath, Attribute: c.Attribute, LockSHA256: lockHash, Platform: runtime.GOOS + "/" + runtime.GOARCH, NetworkDisabled: networkDisabled, NetworkIsolationVerified: networkVerified, NetworkIsolationEvidence: networkEvidence, SandboxRequired: true, Reproducible: comparison.Equal, Diff: comparison}
	for _, r := range results {
		payload.Builders = append(payload.Builders, attest.TreeBuilder(r.builder.ID, r.builder.URI, r.storePath, r.tree, r.builder.Host))
	}
	var privateKey []byte
	if c.SigningKey != "" {
		k, e := attest.LoadPrivateKey(c.SigningKey)
		if e != nil {
			return fmt.Errorf("load signing key: %w", e)
		}
		privateKey = k
	}
	record, err := attest.New(payload, privateKey)
	if err != nil {
		return err
	}
	if err = attest.Write(filepath.Join(out, "attestation.json"), record); err != nil {
		return fmt.Errorf("write attestation: %w", err)
	}
	report, err := os.Create(filepath.Join(out, "diff.txt"))
	if err != nil {
		return err
	}
	defer report.Close()
	if comparison.Equal {
		fmt.Fprintln(report, "REPRODUCIBLE: all independent builder outputs match.")
	} else {
		fmt.Fprintln(report, "DIVERGENCE: independent builder outputs differ.")
		for _, ch := range comparison.Changes {
			fmt.Fprintf(report, "\n%s [%s]\n  %s\n", ch.Path, ch.Kind, ch.Explanation)
			for _, d := range ch.Details {
				fmt.Fprintf(report, "  - %s\n", d)
			}
		}
	}
	if err = report.Sync(); err != nil {
		return err
	}
	status := "DIVERGENCE"
	if comparison.Equal {
		status = "REPRODUCIBLE"
	}
	fmt.Printf("%s\nAttestation: %s\n", status, filepath.Join(out, "attestation.json"))
	if c.SigningKey == "" {
		fmt.Println("WARNING: attestation is unsigned; provide --signing-key for a verifiable signature.")
	}
	if c.KeepWork {
		fmt.Printf("Builder stores retained at: %s\n", work)
	}
	if !comparison.Equal {
		return fmt.Errorf("outputs diverged; see %s", filepath.Join(out, "diff.txt"))
	}
	return nil
}
