package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/reprobe-dev/reprobe/internal/attest"
	"github.com/reprobe-dev/reprobe/internal/build"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Println("reprobe", version)
	case "attestation":
		if err := verifyAttestation(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "reprobe:", err)
			os.Exit(1)
		}
	case "keygen":
		if err := keygen(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "reprobe:", err)
			os.Exit(1)
		}
	case "verify":
		if err := verify(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "reprobe:", err)
			os.Exit(1)
		}
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Reprobe — independent reproducible-build verifier

Usage:
  reprobe verify [flags]
  reprobe version

Run 'reprobe verify -h' for verification options.
  reprobe attestation verify --file attestation.json
  reprobe keygen --out reprobe.key`)
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	flake := fs.String("flake", ".", "flake directory or reference")
	attr := fs.String("attr", "packages.x86_64-linux.default", "flake output attribute")
	builders := fs.Int("builders", 2, "number of builders (minimum 2; used for local mode)")
	var remoteBuilders stringList
	fs.Var(&remoteBuilders, "remote-builder", "Nix remote builder specification; repeat for each independent SSH host")
	out := fs.String("out", "reprobe-report", "directory for reports and artifacts")
	key := fs.String("signing-key", "", "Ed25519 private key file (32 raw bytes or 64 hex characters)")
	keep := fs.Bool("keep-work", false, "retain isolated Nix store roots for debugging")
	timeout := fs.Duration("timeout", 45*time.Minute, "overall verification timeout (e.g. 45m)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *builders < 2 {
		return fmt.Errorf("at least two builders are required; got %d", *builders)
	}
	if *builders > 8 {
		return fmt.Errorf("builders is capped at 8 to avoid accidental resource exhaustion")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	count := *builders
	if len(remoteBuilders) > 0 {
		count = len(remoteBuilders)
		if count > 8 {
			return fmt.Errorf("remote builder count is capped at 8")
		}
		if count < 2 {
			return fmt.Errorf("at least two --remote-builder values are required")
		}
		if err := validateRemoteBuilders(remoteBuilders); err != nil {
			return err
		}
	}
	cfg := build.Config{Flake: *flake, Attribute: *attr, Builders: count, OutputDir: *out, SigningKey: *key, KeepWork: *keep, RemoteBuilders: remoteBuilders}
	return build.Verify(ctx, cfg)
}

func verifyAttestation(args []string) error {
	if len(args) == 0 || args[0] != "verify" {
		return fmt.Errorf("usage: reprobe attestation verify --file attestation.json")
	}
	fs := flag.NewFlagSet("attestation verify", flag.ContinueOnError)
	file := fs.String("file", "attestation.json", "attestation JSON file")
	trusted := fs.String("trusted-public-key", "", "trusted Ed25519 public key (hex or raw bytes)")
	allowDivergence := fs.Bool("allow-divergence", false, "verify signature without requiring a reproducible result")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *trusted != "" {
		if err := attest.VerifyTrusted(*file, *trusted); err != nil {
			return err
		}
		if !*allowDivergence {
			if err := attest.VerifyReproducible(*file); err != nil {
				return err
			}
		}
	} else if *allowDivergence {
		if err := attest.Verify(*file); err != nil {
			return err
		}
	} else {
		if err := attest.VerifyReproducible(*file); err != nil {
			return err
		}
	}
	if *trusted != "" {
		fmt.Println("SIGNATURE VALID; trusted public key matches")
	} else {
		fmt.Println("SIGNATURE VALID (self-contained key; signer identity is not established)")
	}
	if *allowDivergence {
		fmt.Println("DIVERGENCE STATUS NOT ENFORCED")
	}
	return nil
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "reprobe.key", "private key output path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, err := attest.GenerateKey()
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(*out), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create private key without overwriting: %w", err)
	}
	if _, err = f.Write([]byte(hex.EncodeToString(key.Seed()) + "\n")); err != nil {
		f.Close()
		os.Remove(*out)
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		os.Remove(*out)
		return err
	}
	if err = f.Close(); err != nil {
		os.Remove(*out)
		return err
	}
	pub := key.Public().(ed25519.PublicKey)
	fmt.Printf("Private key: %s\nPublic key (pin this out-of-band): %s\n", *out, hex.EncodeToString(pub))
	return nil
}

type stringList []string

func (s *stringList) String() string     { return fmt.Sprint([]string(*s)) }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }
func validateRemoteBuilders(specs []string) error {
	seen := map[string]bool{}
	for _, spec := range specs {
		if strings.ContainsAny(spec, "\r\n;") {
			return fmt.Errorf("remote builder specification must be a single line without semicolons")
		}
		fields := strings.Fields(spec)
		if len(fields) < 2 {
			return fmt.Errorf("remote builder specification must include an SSH host and system: %q", spec)
		}
		if !strings.HasPrefix(spec, "ssh://") {
			return fmt.Errorf("remote builder must use ssh:// syntax: %q", spec)
		}
		host := strings.TrimPrefix(spec, "ssh://")
		if i := strings.IndexByte(host, ' '); i >= 0 {
			host = host[:i]
		}
		if i := strings.LastIndexByte(host, '@'); i >= 0 {
			host = host[i+1:]
		}
		if host == "" {
			return fmt.Errorf("remote builder has an empty host: %q", spec)
		}
		if seen[host] {
			return fmt.Errorf("remote builder hosts must be distinct; duplicate host %q", host)
		}
		seen[host] = true
	}
	return nil
}
