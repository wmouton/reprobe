package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/reprobe-dev/reprobe/internal/diff"
	"github.com/reprobe-dev/reprobe/internal/hashing"
)

type Builder struct {
	ID           string `json:"id"`
	Store        string `json:"store"`
	Host         string `json:"host,omitempty"`
	OutputPath   string `json:"output_path"`
	OutputSHA256 string `json:"output_sha256"`
	Files        int    `json:"files"`
	Bytes        int64  `json:"bytes"`
}
type Payload struct {
	BuilderIndependence      string      `json:"builder_independence"`
	Schema                   string      `json:"schema"`
	Tool                     string      `json:"tool"`
	CreatedAt                time.Time   `json:"created_at"`
	Flake                    string      `json:"flake"`
	SourceStorePath          string      `json:"source_store_path"`
	DerivationPath           string      `json:"derivation_path"`
	Attribute                string      `json:"attribute"`
	LockSHA256               string      `json:"flake_lock_sha256"`
	Platform                 string      `json:"platform"`
	NetworkDisabled          bool        `json:"network_disabled_during_build"`
	NetworkIsolationVerified bool        `json:"network_isolation_verified"`
	NetworkIsolationEvidence string      `json:"network_isolation_evidence"`
	SandboxRequired          bool        `json:"nix_sandbox_required"`
	Builders                 []Builder   `json:"builders"`
	Reproducible             bool        `json:"reproducible"`
	Diff                     diff.Report `json:"diff"`
}
type Signature struct {
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
	Value     string `json:"value"`
}
type Record struct {
	Payload   Payload    `json:"payload"`
	Signature *Signature `json:"signature,omitempty"`
}

func New(p Payload, private ed25519.PrivateKey) (Record, error) {
	r := Record{Payload: p}
	if len(private) > 0 {
		b, err := json.Marshal(p)
		if err != nil {
			return r, err
		}
		sig := ed25519.Sign(private, b)
		r.Signature = &Signature{Algorithm: "ed25519", PublicKey: hex.EncodeToString(private.Public().(ed25519.PublicKey)), Value: hex.EncodeToString(sig)}
	}
	return r, nil
}
func Write(path string, r Record) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err = os.MkdirAll(filepathDir(path), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepathDir(path), ".attestation-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err = tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
func Verify(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var r Record
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&r); err != nil {
		return err
	}
	if err = dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("attestation contains trailing JSON data")
	}
	if r.Payload.Schema != "https://reprobe.dev/attestation/v1" {
		return fmt.Errorf("unsupported attestation schema %q", r.Payload.Schema)
	}
	if r.Signature == nil {
		return fmt.Errorf("attestation is unsigned")
	}
	if r.Signature.Algorithm != "ed25519" {
		return fmt.Errorf("unsupported signature algorithm %q", r.Signature.Algorithm)
	}
	pub, err := hex.DecodeString(r.Signature.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid Ed25519 public key")
	}
	sig, err := hex.DecodeString(r.Signature.Value)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid signature encoding")
	}
	msg, err := json.Marshal(r.Payload)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return fmt.Errorf("signature verification failed")
	}
	return nil
}
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(b), nil
	}
	if len(b) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(b), nil
	}
	trimmed := strings.TrimSpace(string(b))
	decoded, e := hex.DecodeString(trimmed)
	if e != nil {
		return nil, fmt.Errorf("signing key must be a raw 32-byte seed, 64-byte private key, or hex-encoded equivalent")
	}
	if len(decoded) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(decoded), nil
	}
	if len(decoded) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(decoded), nil
	}
	return nil, fmt.Errorf("signing key must be a raw 32-byte seed, 64-byte private key, or hex-encoded equivalent")
}
func GenerateKey() (ed25519.PrivateKey, error) {
	_, k, e := ed25519.GenerateKey(rand.Reader)
	return k, e
}
func FileSHA256(path string) (string, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return "", e
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}
func TreeBuilder(id, store, out string, t hashing.Tree, host string) Builder {
	return Builder{ID: id, Store: store, Host: host, OutputPath: out, OutputSHA256: t.SHA256, Files: len(t.Files), Bytes: t.Bytes}
}
func filepathDir(p string) string {
	i := strings.LastIndexAny(p, "/\\")
	if i < 0 {
		return "."
	}
	if i == 0 {
		return p[:1]
	}
	return p[:i]
}

func VerifyTrusted(path, trustedKeyPath string) error {
	if err := Verify(path); err != nil {
		return err
	}
	raw, err := os.ReadFile(trustedKeyPath)
	if err != nil {
		return err
	}
	if len(raw) != ed25519.PublicKeySize {
		decoded, e := hex.DecodeString(strings.TrimSpace(string(raw)))
		if e != nil {
			return fmt.Errorf("trusted public key must be 32 raw bytes or 64 hex characters")
		}
		raw = decoded
	}
	if len(raw) != ed25519.PublicKeySize {
		return fmt.Errorf("trusted public key must be 32 raw bytes or 64 hex characters")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var r Record
	if err = json.Unmarshal(data, &r); err != nil {
		return err
	}
	embedded, err := hex.DecodeString(r.Signature.PublicKey)
	if err != nil {
		return err
	}
	if !bytes.Equal(embedded, raw) {
		return fmt.Errorf("attestation signer does not match trusted public key")
	}
	return nil
}

func VerifyReproducible(path string) error {
	if err := Verify(path); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var r Record
	if err = json.Unmarshal(data, &r); err != nil {
		return err
	}
	if !r.Payload.Reproducible {
		return fmt.Errorf("attestation is validly signed but reports divergent outputs")
	}
	return nil
}
