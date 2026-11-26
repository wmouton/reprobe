package attest

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSignedAttestationVerifiesAndDetectsTampering(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := Payload{Schema: "https://reprobe.dev/attestation/v1", Tool: "test", CreatedAt: time.Unix(1, 0).UTC(), Reproducible: true}
	r, err := New(p, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "attestation.json")
	if err = Write(path, r); err != nil {
		t.Fatal(err)
	}
	if err = VerifyReproducible(path); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var changed Record
	if err = json.Unmarshal(b, &changed); err != nil {
		t.Fatal(err)
	}
	changed.Payload.Tool = "tampered"
	b, err = json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err = Verify(path); err == nil {
		t.Fatal("tampered payload unexpectedly verified")
	}
}

func TestTrustedKeyAndDivergencePolicy(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := Payload{Schema: "https://reprobe.dev/attestation/v1", Tool: "test", CreatedAt: time.Unix(2, 0).UTC(), Reproducible: false}
	r, err := New(p, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "attestation.json")
	if err = Write(path, r); err != nil {
		t.Fatal(err)
	}
	if err = Verify(path); err != nil {
		t.Fatal(err)
	}
	if err = VerifyReproducible(path); err == nil {
		t.Fatal("divergent result should not pass release verification")
	}
	trusted := filepath.Join(t.TempDir(), "trusted.pub")
	if err = os.WriteFile(trusted, []byte(hex.EncodeToString(pub)), 0600); err != nil {
		t.Fatal(err)
	}
	if err = VerifyTrusted(path, trusted); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(trusted, []byte(hex.EncodeToString(otherPub)), 0600); err != nil {
		t.Fatal(err)
	}
	if err = VerifyTrusted(path, trusted); err == nil {
		t.Fatal("untrusted signer key should be rejected")
	}
}
