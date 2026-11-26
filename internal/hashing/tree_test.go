package hashing

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDirectoryIgnoresTimestampsButTracksContentAndMode(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "x")
	if e := os.WriteFile(p, []byte("same"), 0644); e != nil {
		t.Fatal(e)
	}
	a, e := Directory(d)
	if e != nil {
		t.Fatal(e)
	}
	os.Chtimes(p, aTime(), aTime())
	b, e := Directory(d)
	if e != nil {
		t.Fatal(e)
	}
	if a.SHA256 != b.SHA256 {
		t.Fatal("timestamp changed tree hash")
	}
	os.WriteFile(p, []byte("diff"), 0644)
	c, e := Directory(d)
	if e != nil {
		t.Fatal(e)
	}
	if a.SHA256 == c.SHA256 {
		t.Fatal("content change not detected")
	}
}
func aTime() (t time.Time) { return time.Unix(1, 0) }

func TestDirectoryAlsoHashesSingleFileOutput(t *testing.T) {
	p := filepath.Join(t.TempDir(), "artifact.bin")
	if err := os.WriteFile(p, []byte("artifact"), 0755); err != nil {
		t.Fatal(err)
	}
	tree, err := Directory(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(tree.Files) != 1 || tree.Files[0].Path != "artifact.bin" || tree.Bytes != 8 {
		t.Fatalf("unexpected single-file tree: %#v", tree)
	}
}

func TestDirectoryTracksExecutableMode(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "tool")
	if err := os.WriteFile(p, []byte("same"), 0644); err != nil {
		t.Fatal(err)
	}
	a, err := Directory(d)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(p, 0755); err != nil {
		t.Fatal(err)
	}
	b, err := Directory(d)
	if err != nil {
		t.Fatal(err)
	}
	if a.SHA256 == b.SHA256 {
		t.Fatal("mode change not included in tree hash")
	}
	if a.Files[0].Mode == b.Files[0].Mode {
		t.Fatal("mode missing from manifest")
	}
}
