package diff

import (
	"archive/zip"
	"github.com/reprobe-dev/reprobe/internal/hashing"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCompareReportsAddedRemovedAndChanged(t *testing.T) {
	a := hashing.Tree{Files: []hashing.File{{Path: "a", SHA256: "1"}, {Path: "b", SHA256: "2"}}}
	b := hashing.Tree{Files: []hashing.File{{Path: "a", SHA256: "3"}, {Path: "c", SHA256: "4"}}}
	r := Compare(a, b, "/not-used", "/not-used")
	if r.Equal || len(r.Changes) != 3 {
		t.Fatalf("unexpected diff: %#v", r)
	}
}

func TestZipInspectorExplainsMetadataDrift(t *testing.T) {
	left, right := t.TempDir(), t.TempDir()
	writeZip := func(path string, stamp time.Time) {
		f, e := os.Create(path)
		if e != nil {
			t.Fatal(e)
		}
		w := zip.NewWriter(f)
		h := &zip.FileHeader{Name: "payload.txt", Method: zip.Store}
		h.SetModTime(stamp)
		entry, e := w.CreateHeader(h)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = entry.Write([]byte("same payload")); e != nil {
			t.Fatal(e)
		}
		if e = w.Close(); e != nil {
			t.Fatal(e)
		}
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
	}
	a, b := filepath.Join(left, "bundle.zip"), filepath.Join(right, "bundle.zip")
	writeZip(a, time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
	writeZip(b, time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC))
	ta, e := hashing.Directory(a)
	if e != nil {
		t.Fatal(e)
	}
	tb, e := hashing.Directory(b)
	if e != nil {
		t.Fatal(e)
	}
	r := Compare(ta, tb, a, b)
	if r.Equal || len(r.Changes) != 1 {
		t.Fatalf("expected one archive change: %#v", r)
	}
	if len(r.Changes[0].Details) == 0 || !strings.Contains(r.Changes[0].Details[0], "metadata differs") {
		t.Fatalf("expected metadata diagnosis: %#v", r.Changes[0])
	}
}

func TestCompareDetectsModeOnlyDifference(t *testing.T) {
	a := hashing.Tree{Files: []hashing.File{{Path: "bin/tool", Kind: "file", Mode: 0644, SHA256: "abc", Size: 3}}}
	b := hashing.Tree{Files: []hashing.File{{Path: "bin/tool", Kind: "file", Mode: 0755, SHA256: "abc", Size: 3}}}
	r := Compare(a, b, "/unused", "/unused")
	if r.Equal || len(r.Changes) != 1 || r.Changes[0].Kind != "metadata" {
		t.Fatalf("mode drift not explained: %#v", r)
	}
}
