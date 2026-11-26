package diff

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/reprobe-dev/reprobe/internal/hashing"
)

type Change struct {
	Path        string   `json:"path"`
	Kind        string   `json:"kind"`
	LeftSHA256  string   `json:"left_sha256,omitempty"`
	RightSHA256 string   `json:"right_sha256,omitempty"`
	Explanation string   `json:"explanation"`
	Details     []string `json:"details,omitempty"`
}
type Report struct {
	Equal   bool     `json:"equal"`
	Changes []Change `json:"changes"`
}

func Compare(left, right hashing.Tree, leftRoot, rightRoot string) Report {
	lm, rm := map[string]hashing.File{}, map[string]hashing.File{}
	for _, f := range left.Files {
		lm[f.Path] = f
	}
	for _, f := range right.Files {
		rm[f.Path] = f
	}
	keys := map[string]bool{}
	for k := range lm {
		keys[k] = true
	}
	for k := range rm {
		keys[k] = true
	}
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	r := Report{Equal: true}
	for _, name := range names {
		a, aok := lm[name]
		b, bok := rm[name]
		if !aok {
			r.Equal = false
			r.Changes = append(r.Changes, Change{Path: name, Kind: "added", RightSHA256: b.SHA256, Explanation: "file exists only in builder B"})
			continue
		}
		if !bok {
			r.Equal = false
			r.Changes = append(r.Changes, Change{Path: name, Kind: "removed", LeftSHA256: a.SHA256, Explanation: "file exists only in builder A"})
			continue
		}
		if a.SHA256 == b.SHA256 && a.Mode == b.Mode && a.Kind == b.Kind && a.Size == b.Size {
			continue
		}
		r.Equal = false
		c := Change{Path: name, Kind: "content", LeftSHA256: a.SHA256, RightSHA256: b.SHA256, Explanation: "file bytes differ"}
		if a.Kind != b.Kind {
			c.Kind = "type"
			c.Explanation = fmt.Sprintf("entry type differs: %s vs %s", a.Kind, b.Kind)
		}
		if a.Kind == b.Kind && a.Mode != b.Mode && a.SHA256 == b.SHA256 {
			c.Kind = "metadata"
			c.Explanation = fmt.Sprintf("file mode differs: %04o vs %04o", a.Mode, b.Mode)
		}
		if a.SHA256 != b.SHA256 && a.Kind == "file" && b.Kind == "file" {
			c.Details = inspect(resolveFilePath(leftRoot, name), resolveFilePath(rightRoot, name))
		}
		r.Changes = append(r.Changes, c)
	}
	return r
}

func inspect(a, b string) []string {
	var details []string
	lower := strings.ToLower(a)
	if strings.HasSuffix(lower, ".zip") {
		if d := compareZip(a, b); len(d) > 0 {
			return d
		}
	}
	if strings.HasSuffix(lower, ".tar") || strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") {
		if d := compareTar(a, b); len(d) > 0 {
			return d
		}
	}
	if f, err := elf.Open(a); err == nil {
		defer f.Close()
		g, e := elf.Open(b)
		if e == nil {
			defer g.Close()
			details = append(details, compareELF(f, g)...)
			if len(details) > 0 {
				return details
			}
		}
	}
	if f, err := pe.Open(a); err == nil {
		defer f.Close()
		g, e := pe.Open(b)
		if e == nil {
			defer g.Close()
			if len(f.Sections) != len(g.Sections) {
				details = append(details, fmt.Sprintf("PE section count differs: %d vs %d", len(f.Sections), len(g.Sections)))
			} else {
				for i, s := range f.Sections {
					if s.Name != g.Sections[i].Name || s.Size != g.Sections[i].Size {
						details = append(details, fmt.Sprintf("PE section %d differs: %s/%d vs %s/%d", i, s.Name, s.Size, g.Sections[i].Name, g.Sections[i].Size))
					}
				}
			}
			if len(details) > 0 {
				return details
			}
		}
	}
	if f, err := macho.Open(a); err == nil {
		defer f.Close()
		g, e := macho.Open(b)
		if e == nil {
			defer g.Close()
			if len(f.Sections) != len(g.Sections) {
				details = append(details, fmt.Sprintf("Mach-O section count differs: %d vs %d", len(f.Sections), len(g.Sections)))
			} else {
				for i, s := range f.Sections {
					if s.Name != g.Sections[i].Name || s.Size != g.Sections[i].Size {
						details = append(details, fmt.Sprintf("Mach-O section %d differs: %s/%d vs %s/%d", i, s.Name, s.Size, g.Sections[i].Name, g.Sections[i].Size))
					}
				}
			}
			if len(details) > 0 {
				return details
			}
		}
	}
	aa, _ := os.ReadFile(a)
	bb, _ := os.ReadFile(b)
	n := len(aa)
	if len(bb) < n {
		n = len(bb)
	}
	i := 0
	for i < n && aa[i] == bb[i] {
		i++
	}
	details = append(details, fmt.Sprintf("first differing byte at offset 0x%x (A=%d bytes, B=%d bytes)", i, len(aa), len(bb)))
	return details
}

func compareELF(a, b *elf.File) []string {
	var out []string
	if len(a.Sections) != len(b.Sections) {
		return []string{fmt.Sprintf("ELF section count differs: %d vs %d", len(a.Sections), len(b.Sections))}
	}
	for i, s := range a.Sections {
		t := b.Sections[i]
		if s.Name != t.Name || s.Size != t.Size || s.Type != t.Type {
			out = append(out, fmt.Sprintf("ELF section %d metadata differs: %s(size=%d,type=%s) vs %s(size=%d,type=%s)", i, s.Name, s.Size, s.Type, t.Name, t.Size, t.Type))
			continue
		}
		x, _ := s.Data()
		y, _ := t.Data()
		if !bytes.Equal(x, y) {
			off := firstDiff(x, y)
			out = append(out, fmt.Sprintf("ELF section %q differs at section offset 0x%x", s.Name, off))
		}
	}
	return out
}
func firstDiff(a, b []byte) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}
func compareZip(a, b string) []string {
	za, e := zip.OpenReader(a)
	if e != nil {
		return nil
	}
	defer za.Close()
	zb, e := zip.OpenReader(b)
	if e != nil {
		return nil
	}
	ma, mb := map[string]*zip.File{}, map[string]*zip.File{}
	orderA, orderB := make([]string, 0, len(za.File)), make([]string, 0, len(zb.File))
	for _, f := range za.File {
		ma[f.Name] = f
		orderA = append(orderA, f.Name)
	}
	for _, f := range zb.File {
		mb[f.Name] = f
		orderB = append(orderB, f.Name)
	}
	keys := map[string]bool{}
	for k := range ma {
		keys[k] = true
	}
	for k := range mb {
		keys[k] = true
	}
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []string
	if !equalStrings(orderA, orderB) {
		out = append(out, "ZIP entry ordering differs")
	}
	for _, n := range names {
		x, xok := ma[n]
		y, yok := mb[n]
		if !xok {
			out = append(out, "ZIP entry added: "+n)
			continue
		}
		if !yok {
			out = append(out, "ZIP entry removed: "+n)
			continue
		}
		if x.CRC32 != y.CRC32 || x.UncompressedSize64 != y.UncompressedSize64 {
			out = append(out, fmt.Sprintf("ZIP entry %q content differs (CRC %08x vs %08x)", n, x.CRC32, y.CRC32))
			continue
		}
		if x.Modified != y.Modified || x.Method != y.Method {
			out = append(out, fmt.Sprintf("ZIP entry %q metadata differs (timestamp or compression method)", n))
		}
	}
	return out
}

func compareTar(a, b string) []string {
	read := func(path string) (map[string]string, map[string]string, []string, error) {
		f, e := os.Open(path)
		if e != nil {
			return nil, nil, nil, e
		}
		defer f.Close()
		var src io.Reader = f
		if strings.HasSuffix(strings.ToLower(path), ".gz") || strings.HasSuffix(strings.ToLower(path), ".tgz") {
			gz, e := gzip.NewReader(f)
			if e != nil {
				return nil, nil, nil, e
			}
			defer gz.Close()
			src = gz
		}
		entries := map[string]string{}
		metadata := map[string]string{}
		order := []string{}
		tr := tar.NewReader(src)
		for {
			h, e := tr.Next()
			if e == io.EOF {
				break
			}
			if e != nil {
				return nil, nil, nil, e
			}
			if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA && h.Typeflag != tar.TypeDir && h.Typeflag != tar.TypeSymlink {
				return nil, nil, nil, fmt.Errorf("unsupported tar entry type %q", h.Name)
			}
			sum := sha256.New()
			if h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeRegA {
				if _, e = io.Copy(sum, tr); e != nil {
					return nil, nil, nil, e
				}
			} else if h.Typeflag == tar.TypeSymlink {
				io.WriteString(sum, h.Linkname)
			}
			entries[h.Name] = hex.EncodeToString(sum.Sum(nil))
			order = append(order, h.Name)
			metadata[h.Name] = fmt.Sprintf("type=%d mode=%o size=%d mtime=%d uid=%d gid=%d uname=%s gname=%s link=%s", h.Typeflag, h.Mode, h.Size, h.ModTime.Unix(), h.Uid, h.Gid, h.Uname, h.Gname, h.Linkname)
		}
		return entries, metadata, order, nil
	}
	am, ax, ao, e := read(a)
	if e != nil {
		return nil
	}
	bm, bx, bo, e := read(b)
	if e != nil {
		return nil
	}
	keys := map[string]bool{}
	for k := range am {
		keys[k] = true
	}
	for k := range bm {
		keys[k] = true
	}
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []string
	if !equalStrings(ao, bo) {
		out = append(out, "TAR entry ordering differs")
	}
	for _, n := range names {
		av, aok := am[n]
		bv, bok := bm[n]
		if !aok {
			out = append(out, "TAR entry added: "+n)
		} else if !bok {
			out = append(out, "TAR entry removed: "+n)
		} else if av != bv {
			out = append(out, "TAR entry content differs: "+n)
		} else if ax[n] != bx[n] {
			out = append(out, "TAR entry metadata differs (possibly timestamp, mode or ownership): "+n)
		}
	}
	return out
}

func resolveFilePath(root, rel string) string {
	info, err := os.Lstat(root)
	if err == nil && !info.IsDir() {
		return root
	}
	return filepath.Join(root, filepath.FromSlash(rel))
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
