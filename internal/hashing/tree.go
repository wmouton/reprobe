package hashing

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
)

type File struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Mode   uint32 `json:"mode"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}
type Tree struct {
	SHA256 string `json:"sha256"`
	Files  []File `json:"files"`
	Bytes  int64  `json:"bytes"`
}

// Directory computes a deterministic content hash over relative paths, file modes,
// symlink targets and file bytes. Timestamps, ownership and inode metadata are excluded.
func Directory(root string) (Tree, error) {
	var files []File
	h := sha256.New()
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return Tree{}, err
	}
	rootIsDir := rootInfo.IsDir()
	err = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if p == root && rootIsDir {
			return nil
		}
		rel := filepath.Base(root)
		if rootIsDir {
			rel, err = filepath.Rel(root, p)
			if err != nil {
				return err
			}
		}
		rel = filepath.ToSlash(rel)
		if info.Mode()&os.ModeSocket != 0 || info.Mode()&os.ModeDevice != 0 || info.Mode()&os.ModeNamedPipe != 0 {
			return fmt.Errorf("unsupported special file %q", rel)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256([]byte(target))
			files = append(files, File{Path: rel, Kind: "symlink", Mode: uint32(info.Mode().Perm()), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(target))})
			fmt.Fprintf(h, "L\x00%s\x00%o\x00%s\x00", rel, info.Mode().Perm(), target)
			return nil
		}
		if info.IsDir() {
			files = append(files, File{Path: rel, Kind: "directory", Mode: uint32(info.Mode().Perm())})
			fmt.Fprintf(h, "D\x00%s\x00%o\x00", rel, info.Mode().Perm())
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("unsupported file type %q", rel)
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		fh := sha256.New()
		n, copyErr := io.Copy(fh, f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		digest := hex.EncodeToString(fh.Sum(nil))
		files = append(files, File{Path: rel, Kind: "file", Mode: uint32(info.Mode().Perm()), SHA256: digest, Size: n})
		fmt.Fprintf(h, "F\x00%s\x00%o\x00%s\x00", rel, info.Mode().Perm(), digest)
		return nil
	})
	if err != nil {
		return Tree{}, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	var total int64
	for _, f := range files {
		total += f.Size
	}
	return Tree{SHA256: hex.EncodeToString(h.Sum(nil)), Files: files, Bytes: total}, nil
}
