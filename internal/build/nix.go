package build

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type flakeArchive struct {
	Path   string                  `json:"path"`
	Inputs map[string]flakeArchive `json:"inputs"`
}
type nixBuilder struct{ ID, Root, URI, RemoteSpec, Host string }

func command(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "nix", args...)
	cmd.Dir = dir
	cmd.Env = make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "NIX_CONFIG=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "NIX_CONFIG=experimental-features = nix-command flakes\naccept-flake-config = false\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("nix %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}
func prepare(ctx context.Context, flake, attr string, roots, remoteSpecs []string) ([]nixBuilder, string, string, string, error) {
	if _, err := exec.LookPath("nix"); err != nil {
		return nil, "", "", "", fmt.Errorf("Nix is required (install Nix 2.18+ with flakes enabled): %w", err)
	}
	abs, err := filepath.Abs(flake)
	if err != nil {
		return nil, "", "", "", err
	}
	lock := filepath.Join(abs, "flake.lock")
	if _, err = os.Stat(lock); err != nil {
		return nil, "", "", "", fmt.Errorf("%s is missing; pin all flake inputs with `nix flake lock` before verification", lock)
	}
	if _, err = command(ctx, abs, "flake", "metadata", "--json", "--no-write-lock-file"); err != nil {
		return nil, "", "", "", fmt.Errorf("flake metadata validation failed: %w", err)
	}
	archiveJSON, err := command(ctx, abs, "flake", "archive", "--json", "--no-write-lock-file")
	if err != nil {
		return nil, "", "", "", err
	}
	var archive flakeArchive
	if err = json.Unmarshal(archiveJSON, &archive); err != nil {
		return nil, "", "", "", fmt.Errorf("parse nix flake archive: %w", err)
	}
	var paths []string
	collectPaths(archive, &paths)
	if len(paths) == 0 {
		return nil, "", "", "", fmt.Errorf("nix flake archive returned no store paths")
	}
	// Evaluate the selected output once in the controller's store and copy its
	// derivation closure (including build-time dependencies) into each isolated store.
	drvBytes, err := command(ctx, abs, "eval", "--raw", "--no-write-lock-file", abs+"#"+attr+".drvPath")
	if err != nil {
		return nil, "", "", "", fmt.Errorf("evaluate selected derivation: %w", err)
	}
	drvPath := strings.TrimSpace(string(drvBytes))
	if !strings.HasPrefix(drvPath, "/nix/store/") || !strings.HasSuffix(drvPath, ".drv") {
		return nil, "", "", "", fmt.Errorf("unexpected derivation path %q", drvPath)
	}
	builders := make([]nixBuilder, 0, len(roots))
	for i, root := range roots {
		if err = os.MkdirAll(root, 0700); err != nil {
			return nil, "", "", "", err
		}
		uri := "local?root=" + root
		if _, err = command(ctx, abs, append([]string{"copy", "--to", uri}, paths...)...); err != nil {
			return nil, "", "", "", fmt.Errorf("seed isolated builder %d with locked source closure: %w", i+1, err)
		}
		if _, err = command(ctx, abs, "copy", "--to", uri, "--derivation", drvPath); err != nil {
			return nil, "", "", "", fmt.Errorf("seed isolated builder %d with build dependency closure: %w", i+1, err)
		}
		b := nixBuilder{ID: fmt.Sprintf("builder-%02d", i+1), Root: root, URI: uri}
		if len(remoteSpecs) > 0 {
			b.RemoteSpec = remoteSpecs[i]
			b.Host = remoteHost(remoteSpecs[i])
		}
		builders = append(builders, b)
	}
	return builders, abs, archive.Path, drvPath, nil
}
func collectPaths(a flakeArchive, out *[]string) {
	if strings.HasPrefix(a.Path, "/nix/store/") {
		*out = append(*out, a.Path)
	}
	for _, v := range a.Inputs {
		collectPaths(v, out)
	}
}
func (b nixBuilder) build(ctx context.Context, dir, attr string) (string, string, error) {
	builderList, maxJobs := "", "1"
	if b.RemoteSpec != "" {
		builderList = b.RemoteSpec
		maxJobs = "0"
	}
	args := []string{"build", "--store", b.URI, "--offline", "--no-update-lock-file", "--no-write-lock-file", "--no-link", "--print-out-paths", "--no-substitute", "--option", "sandbox", "true", "--option", "sandbox-fallback", "false", "--option", "restrict-eval", "true", "--option", "allow-import-from-derivation", "false", "--option", "builders", builderList, "--option", "max-jobs", maxJobs, "--option", "builders-use-substitutes", "false", "--option", "cores", "1", "--option", "substituters", "", "--option", "require-sigs", "false", "--option", "keep-going", "false", dir + "#" + attr}
	out, err := command(ctx, dir, args...)
	if err != nil {
		return "", "", err
	}
	lines := strings.Fields(string(out))
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "/nix/store/") {
		return "", "", fmt.Errorf("expected one Nix output path, got %q", strings.TrimSpace(string(out)))
	}
	// A local store rooted at Root maps /nix/store paths beneath Root.
	physical := filepath.Join(b.Root, strings.TrimPrefix(lines[0], "/"))
	if _, err = os.Lstat(physical); err != nil {
		return "", "", fmt.Errorf("built output %s is not visible in isolated store root %s: %w", lines[0], b.Root, err)
	}
	return physical, lines[0], nil
}

func remoteHost(spec string) string {
	s := strings.TrimPrefix(spec, "ssh://")
	if i := strings.IndexByte(s, ' '); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	return s
}
