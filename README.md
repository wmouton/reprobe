# Reprobe

**Rebuild it independently. Compare the bytes. Explain the difference.**

Reprobe is a Linux-first reproducible-build verifier. It evaluates a locked Nix flake, provisions isolated Nix stores, requests hermetic Nix builds with sandbox fallback disabled, hashes the resulting file tree, and emits a JSON attestation and a human-readable divergence report. Local mode configures the sandbox on the controller; remote-mode sandbox enforcement must be established on each remote daemon and is explicitly marked unverified by this release.

> Status: prototype / active development. The Go core builds and its unit tests pass. This environment does not include Nix, so end-to-end Nix execution has not been validated here. Treat the first deployment as a controlled pilot, not as a security certification.

## What it does

- Requires at least two build executions.
- Requires `flake.lock`; evaluates metadata without updating the lock.
- Archives the flake source and locked input closure, then seeds separate local Nix store roots.
- Requires Nix sandboxing with no fallback, disables substitutions and import-from-derivation, and prevents lockfile updates during verification. Remote sandbox enforcement is a separately managed prerequisite.
- Supports **distinct SSH remote builders**. When remote builders are configured, each build is sent to exactly one host and local builds are disabled for that run.
- Hashes regular files and symlinks in deterministic relative-path order. File bytes and executable modes matter; mtimes, ownership, and inode metadata do not.
- Explains changed files and inspects ELF sections, ZIP entries, and TAR entries when possible. Unknown formats fall back to the first differing byte offset.
- Writes `attestation.json` and `diff.txt`; signs the payload with Ed25519 when a key is supplied.

## Requirements

- Linux (the Nix sandbox policy in this release is Linux-oriented).
- Go 1.22+ to build from source.
- Nix 2.24+ with `nix-command` and `flakes` enabled.
- For remote mode: at least two independently administered SSH-accessible Nix builder hosts, each configured as a Nix remote builder and capable of building the selected system.

## Build and test

```sh
go test ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/reprobe ./cmd/reprobe
```

With Nix installed:

```sh
nix flake check --no-update-lock-file
nix build --no-update-lock-file
```

The committed `flake.lock` pins nixpkgs. Update it deliberately with `nix flake update` and review the lock diff.

## Run: local isolated-store mode

This is useful for development and detecting nondeterminism, but it does **not** establish machine independence. Both builds execute on the same host and share the host kernel, hardware, and trust boundary.

```sh
./bin/reprobe verify \
  --flake . \
  --attr packages.x86_64-linux.default \
  --builders 2 \
  --signing-key ./reprobe.key \
  --out ./reprobe-report
```

## Run: independent remote hosts (recommended for release gates)

Provide one complete Nix remote-builder specification per independently administered host. The format is the standard Nix `builders` entry:

```text
ssh://USER@HOST SYSTEM SSH_KEY MAX_JOBS SPEED FEATURES
```

Example (adjust system, key path, features, and account to your infrastructure):

```sh
./bin/reprobe verify \
  --flake . \
  --attr packages.x86_64-linux.default \
  --remote-builder 'ssh://reprobe@builder-a.example x86_64-linux /var/lib/reprobe/id_ed25519 1 1 -' \
  --remote-builder 'ssh://reprobe@builder-b.example x86_64-linux /var/lib/reprobe/id_ed25519 1 1 -' \
  --signing-key ./reprobe.key \
  --out ./reprobe-report
```

Nix remote-builder access is normally performed by the Nix daemon. Install the SSH key and host keys for the daemon's effective user, not merely the interactive user. The remote Nix configuration must enforce sandboxing with no fallback and have the required locked inputs / build dependencies available. Reprobe requests the sandbox policy and disables builder-side substitutes. Because the remote daemon does not provide independently verified sandbox evidence in this release, remote-mode attestations explicitly set `network_isolation_verified: false`; do not treat that record as proof of network isolation until your infrastructure independently verifies the remote daemon policy.

**Independence is an infrastructure property, not something SSH syntax can prove.** Use separate hosts, administrators/credentials, hardware or virtualization domains, and avoid shared writable caches or shared build state. A compromised controller can still lie about what it requested; for high assurance, have each builder produce independently signed platform evidence and verify those signatures against keys provisioned out-of-band. Reprobe's current attestation records the selected hosts but does not remotely attest their hardware, kernel, firmware, or administrator independence.

## Signing keys

Generate a key:

```sh
./bin/reprobe keygen --out ./reprobe.key
chmod 600 ./reprobe.key
```

The private key is stored as a hex-encoded Ed25519 seed. Keep it outside source control and preferably in a secret manager or HSM-backed signing service. The public key is printed; pin it in your release policy through a trusted, out-of-band channel.

Verify the signature:

```sh
./bin/reprobe attestation verify --file ./reprobe-report/attestation.json
```

This command verifies the signature against the public key embedded in the record. It proves payload integrity, **not signer identity**. A release gate must additionally compare that public key to its trusted key registry. Unsigned attestations are emitted only when `--signing-key` is omitted and should not be accepted by a release gate.

## Exit codes and outputs

- `0`: all builder output trees match.
- `1`: build error, invalid configuration, signing/report error, or detected divergence.
- `2`: command usage error.

`attestation.json` contains the flake lock hash, selected attribute, builder identities, output tree hashes, reproducibility result, diff summary, and optional signature. `diff.txt` provides a concise human-readable explanation. Treat the attestation as a supply-chain artifact and store it with the release metadata.

## Hashing and normalization policy

Reprobe does not rewrite build outputs before comparison. It excludes filesystem timestamps, ownership, and inode numbers from the *tree manifest* because they are properties of the observation environment rather than file payload. It includes relative paths, file modes, symlink targets, and file bytes. Archive timestamps and metadata remain part of the archive bytes; the structural inspector can classify metadata-only differences but does not silently normalize them. This avoids hiding a potentially meaningful change.

## Security model and current limitations

- Local build execution is configured to require the Nix sandbox with no fallback. In remote mode, sandbox enforcement is an infrastructure prerequisite. Network isolation is marked unverified in all attestations because this release does not independently measure the effective sandbox on the build host; remote mode additionally marks `network_disabled_during_build: false` until the remote daemon policy is verified out-of-band. This is not a replacement for a separately secured host, kernel, or hypervisor.
- The controller evaluates the flake and orchestrates the builders. It is still in the trust boundary.
- Local mode gives isolated Nix store roots, not independent machines.
- Remote mode requires distinct hosts, but distinctness of physical infrastructure and administrative control must be established by deployment policy.
- Ed25519 keys are local files in this release; HSM/KMS integration and threshold signing are not included.
- ELF section and archive diagnostics are explanatory aids. They do not establish semantic equivalence, and unsupported formats receive a byte-offset diagnostic.
- This version compares the first builder against each subsequent builder. It does not implement quorum consensus, remote TPM attestation, transparency-log publication, or a policy language for release gates.
- No Nix end-to-end test was possible in the development environment used to assemble this source. Validate the exact Nix version, remote builder configuration, sandbox behavior, and flake attribute in CI before relying on it for releases.

## Development

```sh
make check
```

Contributions should include unit tests for hashing, archive inspection, attestation serialization, and builder configuration. Changes to the attestation schema require a schema version change and compatibility tests.

## License

MIT. See [LICENSE](LICENSE).
