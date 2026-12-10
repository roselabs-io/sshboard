# Go CLI recipes of the command contract. `check` and `gate` are what the local preflight runs.

# Static checks: vet and formatting.
check:
    go vet ./...
    test -z "$(gofmt -l .)"

# The test suite.
test:
    go test ./...

# Scan the dependencies `go.mod` names against the OSV advisory databases, with the dispositions of `osv-scanner.toml`. Not part of `gate`: the scan queries the databases over the network. It runs osv-scanner from `PATH` at the pinned version and otherwise downloads that release, checks its SHA-256 and caches it under `.data/cache/tools/`.
audit:
    #!/usr/bin/env bash
    set -euo pipefail
    version=2.7.1
    if command -v osv-scanner >/dev/null && osv-scanner --version 2>/dev/null | grep -qx "osv-scanner version: $version"; then
        scanner=$(command -v osv-scanner)
    else
        case "$(uname -s)_$(uname -m)" in
            Darwin_arm64) target=darwin_arm64; sum=b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3 ;;
            Darwin_x86_64) target=darwin_amd64; sum=b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b ;;
            Linux_aarch64|Linux_arm64) target=linux_arm64; sum=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81 ;;
            Linux_x86_64) target=linux_amd64; sum=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8 ;;
            *) echo "no osv-scanner $version build for $(uname -s) $(uname -m)" >&2; exit 1 ;;
        esac
        dir="$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")/.data/cache/tools/osv-scanner-$version"
        scanner="$dir/osv-scanner_$target"
        if [ ! -x "$scanner" ]; then
            mkdir -p "$dir"
            partial=$(mktemp "$dir/download.XXXXXX")
            trap 'rm -f "$partial"' EXIT
            curl -fsSL -o "$partial" "https://github.com/google/osv-scanner/releases/download/v$version/osv-scanner_$target"
            if command -v sha256sum >/dev/null; then digest=$(sha256sum "$partial"); else digest=$(shasum -a 256 "$partial"); fi
            [ "${digest%% *}" = "$sum" ] || { echo "osv-scanner_$target: SHA-256 mismatch" >&2; exit 1; }
            chmod +x "$partial"
            mv "$partial" "$scanner"
        fi
    fi
    exec "$scanner" scan source --lockfile go.mod --config osv-scanner.toml

# `go build` with CGO_ENABLED=0 for the six release targets of `release.yml` (the build matrix of `ci.yml`).
# The binaries are written to a temporary directory and removed.
build:
    #!/usr/bin/env sh
    set -eu
    out="$(mktemp -d)"
    trap 'rm -rf "$out"' EXIT
    for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
        echo "go build $target"
        CGO_ENABLED=0 GOOS="${target%/*}" GOARCH="${target#*/}" go build -o "$out/sshboard-${target%/*}-${target#*/}" .
    done

# The deterministic gate CI runs.
gate: check test build

# Apply the formatter.
fix:
    gofmt -w .

# Switch to main and fast-forward it from origin; refuses local changes or a diverged main.
ff:
    #!/usr/bin/env sh
    set -eu
    if [ -n "$(git status --porcelain)" ]; then echo "ff: the working tree has changes" >&2; exit 1; fi
    git switch main
    git fetch origin main
    git merge --ff-only origin/main
