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

# The test suite.
test:
    go test ./...

# The deterministic gate: formatting, vet and tests.
gate:
    test -z "$(gofmt -l .)"
    go vet ./...
    go test ./...

# Write `static/tokens.css` from the family token package installed at PACKAGE (its directory, holding `package.json`) and `tools/tokens/overrides.json`.
tokens PACKAGE:
    go run ./tools/tokens "{{PACKAGE}}"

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

# sshboard has no local stack; `up`, `down` and `logs` start, stop and follow nothing.
up:
    @echo "up: sshboard has no local stack"

down:
    @echo "down: sshboard has no local stack"

logs:
    @echo "logs: sshboard has no local stack"
