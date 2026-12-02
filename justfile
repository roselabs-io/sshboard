# Report known vulnerabilities in the module's dependencies that the code reaches.
# Requires govulncheck: go install golang.org/x/vuln/cmd/govulncheck@latest
audit:
    govulncheck ./...

# The test suite.
test:
    go test ./...

# The deterministic gate: formatting, vet and tests.
gate:
    test -z "$(gofmt -l .)"
    go vet ./...
    go test ./...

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
