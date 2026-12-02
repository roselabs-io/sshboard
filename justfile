# Report known vulnerabilities in the module's dependencies that the code reaches.
# Requires govulncheck: go install golang.org/x/vuln/cmd/govulncheck@latest
audit:
    govulncheck ./...
