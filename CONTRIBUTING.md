# Contributing

Rose Labs maintains this tool for its own use. You are welcome to fork it and change your copy under the terms of the licence.

Pull requests are not accepted and are closed without review.

Bug reports are welcome as issues. They are read; a fix is not promised.

## Local checks

| Command | Runs |
|---|---|
| `go vet ./...` | static checks |
| `go test ./...` | the tests |
| `just audit` | OSV-Scanner over the dependencies `go.mod` names, with the dispositions of `osv-scanner.toml`; runs `osv-scanner` from `PATH` at version 2.7.1 and otherwise downloads that release, checks its SHA-256 and caches it under `.data/cache/tools/` |
| `just tokens PACKAGE` | writes `static/tokens.css` from the family token package installed at `PACKAGE` (its directory) and `tools/tokens/overrides.json`, which holds sshboard's own values in the shape of the package's JSON export |
