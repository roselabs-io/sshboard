package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// JSONL audit log parsing. Mirrors sshca's documented schema; field names and
// types are sshca's contract surface.

type logEntry struct {
	TS         string `json:"ts"`
	CA         string `json:"ca"`
	KeyID      string `json:"key_id"`
	Principals string `json:"principals"`
	Valid      string `json:"valid"`
	Pubkey     string `json:"pubkey"`
	Cert       string `json:"cert"`
}

// CertView is a logEntry enriched with computed display fields for the table.
// Token is the URL token (so the per-row template can build hx-post URLs).
type CertView struct {
	logEntry
	ExpiresAt       time.Time
	HasExpiry       bool
	TimeLeft        string // human-readable, e.g. "3h53m0s" or "-14h0m0s"
	Status          string // ACTIVE | EXPIRING | EXPIRED | NEVER | REVOKED
	StatusClass     string // pico-friendly CSS class
	PrincipalsList  []string
	PubkeyAvailable bool   // the entry's pubkey file exists here; Renew needs it
	Token           string // URL token for hx-post action endpoints
}

// IsDeploy reports whether the cert carries a CI deploy principal (deploy-*).
func (v CertView) IsDeploy() bool {
	for _, p := range v.PrincipalsList {
		if strings.HasPrefix(p, "deploy-") {
			return true
		}
	}
	return false
}

// Repo is the repository a deploy cert belongs to: the key ID with its
// "@github-actions" suffix removed. A key ID without the suffix is returned as is.
func (v CertView) Repo() string {
	return strings.TrimSuffix(v.KeyID, "@github-actions")
}

// parseSSHKeygenDuration parses ssh-keygen -V style durations. Mirrors the same
// helper in sshca (sshca extends time.ParseDuration with d and w units).
func parseSSHKeygenDuration(s string) (time.Duration, error) {
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	last := s[len(s)-1:]
	if last == "w" || last == "d" {
		n, err := strconv.ParseInt(strings.TrimSuffix(s, last), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parsing %s: %w", s, err)
		}
		mul := 24 * time.Hour
		if last == "w" {
			mul = 7 * 24 * time.Hour
		}
		return time.Duration(n) * mul, nil
	}
	return time.ParseDuration(s)
}

// parseExpiry computes when a cert with the given validity string expires,
// given the timestamp at which it was issued. Mirrors sshca's parseExpiry.
func parseExpiry(validStr, tsStr string) (time.Time, bool, error) {
	ts, err := time.Parse(time.RFC3339, tsStr)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("parsing ts: %w", err)
	}
	if validStr == "always" {
		return time.Time{}, false, nil
	}
	if strings.HasPrefix(validStr, "+") {
		d, err := parseSSHKeygenDuration(strings.TrimPrefix(validStr, "+"))
		if err != nil {
			return time.Time{}, false, err
		}
		return ts.Add(d), true, nil
	}
	if strings.Contains(validStr, ":") {
		parts := strings.SplitN(validStr, ":", 2)
		upper := parts[1]
		if upper == "always" {
			return time.Time{}, false, nil
		}
		if strings.HasPrefix(upper, "+") {
			d, err := parseSSHKeygenDuration(strings.TrimPrefix(upper, "+"))
			if err != nil {
				return time.Time{}, false, err
			}
			return ts.Add(d), true, nil
		}
		if len(upper) == 8 {
			t, err := time.Parse("20060102", upper)
			return t, err == nil, err
		}
		if len(upper) == 14 {
			t, err := time.Parse("20060102150405", upper)
			return t, err == nil, err
		}
		return time.Time{}, false, fmt.Errorf("unparseable upper bound %q", upper)
	}
	return time.Time{}, false, fmt.Errorf("unparseable validity %q", validStr)
}

func formatTimeLeft(d time.Duration) string {
	sign := ""
	if d < 0 {
		sign = "-"
		d = -d
	}
	return sign + d.Truncate(time.Minute).String()
}

// readLog parses the JSONL audit log at caDir/issuance-log.jsonl and returns
// its entries in file order. Lines that are not valid JSON are skipped.
func readLog(caDir string) ([]logEntry, error) {
	data, err := os.ReadFile(filepath.Join(caDir, "issuance-log.jsonl"))
	if err != nil {
		return nil, err
	}
	var entries []logEntry
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var entry logEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// newCertView computes the display fields of one log entry at time now. The
// cert is EXPIRING when it expires within deployWindow (deploy certs) or
// expiringWindow (the others).
// PubkeyAvailable is true when the entry's pubkey path names a regular file on
// this host; a relative path resolves against sshboard's working directory.
func newCertView(entry logEntry, now time.Time, expiringWindow, deployWindow time.Duration) CertView {
	v := CertView{logEntry: entry}
	v.PrincipalsList = strings.Split(entry.Principals, ",")
	if fi, err := os.Stat(entry.Pubkey); err == nil && fi.Mode().IsRegular() {
		v.PubkeyAvailable = true
	}
	exp, has, _ := parseExpiry(entry.Valid, entry.TS)
	v.ExpiresAt = exp
	v.HasExpiry = has
	window := expiringWindow
	if v.IsDeploy() {
		window = deployWindow
	}
	switch {
	case !has:
		v.Status = "NEVER"
		v.StatusClass = "muted"
		v.TimeLeft = "—"
	case !exp.After(now):
		v.Status = "EXPIRED"
		v.StatusClass = "status-expired"
		v.TimeLeft = formatTimeLeft(exp.Sub(now))
	case exp.Before(now.Add(window)):
		v.Status = "EXPIRING"
		v.StatusClass = "status-expiring"
		v.TimeLeft = formatTimeLeft(exp.Sub(now))
	default:
		v.Status = "ACTIVE"
		v.StatusClass = "status-active"
		v.TimeLeft = formatTimeLeft(exp.Sub(now))
	}
	return v
}

// readCerts reads the audit log, computes expiry for each entry, and returns
// the enriched list. Sorted by expiry ascending (most-urgent first);
// never-expiring entries go last.
func readCerts(caDir string, expiringWindow, deployWindow time.Duration) ([]CertView, error) {
	entries, err := readLog(caDir)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()

	var views []CertView
	for _, entry := range entries {
		views = append(views, newCertView(entry, now, expiringWindow, deployWindow))
	}

	// Sort: by ExpiresAt ascending; never-expiring entries last.
	sort.Slice(views, func(i, j int) bool {
		if !views[i].HasExpiry {
			return false
		}
		if !views[j].HasExpiry {
			return true
		}
		return views[i].ExpiresAt.Before(views[j].ExpiresAt)
	})

	return views, nil
}

// groupCerts splits views into deploy certs and the others, keeping their order.
func groupCerts(views []CertView) (deploy, other []CertView) {
	for _, v := range views {
		if v.IsDeploy() {
			deploy = append(deploy, v)
		} else {
			other = append(other, v)
		}
	}
	return deploy, other
}
