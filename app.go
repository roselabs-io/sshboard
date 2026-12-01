package main

import (
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"time"
)

type app struct {
	detected          detected
	tmpl              *template.Template
	token             string
	caDir             string
	bastionhubConfigs []string // one endpoints.yaml per bastion; the first is the default
	shipTarget        string   // optional --krl-ship target; empty = local-only revoke
	deployWindow      time.Duration
	deployWindowFlag  string // deployWindow as given on the command line, for display
}

func (a *app) viewData(view string, extra map[string]any) map[string]any {
	data := map[string]any{
		"Title":             "sshboard",
		"Version":           version,
		"Detected":          a.detected,
		"Token":             a.token,
		"View":              view,
		"CADir":             a.caDir,
		"BastionhubConfigs": a.bastionhubConfigs,
		"ShipTarget":        a.shipTarget,
	}
	for k, v := range extra {
		data[k] = v
	}
	return data
}

func (a *app) render(w http.ResponseWriter, view string, extra map[string]any) {
	if err := a.tmpl.ExecuteTemplate(w, "layout", a.viewData(view, extra)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (a *app) index(w http.ResponseWriter, _ *http.Request) {
	a.render(w, "index", nil)
}

// certFilterStatuses are the values of the Certs view's status filter.
var certFilterStatuses = []string{"ALL", "ACTIVE", "EXPIRING", "EXPIRED"}

// filterCerts keeps the views whose key_id contains q, ignoring case, and
// whose status is status; "ALL" keeps every status, including NEVER.
func filterCerts(views []CertView, q, status string) []CertView {
	q = strings.ToLower(q)
	var kept []CertView
	for _, v := range views {
		if (status == "ALL" || v.Status == status) && strings.Contains(strings.ToLower(v.KeyID), q) {
			kept = append(kept, v)
		}
	}
	return kept
}

// certs handles GET /t/<token>/certs?q=<key_id substring>&status=<status>.
// An empty or absent status is ALL.
func (a *app) certs(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	status := r.URL.Query().Get("status")
	if status == "" {
		status = "ALL"
	}
	if !slices.Contains(certFilterStatuses, status) {
		http.Error(w, "invalid status", http.StatusBadRequest)
		return
	}
	extra := map[string]any{"Query": q, "StatusFilter": status, "FilterStatuses": certFilterStatuses}
	if a.detected.Sshca == "" {
		extra["Error"] = "sshca not detected on PATH."
		a.render(w, "certs", extra)
		return
	}
	views, err := readCerts(a.caDir, 24*time.Hour, a.deployWindow)
	if err != nil {
		extra["Error"] = fmt.Sprintf("Reading audit log at %s/issuance-log.jsonl: %v", a.caDir, err)
		a.render(w, "certs", extra)
		return
	}
	for i := range views {
		views[i].Token = a.token
	}
	extra["Total"] = len(views)
	certs := filterCerts(views, q, status)
	extra["Certs"] = certs
	extra["DeployCerts"], extra["OtherCerts"] = groupCerts(certs)
	extra["DeployWindow"] = a.deployWindowFlag
	a.render(w, "certs", extra)
}

// logFilterCAs are the values of the Log view's CA filter.
var logFilterCAs = []string{"ALL", "user", "host"}

// LogFilter selects issuance-log entries. Empty Principal keeps every
// principal; a zero From or To leaves that end of the date range open.
type LogFilter struct {
	Principal string
	CA        string // one of logFilterCAs
	From, To  time.Time
}

// filterLog keeps the entries that list f.Principal among their principals,
// were issued by f.CA ("ALL" keeps both) and whose ts falls, as a UTC date,
// between f.From and f.To inclusive. An entry whose ts does not parse is kept
// only when no date bound is set.
func filterLog(entries []logEntry, f LogFilter) []logEntry {
	var kept []logEntry
	for _, e := range entries {
		if f.CA != "ALL" && e.CA != f.CA {
			continue
		}
		if f.Principal != "" && !slices.Contains(strings.Split(e.Principals, ","), f.Principal) {
			continue
		}
		if !f.From.IsZero() || !f.To.IsZero() {
			ts, err := time.Parse(time.RFC3339, e.TS)
			if err != nil {
				continue
			}
			day := ts.UTC().Truncate(24 * time.Hour)
			if (!f.From.IsZero() && day.Before(f.From)) || (!f.To.IsZero() && day.After(f.To)) {
				continue
			}
		}
		kept = append(kept, e)
	}
	return kept
}

// sortLogByTime orders entries by ts ascending, keeping file order between
// equal timestamps.
func sortLogByTime(entries []logEntry) {
	slices.SortStableFunc(entries, func(x, y logEntry) int {
		tx, _ := time.Parse(time.RFC3339, x.TS)
		ty, _ := time.Parse(time.RFC3339, y.TS)
		return tx.Compare(ty)
	})
}

// logPrincipals returns the distinct principals of entries, sorted.
func logPrincipals(entries []logEntry) []string {
	var ps []string
	for _, e := range entries {
		for _, p := range strings.Split(e.Principals, ",") {
			if p != "" && !slices.Contains(ps, p) {
				ps = append(ps, p)
			}
		}
	}
	slices.Sort(ps)
	return ps
}

// issuanceLog handles GET /t/<token>/log?principal=<p>&ca=<ca>&from=<date>&to=<date>.
// Dates are YYYY-MM-DD in UTC; an empty or absent ca is ALL.
func (a *app) issuanceLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := LogFilter{Principal: q.Get("principal"), CA: q.Get("ca")}
	if f.CA == "" {
		f.CA = "ALL"
	}
	if !slices.Contains(logFilterCAs, f.CA) {
		http.Error(w, "invalid ca", http.StatusBadRequest)
		return
	}
	for _, bound := range []struct {
		name string
		dst  *time.Time
	}{{"from", &f.From}, {"to", &f.To}} {
		if v := q.Get(bound.name); v != "" {
			d, err := time.Parse(time.DateOnly, v)
			if err != nil {
				http.Error(w, "invalid "+bound.name+" date", http.StatusBadRequest)
				return
			}
			*bound.dst = d
		}
	}
	extra := map[string]any{
		"Filter":    f,
		"FilterCAs": logFilterCAs,
		"FromValue": q.Get("from"),
		"ToValue":   q.Get("to"),
	}
	if a.detected.Sshca == "" {
		extra["Error"] = "sshca not detected on PATH."
		a.render(w, "log", extra)
		return
	}
	entries, err := readLog(a.caDir)
	if err != nil {
		extra["Error"] = fmt.Sprintf("Reading audit log at %s/issuance-log.jsonl: %v", a.caDir, err)
		a.render(w, "log", extra)
		return
	}
	sortLogByTime(entries)
	extra["Total"] = len(entries)
	extra["Principals"] = logPrincipals(entries)
	extra["Entries"] = filterLog(entries, f)
	a.render(w, "log", extra)
}

// selectConfig returns the endpoints.yaml named by the request's "config"
// value, which must be one of the --config files; an empty value selects the first.
