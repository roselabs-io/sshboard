package main

import (
	"fmt"
	"html/template"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

func (a *app) revokeCert(w http.ResponseWriter, r *http.Request) {
	if a.detected.Sshca == "" {
		http.Error(w, "sshca not detected", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	keyID := r.FormValue("key_id")
	ca := r.FormValue("ca")
	if keyID == "" || (ca != "user" && ca != "host") {
		http.Error(w, "missing or invalid key_id / ca", http.StatusBadRequest)
		return
	}

	args := []string{"cert", "revoke", "--ca", ca, "--key-id", keyID, "--dir", a.caDir}
	if a.shipTarget != "" {
		args = append(args, "--ship", a.shipTarget)
	}
	out, err := exec.Command(a.detected.Sshca, args...).CombinedOutput()
	if err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprintf(w, `<tr><td colspan="6"><article class="error"><strong>Revoke failed for %s:</strong><pre>%s</pre></article></td></tr>`,
			template.HTMLEscapeString(keyID),
			template.HTMLEscapeString(string(out)),
		)
		return
	}

	// Render the row with REVOKED status. We rebuild a CertView with the
	// status forced; pulling the original entry data isn't needed since
	// HTMX only needs to know what to swap in.
	v := CertView{
		logEntry:    logEntry{KeyID: keyID, CA: ca, Principals: r.FormValue("principals")},
		Status:      "REVOKED",
		StatusClass: "status-revoked",
		TimeLeft:    "—",
		Token:       a.token,
	}
	v.PrincipalsList = strings.Split(v.Principals, ",")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := a.tmpl.ExecuteTemplate(w, "cert-row", v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// renewCert handles POST /t/<token>/api/cert/renew
// Form: key_id, ca. Header HX-Prompt: optional scp target for the new cert.
// The pubkey file is the one the issuance log records for the entry, never a
// path from the request.
// Returns: HTML fragment of the new cert's row followed by the renewed row.
func (a *app) renewCert(w http.ResponseWriter, r *http.Request) {
	if a.detected.Sshca == "" {
		http.Error(w, "sshca not detected", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	keyID := r.FormValue("key_id")
	ca := r.FormValue("ca")
	if keyID == "" || (ca != "user" && ca != "host") {
		http.Error(w, "missing or invalid key_id / ca", http.StatusBadRequest)
		return
	}
	ship := strings.TrimSpace(r.Header.Get("HX-Prompt"))
	// scp parses a destination starting with "-" as an option.
	if strings.HasPrefix(ship, "-") {
		http.Error(w, "invalid ship target", http.StatusBadRequest)
		return
	}

	before, err := readLog(a.caDir)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var entry *logEntry
	for i := range before {
		if before[i].KeyID == keyID && before[i].CA == ca {
			entry = &before[i]
		}
	}
	if entry == nil {
		http.Error(w, "no issuance log entry for key_id", http.StatusNotFound)
		return
	}

	args := []string{"cert", "renew", "--ca", ca, "--pubkey-file", entry.Pubkey, "--dir", a.caDir}
	if ship != "" {
		args = append(args, "--ship", ship)
	}
	out, err := exec.Command(a.detected.Sshca, args...).CombinedOutput()
	if err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprintf(w, `<tr><td colspan="7"><article class="error"><strong>Renew failed for %s:</strong><pre>%s</pre></article></td></tr>`,
			template.HTMLEscapeString(keyID),
			template.HTMLEscapeString(string(out)),
		)
		return
	}

	after, err := readLog(a.caDir)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	var rows []CertView
	// sshca appends the new entry with the pubkey path it was given.
	for i := len(after) - 1; i >= len(before); i-- {
		if after[i].Pubkey == entry.Pubkey {
			rows = append(rows, newCertView(after[i], now, 24*time.Hour, a.deployWindow))
			break
		}
	}
	rows = append(rows, newCertView(*entry, now, 24*time.Hour, a.deployWindow))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	for _, v := range rows {
		v.Token = a.token
		if err := a.tmpl.ExecuteTemplate(w, "cert-row", v); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
}

// inspectCert handles GET /t/<token>/api/cert/inspect
// Query: key_id, ca, cert. The entry is the issuance-log entry matching all
// three, so rows sharing key_id and ca stay distinct; the path passed to sshca
// is the one the log records, and a cert value not in the log is a 404.
// Returns: HTML fragment of a dialog holding the output of `sshca cert inspect`,
// with status 200 also when sshca fails, so that HTMX swaps the dialog in.
func (a *app) inspectCert(w http.ResponseWriter, r *http.Request) {
	if a.detected.Sshca == "" {
		http.Error(w, "sshca not detected", http.StatusServiceUnavailable)
		return
	}
	keyID := r.FormValue("key_id")
	ca := r.FormValue("ca")
	cert := r.FormValue("cert")
	if keyID == "" || cert == "" || (ca != "user" && ca != "host") {
		http.Error(w, "missing or invalid key_id / ca / cert", http.StatusBadRequest)
		return
	}

	entries, err := readLog(a.caDir)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var entry *logEntry
	for i := range entries {
		if entries[i].KeyID == keyID && entries[i].CA == ca && entries[i].Cert == cert {
			entry = &entries[i]
		}
	}
	if entry == nil {
		http.Error(w, "no issuance log entry for key_id and cert", http.StatusNotFound)
		return
	}

	out, err := exec.Command(a.detected.Sshca, "cert", "inspect", entry.Cert).CombinedOutput()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data := map[string]any{
		"KeyID":  keyID,
		"Cert":   entry.Cert,
		"Output": string(out),
		"Failed": err != nil,
	}
	if err := a.tmpl.ExecuteTemplate(w, "cert-inspect", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
