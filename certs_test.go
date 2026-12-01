package main

import (
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// log and checks the CI deploy group, the repository column and both expiry windows.
func TestCertsGroupsDeployCerts(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	ts := func(ago time.Duration) string { return now.Add(-ago).Format(time.RFC3339) }
	log := strings.Join([]string{
		// Issued 51w ago with +52w: expires in about 7 days.
		`{"ts":"` + ts(51*7*24*time.Hour) + `","ca":"user","key_id":"example-org/site@github-actions","principals":"deploy-site","valid":"+52w"}`,
		`{"ts":"` + ts(0) + `","ca":"user","key_id":"example-org/api@github-actions","principals":"deploy-api","valid":"+52w"}`,
		// A 7-day user cert stays ACTIVE: the 14-day window applies to deploy certs only.
		`{"ts":"` + ts(0) + `","ca":"user","key_id":"alice-laptop","principals":"gw-user","valid":"+7d"}`,
		`{"ts":"` + ts(0) + `","ca":"user","key_id":"bob-laptop","principals":"gw-user","valid":"+8h"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "issuance-log.jsonl"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &app{
		detected:         detected{Sshca: "/usr/bin/sshca"},
		tmpl:             template.Must(template.ParseFS(templatesFS, "templates/*.html.tmpl")),
		token:            "tok",
		caDir:            dir,
		deployWindow:     14 * 24 * time.Hour,
		deployWindowFlag: "14d",
	}
	rec := httptest.NewRecorder()
	a.certs(rec, httptest.NewRequest(http.MethodGet, "/t/tok/certs", nil))
	body := rec.Body.String()

	deployStart := strings.Index(body, `id="certs-deploy"`)
	otherStart := strings.Index(body, `id="certs-other"`)
	if deployStart < 0 || otherStart < deployStart {
		t.Fatalf("want a CI deploy section before the other certs section:\n%s", body)
	}
	deploy, other := body[deployStart:otherStart], body[otherStart:]
	if !strings.Contains(deploy, "<h2>CI deploy</h2>") {
		t.Errorf("deploy section has no CI deploy heading")
	}

	row := func(section, keyID string) string {
		start := strings.Index(section, `<tr id="cert-row-`+keyID+`">`)
		if start < 0 {
			t.Fatalf("row %s not in its section", keyID)
		}
		end := strings.Index(section[start:], "</tr>")
		return section[start : start+end]
	}
	for _, c := range []struct {
		section, keyID, repo, status string
	}{
		{deploy, "example-org/site@github-actions", "example-org/site", "EXPIRING"},
		{deploy, "example-org/api@github-actions", "example-org/api", "ACTIVE"},
		{other, "alice-laptop", "", "ACTIVE"},
		{other, "bob-laptop", "", "EXPIRING"},
	} {
		r := row(c.section, c.keyID)
		if !strings.Contains(r, ">"+c.status+"<") {
			t.Errorf("%s: want status %s in row:\n%s", c.keyID, c.status, r)
		}
		if c.repo != "" && !strings.Contains(r, "<td><code>"+c.repo+"</code></td>") {
			t.Errorf("%s: want repository %s in row:\n%s", c.keyID, c.repo, r)
		}
		// A key ID such as "<repo>@github-actions" is not a valid CSS id
		// selector, so the row actions must not target the row by its key ID.
		if !strings.Contains(r, `hx-target="closest tr"`) || strings.Contains(r, `hx-target="#cert-row-`) {
			t.Errorf("%s: row actions must target the row with closest tr:\n%s", c.keyID, r)
		}
	}
}

// renewFixture writes a CA dir whose log holds one +8h entry for a pubkey that
// exists and one for a pubkey that does not, and a fake sshca that records its
// arguments and appends a renewed entry the way `sshca cert renew` does.
func renewFixture(t *testing.T) (*app, string) {
	t.Helper()
	dir := t.TempDir()
	pub := filepath.Join(dir, "alice.pub")
	if err := os.WriteFile(pub, []byte("ssh-ed25519 AAAA alice\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ts := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	log := fmt.Sprintf(`{"ts":%q,"ca":"user","key_id":"alice-old","principals":"alice","valid":"+8h","pubkey":%q,"cert":"x"}
{"ts":%q,"ca":"user","key_id":"bob-old","principals":"bob","valid":"+8h","pubkey":%q,"cert":"y"}
`, ts, pub, ts, filepath.Join(dir, "missing.pub"))
	if err := os.WriteFile(filepath.Join(dir, "issuance-log.jsonl"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	sshca := filepath.Join(dir, "sshca")
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$@" > %q
printf '{"ts":"%%s","ca":"user","key_id":"alice-new","principals":"alice","valid":"+8h","pubkey":%q,"cert":"x"}\n' "$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)" >> %q
echo "cert renewed"
`, filepath.Join(dir, "args"), pub, filepath.Join(dir, "issuance-log.jsonl"))
	if err := os.WriteFile(sshca, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	tmpl := template.Must(template.ParseFS(templatesFS, "templates/*.html.tmpl"))
	return &app{detected: detected{Sshca: sshca}, tmpl: tmpl, token: "tok", caDir: dir}, dir
}

func TestCertsRenderRenewOnlyWithPubkeyFile(t *testing.T) {
	a, _ := renewFixture(t)
	rec := httptest.NewRecorder()
	a.certs(rec, httptest.NewRequest("GET", "/t/tok/certs", nil))
	body := rec.Body.String()
	alice := body[strings.Index(body, `id="cert-row-alice-old"`):strings.Index(body, `id="cert-row-bob-old"`)]
	bob := body[strings.Index(body, `id="cert-row-bob-old"`):]
	if !strings.Contains(alice, `name="cert" value="x"`) || !strings.Contains(bob, `name="cert" value="y"`) {
		t.Errorf("every row's Inspect action should submit its entry's cert:\n%s", body)
	}
	if !strings.Contains(alice, "/api/cert/renew") {
		t.Errorf("alice row has no Renew action:\n%s", alice)
	}
	if strings.Contains(bob, "/api/cert/renew") || !strings.Contains(bob, "pubkey file not found") {
		t.Errorf("bob row (missing pubkey) should show no Renew action:\n%s", bob)
	}
}

func TestRenewCert(t *testing.T) {
	cases := []struct {
		name     string
		keyID    string
		ship     string
		wantCode int
		wantArgs string // "" = sshca must not run
	}{
		{"local", "alice-old", "", 200, "cert renew --ca user --pubkey-file PUB --dir DIR"},
		{"ship", "alice-old", "alice@laptop:/srv/alice/.ssh/", 200, "cert renew --ca user --pubkey-file PUB --dir DIR --ship alice@laptop:/srv/alice/.ssh/"},
		{"ship option rejected", "alice-old", "-oProxyCommand=x", 400, ""},
		{"unknown key_id", "nobody", "", 404, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, dir := renewFixture(t)
			req := httptest.NewRequest("POST", "/t/tok/api/cert/renew", strings.NewReader("key_id="+c.keyID+"&ca=user"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("HX-Prompt", c.ship)
			rec := httptest.NewRecorder()
			a.renewCert(rec, req)
			if rec.Code != c.wantCode {
				t.Fatalf("status = %d, want %d: %s", rec.Code, c.wantCode, rec.Body)
			}
			args, err := os.ReadFile(filepath.Join(dir, "args"))
			if c.wantArgs == "" {
				if err == nil {
					t.Fatalf("sshca ran with %q", args)
				}
				return
			}
			want := strings.NewReplacer("PUB", filepath.Join(dir, "alice.pub"), "DIR", dir).Replace(c.wantArgs)
			if got := strings.Join(strings.Fields(string(args)), " "); got != want {
				t.Errorf("sshca args = %q, want %q", got, want)
			}
			body := rec.Body.String()
			newRow, oldRow := strings.Index(body, `id="cert-row-alice-new"`), strings.Index(body, `id="cert-row-alice-old"`)
			if newRow < 0 || oldRow < newRow {
				t.Errorf("want the new row, then the renewed row:\n%s", body)
			}
		})
	}
}

// The fixture includes a NEVER certificate, which is visible under ALL.
func TestCertsFilter(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	entry := func(keyID string, issued time.Duration, valid string) string {
		return fmt.Sprintf(`{"ts":%q,"ca":"user","key_id":%q,"principals":"p","valid":%q,"pubkey":"x.pub","cert":"x"}`+"\n",
			now.Add(issued).Format(time.RFC3339), keyID, valid)
	}
	log := entry("alice-active", -time.Hour, "+52w") +
		entry("Alice-expiring", -time.Hour, "+8h") +
		entry("bob-expired", -48*time.Hour, "+8h") +
		entry("bob-never", -time.Hour, "always")
	if err := os.WriteFile(filepath.Join(dir, "issuance-log.jsonl"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	tmpl := template.Must(template.ParseFS(templatesFS, "templates/*.html.tmpl"))
	a := &app{detected: detected{Sshca: "sshca"}, tmpl: tmpl, token: "tok", caDir: dir}

	all := []string{"alice-active", "Alice-expiring", "bob-expired", "bob-never"}
	cases := []struct {
		query    string
		wantCode int
		want     []string
	}{
		{"", 200, all},
		{"?status=ALL", 200, all},
		{"?status=ACTIVE", 200, []string{"alice-active"}},
		{"?status=EXPIRING", 200, []string{"Alice-expiring"}},
		{"?status=EXPIRED", 200, []string{"bob-expired"}},
		{"?q=alice", 200, []string{"alice-active", "Alice-expiring"}},
		{"?q=BOB&status=EXPIRED", 200, []string{"bob-expired"}},
		{"?q=bob&status=ACTIVE", 200, nil},
		{"?q=" + url.QueryEscape(`a & "b"+c`) + "&status=EXPIRING", 200, nil},
		{"?status=NEVER", 400, nil},
	}
	for _, c := range cases {
		t.Run(c.query, func(t *testing.T) {
			rec := httptest.NewRecorder()
			a.certs(rec, httptest.NewRequest("GET", "/t/tok/certs"+c.query, nil))
			if rec.Code != c.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, c.wantCode)
			}
			if c.wantCode != 200 {
				return
			}
			body := rec.Body.String()
			for _, k := range all {
				if got, want := strings.Contains(body, `id="cert-row-`+k+`"`), slices.Contains(c.want, k); got != want {
					t.Errorf("row %s shown = %v, want %v", k, got, want)
				}
			}
			if wantCount := fmt.Sprintf("%d of 4 cert(s)", len(c.want)); !strings.Contains(body, wantCount) {
				t.Errorf("body lacks %q", wantCount)
			}
			params, err := url.ParseQuery(strings.TrimPrefix(c.query, "?"))
			if err != nil {
				t.Fatal(err)
			}
			q, status := params.Get("q"), params.Get("status")
			if status == "" {
				status = "ALL"
			}
			_, form, found := strings.Cut(body, `<form method="get" action="/t/tok/certs"`)
			if !found {
				t.Fatal("missing search form")
			}
			form, _, found = strings.Cut(form, "</form>")
			if !found {
				t.Fatal("missing search form closing tag")
			}
			for _, input := range []string{
				`<input type="search" name="q" value="` + q + `"`,
				`<input type="hidden" name="status" value="` + status + `"`,
			} {
				if !strings.Contains(html.UnescapeString(form), input) {
					t.Errorf("search form lacks %q", input)
				}
			}
			buttons := regexp.MustCompile(`<a role="button" href="([^"]*)"([^>]*)>(ALL|ACTIVE|EXPIRING|EXPIRED)</a>`).FindAllStringSubmatch(body, -1)
			if len(buttons) != 4 {
				t.Fatalf("status buttons = %d, want 4", len(buttons))
			}
			for i, target := range []string{"ALL", "ACTIVE", "EXPIRING", "EXPIRED"} {
				button := buttons[i]
				link, err := url.Parse(html.UnescapeString(button[1]))
				if err != nil {
					t.Fatal(err)
				}
				if button[3] != target || link.Path != "/t/tok/certs" || link.Query().Get("status") != target || link.Query().Get("q") != q {
					t.Errorf("%s status button = %q, want certs link preserving q=%q", target, button[0], q)
				}
				if current := strings.Contains(button[2], `aria-current="true"`); current != (target == status) {
					t.Errorf("%s aria-current = %v, selected status = %s", target, current, status)
				}
			}
		})
	}
}

// TestInspectCert covers the dialog fragment of GET /api/cert/inspect: sshca
// runs on the cert path of the issuance-log entry the request selects, also
// when two entries share key_id and ca, its output fills the dialog, and a
// failing sshca still returns the dialog, marked as failed.
func TestInspectCert(t *testing.T) {
	cases := []struct {
		name       string
		keyID      string
		cert       string // file name in the CA dir
		exit       int
		wantCode   int
		wantFailed bool
	}{
		{"first of two entries", "alice", "alice-1-cert.pub", 0, 200, false},
		{"second of two entries", "alice", "alice-2-cert.pub", 0, 200, false},
		{"sshca fails", "alice", "alice-1-cert.pub", 1, 200, true},
		{"unknown key_id", "nobody", "alice-1-cert.pub", 0, 404, false},
		{"cert not in log", "alice", "other-cert.pub", 0, 404, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			cert := filepath.Join(dir, c.cert)
			var log string
			for _, name := range []string{"alice-1-cert.pub", "alice-2-cert.pub"} {
				log += fmt.Sprintf(`{"ts":"2026-05-29T15:00:00Z","ca":"user","key_id":"alice","principals":"alice","valid":"+8h","pubkey":"alice.pub","cert":%q}`+"\n", filepath.Join(dir, name))
			}
			if err := os.WriteFile(filepath.Join(dir, "issuance-log.jsonl"), []byte(log), 0o600); err != nil {
				t.Fatal(err)
			}
			sshca := filepath.Join(dir, "sshca")
			script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\necho '<Type: ssh-ed25519-cert-v01@openssh.com user certificate>'\nexit %d\n", filepath.Join(dir, "args"), c.exit)
			if err := os.WriteFile(sshca, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			tmpl := template.Must(template.ParseFS(templatesFS, "templates/*.html.tmpl"))
			a := &app{detected: detected{Sshca: sshca}, tmpl: tmpl, token: "tok", caDir: dir}

			rec := httptest.NewRecorder()
			q := url.Values{"key_id": {c.keyID}, "ca": {"user"}, "cert": {cert}}
			a.inspectCert(rec, httptest.NewRequest("GET", "/t/tok/api/cert/inspect?"+q.Encode(), nil))
			if rec.Code != c.wantCode {
				t.Fatalf("status = %d, want %d: %s", rec.Code, c.wantCode, rec.Body)
			}
			args, err := os.ReadFile(filepath.Join(dir, "args"))
			if c.wantCode != 200 {
				if err == nil {
					t.Fatalf("sshca ran with %q", args)
				}
				return
			}
			if got, want := strings.Join(strings.Fields(string(args)), " "), "cert inspect "+cert; got != want {
				t.Errorf("sshca args = %q, want %q", got, want)
			}
			body := rec.Body.String()
			if !strings.Contains(body, "<dialog open>") || !strings.Contains(body, "&lt;Type: ssh-ed25519-cert-v01@openssh.com user certificate&gt;") {
				t.Errorf("want a dialog holding the escaped sshca output:\n%s", body)
			}
			if got := strings.Contains(body, "Inspect failed"); got != c.wantFailed {
				t.Errorf("failed marker = %v, want %v:\n%s", got, c.wantFailed, body)
			}
		})
	}
}

// TestEndpointActions covers POST /api/endpoint/enroll and /unregister through
// a fake bastionhub that records its arguments and, on success, rewrites the
// file named by BASTIONHUB_CONFIG to hold one endpoint "new-ep". The response
// is the #endpoints-view element re-read from that file, with bastionhub's output.
