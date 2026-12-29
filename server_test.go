package main

import (
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestIssuanceLog(t *testing.T) {
	dir := t.TempDir()
	entry := func(keyID, ts, ca, principals string) string {
		return fmt.Sprintf(`{"ts":%q,"ca":%q,"key_id":%q,"principals":%q,"valid":"+8h","pubkey":"x.pub","cert":"x"}`+"\n",
			ts, ca, keyID, principals)
	}
	log := entry("c-host", "2026-05-03T09:00:00Z", "host", "bastion.example") +
		entry("a-alice", "2026-05-01T23:30:00Z", "user", "alice,root") +
		entry("b-bob", "2026-05-02T00:30:00+02:00", "user", "bob") +
		entry("d-alice", "2026-05-04T12:00:00Z", "user", "alice")
	if err := os.WriteFile(filepath.Join(dir, "issuance-log.jsonl"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	tmpl := template.Must(template.ParseFS(templatesFS, "templates/*.html.tmpl"))
	a := &app{detected: detected{Sshca: "sshca"}, tmpl: tmpl, token: "tok", caDir: dir}

	cases := []struct {
		query    string
		wantCode int
		want     []string // key_ids, in rendered order
	}{
		// b-bob is 2026-05-01T22:30Z, before a-alice.
		{"", 200, []string{"b-bob", "a-alice", "c-host", "d-alice"}},
		{"?principal=alice", 200, []string{"a-alice", "d-alice"}},
		{"?principal=root", 200, []string{"a-alice"}},
		{"?principal=ali", 200, nil},
		{"?ca=host", 200, []string{"c-host"}},
		{"?ca=user&principal=bob", 200, []string{"b-bob"}},
		{"?from=2026-05-02", 200, []string{"c-host", "d-alice"}},
		{"?to=2026-05-01", 200, []string{"b-bob", "a-alice"}},
		{"?from=2026-05-03&to=2026-05-03", 200, []string{"c-host"}},
		{"?from=2026-05-01&to=2026-05-04&ca=user&principal=alice", 200, []string{"a-alice", "d-alice"}},
		{"?ca=root", 400, nil},
		{"?from=05/01/2026", 400, nil},
		{"?to=2026-13-01", 400, nil},
	}
	for _, c := range cases {
		t.Run(c.query, func(t *testing.T) {
			rec := httptest.NewRecorder()
			a.issuanceLog(rec, httptest.NewRequest("GET", "/t/tok/log"+c.query, nil))
			if rec.Code != c.wantCode {
				t.Fatalf("status = %d, want %d: %s", rec.Code, c.wantCode, rec.Body)
			}
			if c.wantCode != 200 {
				return
			}
			var got []string
			for _, row := range strings.Split(rec.Body.String(), `<tr class="log-row">`)[1:] {
				for _, k := range []string{"a-alice", "b-bob", "c-host", "d-alice"} {
					if strings.Contains(row, "<code>"+k+"</code>") {
						got = append(got, k)
					}
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("rows = %v, want %v", got, c.want)
			}
			if wantCount := fmt.Sprintf("%d of 4 entries", len(c.want)); !strings.Contains(rec.Body.String(), wantCount) {
				t.Errorf("body lacks %q", wantCount)
			}
		})
	}
}

// request sends method to srv's path through a real connection, so a HEAD
// response is read as a client receives it.
func request(t *testing.T, srv *httptest.Server, method, path string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func TestHealth(t *testing.T) {
	srv := httptest.NewServer((&app{token: "tok"}).handler())
	defer srv.Close()
	for _, path := range []string{"/health", "/t/tok/health"} {
		for _, c := range []struct{ method, body string }{
			{http.MethodGet, `{"status": "ok"}` + "\n"},
			{http.MethodHead, ""},
		} {
			t.Run(c.method+" "+path, func(t *testing.T) {
				resp, body := request(t, srv, c.method, path)
				if resp.StatusCode != http.StatusOK {
					t.Errorf("status = %d, want 200", resp.StatusCode)
				}
				if got := resp.Header.Get("Content-Type"); got != "application/json" {
					t.Errorf("Content-Type = %q, want application/json", got)
				}
				if body != c.body {
					t.Errorf("body = %q, want %q", body, c.body)
				}
			})
		}
	}
}

func TestMetrics(t *testing.T) {
	srv := httptest.NewServer((&app{token: "tok"}).handler())
	defer srv.Close()
	request(t, srv, http.MethodGet, "/health")
	request(t, srv, http.MethodGet, "/health")
	request(t, srv, http.MethodHead, "/t/tok/health")
	request(t, srv, http.MethodGet, "/static/app.css")
	request(t, srv, http.MethodGet, "/t/wrong/certs")

	t.Run("GET", func(t *testing.T) {
		resp, body := request(t, srv, http.MethodGet, "/t/tok/metrics")
		if resp.StatusCode != http.StatusOK {
			t.Errorf("status = %d, want 200", resp.StatusCode)
		}
		if got, want := resp.Header.Get("Content-Type"), "text/plain; version=0.0.4; charset=utf-8"; got != want {
			t.Errorf("Content-Type = %q, want %q", got, want)
		}
		for _, line := range []string{
			"# TYPE sshboard_http_requests_total counter",
			`sshboard_http_requests_total{route="/",code="404"} 1`,
			`sshboard_http_requests_total{route="/health",code="200"} 2`,
			`sshboard_http_requests_total{route="/static/",code="200"} 1`,
			`sshboard_http_requests_total{route="/t/{token}/health",code="200"} 1`,
		} {
			if !slices.Contains(strings.Split(body, "\n"), line) {
				t.Errorf("metrics lack the line %q:\n%s", line, body)
			}
		}
		for _, leak := range []string{"tok/", "wrong", net.IPv4(127, 0, 0, 1).String()} {
			if strings.Contains(body, leak) {
				t.Errorf("metrics contain %q:\n%s", leak, body)
			}
		}
	})

	t.Run("HEAD", func(t *testing.T) {
		resp, body := request(t, srv, http.MethodHead, "/t/tok/metrics")
		if resp.StatusCode != http.StatusOK {
			t.Errorf("status = %d, want 200", resp.StatusCode)
		}
		if got, want := resp.Header.Get("Content-Type"), "text/plain; version=0.0.4; charset=utf-8"; got != want {
			t.Errorf("Content-Type = %q, want %q", got, want)
		}
		if body != "" {
			t.Errorf("body = %q, want none", body)
		}
	})

	t.Run("without token", func(t *testing.T) {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			if resp, _ := request(t, srv, method, "/metrics"); resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s /metrics status = %d, want 404", method, resp.StatusCode)
			}
		}
	})
}

// TestStylesheets checks that the page links the tokens before app.css, which reads them, and that every
// linked stylesheet is served.
func TestStylesheets(t *testing.T) {
	tmpl := template.Must(template.ParseFS(templatesFS, "templates/*.html.tmpl"))
	srv := httptest.NewServer((&app{tmpl: tmpl, token: "tok", caDir: t.TempDir()}).handler())
	defer srv.Close()
	_, page := request(t, srv, http.MethodGet, "/t/tok/")

	var links []string
	for _, part := range strings.Split(page, `<link rel="stylesheet" href="`)[1:] {
		links = append(links, part[:strings.Index(part, `"`)])
	}
	if want := []string{"/static/pico.min.css", "/static/tokens.css", "/static/app.css"}; !slices.Equal(links, want) {
		t.Fatalf("stylesheets = %v, want %v", links, want)
	}
	for _, link := range links {
		if resp, _ := request(t, srv, http.MethodGet, link); resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s: status = %d, want 200", link, resp.StatusCode)
		}
	}
}

func TestIsLocalhost(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"localhost:7890", true},
		{net.JoinHostPort(net.IPv4(127, 0, 0, 1).String(), "7890"), true},
		{net.JoinHostPort(net.IPv4(127, 0, 0, 2).String(), "7890"), true},
		{"[::1]:7890", true},
		{":7890", false},
		{net.JoinHostPort(net.IPv4zero.String(), "7890"), false},
		{"[::]:7890", false},
		{"example.com:7890", false},
		{"localhost", false},
	}
	for _, c := range cases {
		if got := isLocalhost(c.addr); got != c.want {
			t.Errorf("isLocalhost(%q) = %v, want %v", c.addr, got, c.want)
		}
	}
}
