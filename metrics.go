package main

import (
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
)

// health answers {"status": "ok"}. For a HEAD request net/http sends the
// status and headers of the GET response and discards the body.
func health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintln(w, `{"status": "ok"}`)
}

// statusWriter records the status code a handler writes.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

type requestKey struct {
	route  string
	status int
}

// requestCounts holds the number of requests served per route label and
// status code since the process started. Route labels come from the registered
// patterns only, so the request path, the token and the client address are not
// recorded.
type requestCounts struct {
	mu     sync.Mutex
	counts map[requestKey]uint64
}

func (c *requestCounts) add(k requestKey) {
	c.mu.Lock()
	c.counts[k]++
	c.mu.Unlock()
}

// serve writes the counts in the Prometheus text exposition format 0.0.4,
// sorted by route and status.
func (c *requestCounts) serve(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	c.mu.Lock()
	snapshot := maps.Clone(c.counts)
	c.mu.Unlock()
	keys := slices.Collect(maps.Keys(snapshot))
	slices.SortFunc(keys, func(a, b requestKey) int {
		if n := strings.Compare(a.route, b.route); n != 0 {
			return n
		}
		return a.status - b.status
	})
	var b strings.Builder
	b.WriteString("# HELP sshboard_http_requests_total HTTP requests served, by route and status code.\n")
	b.WriteString("# TYPE sshboard_http_requests_total counter\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "sshboard_http_requests_total{route=%q,code=\"%d\"} %d\n", k.route, k.status, snapshot[k])
	}
	io.WriteString(w, b.String())
}

func isLocalhost(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
