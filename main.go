// sshboard — operator console for sshca + bastionhub.
//
// Single Go binary serving an HTMX-driven web UI. Reads sshca's JSONL audit
// log and bastionhub's endpoints.yaml; shells out to both for actions.
//
// Defaults to localhost:7890 + a random startup token in the URL path
// so that other processes on the same host cannot reach the port by guessing it.
// No bundled auth. For network exposure, see README "Deployment patterns".
package main

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"flag"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
)

// version is the sshboard tool version. Defaults to "0.0.1-dev" during local
// development; release builds override via:
//
//	go build -ldflags "-X main.version=<tag>"
var version = "0.1.0-dev"

//go:embed templates/*.html.tmpl
var templatesFS embed.FS

//go:embed static
var staticFS embed.FS

type detected struct {
	Sshca      string // path or empty
	Bastionhub string // path or empty
}

func detectCLIs() detected {
	d := detected{}
	if p, err := exec.LookPath("sshca"); err == nil {
		d.Sshca = p
	}
	if p, err := exec.LookPath("bastionhub"); err == nil {
		d.Bastionhub = p
	}
	return d
}

func resolveCaDir(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	if env := os.Getenv("SSHCA_CA_DIR"); env != "" {
		return env
	}
	return "./ca"
}

func generateToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		log.Fatal("token generation: ", err)
	}
	return hex.EncodeToString(b[:])
}

func main() {
	bind := flag.String("bind", "localhost:7890", "address to bind (default: localhost:7890 — localhost only)")
	caDirFlag := flag.String("ca-dir", "", "sshca CA directory (default: $SSHCA_CA_DIR, then ./ca)")
	var configFlag configFlags
	flag.Var(&configFlag, "config", "bastionhub endpoints.yaml path, one per bastion; repeat to switch between bastions in the Endpoints view (default: $BASTIONHUB_CONFIG, then ~/.config/bastionhub/endpoints.yaml)")
	shipTarget := flag.String("krl-ship", "", "optional scp target for cert revoke (e.g. root@bastion:/etc/ssh/revoked_keys.krl). If unset, revoke updates local KRL only.")
	deployWindowFlag := flag.String("deploy-expiring-within", "14d", "mark deploy-* certificates EXPIRING when they expire within this duration (ssh-keygen units: s, m, h, d, w)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("sshboard version", version)
		return
	}

	deployWindow, err := parseSSHKeygenDuration(*deployWindowFlag)
	if err != nil {
		log.Fatal("--deploy-expiring-within: ", err)
	}

	// Parse all templates as a single template tree. Each view's content
	// template has a distinct name (index-content, certs-content,
	// log-content, endpoints-content); the layout's switch dispatches on .View.
	// Partials like cert-row are also defined in their own files and
	// available globally for the API handlers.
	tmpl := template.Must(template.ParseFS(templatesFS, "templates/*.html.tmpl"))

	a := &app{
		detected:          detectCLIs(),
		tmpl:              tmpl,
		token:             generateToken(),
		caDir:             resolveCaDir(*caDirFlag),
		bastionhubConfigs: resolveBastionhubConfigs(configFlag),
		shipTarget:        *shipTarget,
		deployWindow:      deployWindow,
		deployWindowFlag:  *deployWindowFlag,
	}

	// Startup banner
	fmt.Println("sshboard version", version)
	if a.detected.Sshca != "" {
		fmt.Println("Detected: sshca at", a.detected.Sshca)
	} else {
		fmt.Println("sshca: not found on PATH — Certs view will be grayed out.")
		fmt.Println("  Install: brew install roselabs-io/tools/sshca")
	}
	if a.detected.Bastionhub != "" {
		fmt.Println("Detected: bastionhub at", a.detected.Bastionhub)
	} else {
		fmt.Println("bastionhub: not found on PATH — Endpoints view will be grayed out.")
		fmt.Println("  Install: brew install roselabs-io/tools/bastionhub")
	}
	if a.detected.Sshca == "" && a.detected.Bastionhub == "" {
		log.Fatal("Neither sshca nor bastionhub found on PATH — sshboard has nothing to show.")
	}
	fmt.Println("CA dir:", a.caDir)
	for _, config := range a.bastionhubConfigs {
		fmt.Println("Bastionhub config:", config)
	}
	if a.shipTarget != "" {
		fmt.Println("KRL ship target:", a.shipTarget)
	}

	// Warn loudly on non-localhost bind
	if !isLocalhost(*bind) {
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "WARNING: --bind", *bind, "exposes sshboard to the network.")
		fmt.Fprintln(os.Stderr, "sshboard does NOT include its own auth. Put it behind a reverse proxy")
		fmt.Fprintln(os.Stderr, `with TLS + auth (nginx, Caddy) or use the recommended SSH-LocalForward`)
		fmt.Fprintln(os.Stderr, `pattern instead. See README.md "Deployment patterns".`)
		fmt.Fprintln(os.Stderr, "")
	}

	prefix := "/t/" + a.token

	fmt.Println()
	fmt.Printf("Listening on: http://%s%s/\n", *bind, prefix)
	fmt.Println()
	fmt.Println("The token in the path prevents other processes on this host from")
	fmt.Println("reaching the port. It is not authentication; do not share the URL.")
	fmt.Println()

	if err := http.ListenAndServe(*bind, a.handler()); err != nil {
		log.Fatal(err)
	}
}

// handler returns the mux serving the token-prefixed views, the API routes, the
// health and metrics routes and the static assets, counting each request by
// route and status.
func (a *app) handler() http.Handler {
	prefix := "/t/" + a.token
	mux := http.NewServeMux()
	// routes maps each registered pattern to its metrics label, in which the
	// token is replaced by {token}.
	routes := map[string]string{}
	handle := func(pattern string, h http.Handler) {
		mux.Handle(pattern, h)
		path := strings.TrimPrefix(pattern, "GET ")
		if rest, ok := strings.CutPrefix(path, prefix); ok {
			path = "/t/{token}" + rest
		}
		routes[pattern] = path
	}
	handleFunc := func(pattern string, h http.HandlerFunc) { handle(pattern, h) }

	handleFunc(prefix+"/", a.index)
	handleFunc(prefix+"/certs", a.certs)
	handleFunc(prefix+"/log", a.issuanceLog)
	handleFunc(prefix+"/endpoints", a.endpoints)
	handleFunc(prefix+"/api/cert/revoke", a.revokeCert)
	handleFunc(prefix+"/api/cert/renew", a.renewCert)
	handleFunc(prefix+"/api/cert/inspect", a.inspectCert)
	handleFunc(prefix+"/api/endpoint/enroll", a.enrollEndpoint)
	handleFunc(prefix+"/api/endpoint/unregister", a.unregisterEndpoint)

	// A GET pattern also matches HEAD.
	handleFunc("GET /health", health)
	handleFunc("GET "+prefix+"/health", health)
	counts := &requestCounts{counts: map[requestKey]uint64{}}
	handleFunc("GET "+prefix+"/metrics", counts.serve)

	staticSub, err := fs.Sub(staticFS, "static")
	if err != nil {
		log.Fatal("static fs sub: ", err)
	}
	handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))))

	handleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, prefix+"/", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		mux.ServeHTTP(sw, r)
		// ServeMux sets r.Pattern to the matched pattern, also on the redirect
		// it issues for an uncleaned path or a missing trailing slash: the
		// pattern of the redirect's target.
		counts.add(requestKey{route: routes[r.Pattern], status: sw.status})
	})
}
