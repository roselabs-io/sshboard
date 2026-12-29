package main

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
)

func (a *app) selectConfig(value string) (string, bool) {
	if value == "" {
		return a.bastionhubConfigs[0], true
	}
	return value, slices.Contains(a.bastionhubConfigs, value)
}

// endpointsExtra returns the Endpoints view's data for the bastion whose
// endpoints.yaml is config: the endpoints, or an Error, and the values to
// prefill the enroll form with (none).
func (a *app) endpointsExtra(config string) map[string]any {
	extra := map[string]any{"EnrollForm": url.Values{}, "BastionhubConfig": config}
	if a.detected.Bastionhub == "" {
		extra["Error"] = "bastionhub not detected on PATH."
		return extra
	}
	views, err := readEndpoints(config, a.detected.Bastionhub)
	if err != nil {
		extra["Error"] = fmt.Sprintf("Reading %s: %v", config, err)
		return extra
	}
	// With more than one bastion, the copied command names the selected
	// endpoints.yaml, since the operator's shell resolves only one.
	prefix := ""
	if len(a.bastionhubConfigs) > 1 {
		prefix = "BASTIONHUB_CONFIG='" + strings.ReplaceAll(config, "'", `'\''`) + "' "
	}
	for i := range views {
		views[i].Token = a.token
		views[i].SSHCommand = prefix + "bastionhub ssh " + views[i].Name
	}
	extra["Endpoints"] = views
	return extra
}

// endpoints handles GET /t/<token>/endpoints?config=<endpoints.yaml>.
// An absent config is the first --config file; a path that is not one of them returns 400.
func (a *app) endpoints(w http.ResponseWriter, r *http.Request) {
	config, ok := a.selectConfig(r.URL.Query().Get("config"))
	if !ok {
		http.Error(w, "unknown config", http.StatusBadRequest)
		return
	}
	a.render(w, "endpoints", a.endpointsExtra(config))
}

// endpointResult is the outcome of an endpoint action, shown above the table.
type endpointResult struct {
	Title  string
	Output string
	Failed bool
}

// runBastionhub runs bastionhub with BASTIONHUB_CONFIG set to the selected
// bastion's endpoints.yaml; bastionhub has no flag for the config path.
func (a *app) runBastionhub(config string, args ...string) ([]byte, error) {
	cmd := exec.Command(a.detected.Bastionhub, args...)
	cmd.Env = append(os.Environ(), "BASTIONHUB_CONFIG="+config)
	return cmd.CombinedOutput()
}

// renderEndpointsResult writes the #endpoints-view element, the target the
// action forms swap with outerHTML, re-read after the action, with the action's result above the table and the enroll
// form prefilled with form. Status is 200 also on failure, so that HTMX swaps.
func (a *app) renderEndpointsResult(w http.ResponseWriter, config string, res endpointResult, form url.Values) {
	extra := a.endpointsExtra(config)
	extra["Result"] = res
	if form != nil {
		extra["EnrollForm"] = form
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := a.tmpl.ExecuteTemplate(w, "endpoints-view", a.viewData("endpoints", extra)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// enrollFlags are the optional `bastionhub endpoint enroll` flags the enroll
// form submits, each under the flag's name; an empty field omits the flag.
var enrollFlags = []string{"pubkey-file", "user", "port", "identity", "description", "valid", "principal"}

// enrollEndpoint handles POST /t/<token>/api/endpoint/enroll
// Form: config (as for the Endpoints view), name and the fields of enrollFlags. Runs `bastionhub endpoint enroll`
// with --ca-dir set to sshboard's CA dir. Flags are passed as --flag=value so
// that a value starting with "-" is not parsed as a flag.
// Returns: the Endpoints view's content fragment with bastionhub's output; on
// failure the form keeps the submitted values.
func (a *app) enrollEndpoint(w http.ResponseWriter, r *http.Request) {
	if a.detected.Bastionhub == "" {
		http.Error(w, "bastionhub not detected", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	config, ok := a.selectConfig(r.PostFormValue("config"))
	if !ok {
		http.Error(w, "unknown config", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" || strings.HasPrefix(name, "-") {
		a.renderEndpointsResult(w, config, endpointResult{Title: "Enroll failed", Output: `The name is required and must not start with "-".`, Failed: true}, r.PostForm)
		return
	}
	args := []string{"endpoint", "enroll", "--ca-dir=" + a.caDir}
	for _, f := range enrollFlags {
		if v := strings.TrimSpace(r.PostFormValue(f)); v != "" {
			args = append(args, "--"+f+"="+v)
		}
	}
	args = append(args, name)
	out, err := a.runBastionhub(config, args...)
	if err != nil {
		a.renderEndpointsResult(w, config, endpointResult{Title: "Enroll failed for " + name, Output: string(out), Failed: true}, r.PostForm)
		return
	}
	a.renderEndpointsResult(w, config, endpointResult{Title: "Enrolled " + name, Output: string(out)}, nil)
}

// unregisterEndpoint handles POST /t/<token>/api/endpoint/unregister
// Form: config (as for the Endpoints view) and name. Runs `bastionhub endpoint unregister <name>`, which removes the
// endpoint from endpoints.yaml and does not revoke its certificate.
// Returns: the Endpoints view's content fragment with bastionhub's output.
func (a *app) unregisterEndpoint(w http.ResponseWriter, r *http.Request) {
	if a.detected.Bastionhub == "" {
		http.Error(w, "bastionhub not detected", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	config, ok := a.selectConfig(r.PostFormValue("config"))
	if !ok {
		http.Error(w, "unknown config", http.StatusBadRequest)
		return
	}
	name := r.PostFormValue("name")
	if name == "" || strings.HasPrefix(name, "-") {
		http.Error(w, "missing or invalid name", http.StatusBadRequest)
		return
	}
	out, err := a.runBastionhub(config, "endpoint", "unregister", name)
	res := endpointResult{Title: "Unregistered " + name, Output: string(out)}
	if err != nil {
		res = endpointResult{Title: "Unregister failed for " + name, Output: string(out), Failed: true}
	}
	a.renderEndpointsResult(w, config, res, nil)
}

// revokeCert handles POST /t/<token>/api/cert/revoke
// Form: key_id, ca
// Returns: HTML fragment for the row (HTMX swaps it in)
