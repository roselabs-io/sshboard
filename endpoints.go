package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Endpoint config: read bastionhub's endpoints.yaml + merge with live status
//
// Schema mirrors bastionhub's documented contract. Reads YAML directly for
// the static config; shells out to `bastionhub status` for the live tunnel
// state and parses the documented tabular output.

type Endpoint struct {
	Port        int    `yaml:"port"`
	User        string `yaml:"user"`
	Identity    string `yaml:"identity,omitempty"`
	Description string `yaml:"description,omitempty"`
}

type endpointsConfig struct {
	BastionAlias string              `yaml:"bastion_alias"`
	AdminAlias   string              `yaml:"admin_alias"`
	Endpoints    map[string]Endpoint `yaml:"endpoints"`
}

// EndpointView is an Endpoint enriched with live status + Token (for the
// per-row template's hx-on/copy actions).
type EndpointView struct {
	Name        string
	Port        int
	User        string
	Identity    string
	Description string
	Status      string // UP | DOWN | UNKNOWN
	StatusClass string
	Uptime      string
	Token       string
	SSHCommand  string // the command the Copy SSH button copies
}

// configFlags collects the values of the repeatable --config flag.
type configFlags []string

func (c *configFlags) String() string { return strings.Join(*c, ",") }

func (c *configFlags) Set(v string) error {
	*c = append(*c, v)
	return nil
}

// resolveBastionhubConfigs returns the endpoints.yaml files, one per bastion:
// the --config values in flag order, else $BASTIONHUB_CONFIG, else the default path.
func resolveBastionhubConfigs(flagVals []string) []string {
	if len(flagVals) > 0 {
		return flagVals
	}
	if env := os.Getenv("BASTIONHUB_CONFIG"); env != "" {
		return []string{env}
	}
	home, _ := os.UserHomeDir()
	return []string{filepath.Join(home, ".config", "bastionhub", "endpoints.yaml")}
}

// parseBastionhubStatus parses the tabular output of `bastionhub status`.
// Returns a map of endpoint name → (status, uptime). Skips header lines.
// Tabular format per bastionhub's documented contract:
//
//	NAME                 PORT    STATUS UPTIME       DESCRIPTION
//	site-a               12002   DOWN   —            ...
func parseBastionhubStatus(out string) map[string][2]string {
	result := map[string][2]string{}
	seenHeader := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !seenHeader {
			if strings.HasPrefix(trimmed, "NAME") {
				seenHeader = true
			}
			continue
		}
		// Data row. First 4 tokens are NAME PORT STATUS UPTIME; rest is DESCRIPTION.
		parts := strings.Fields(line)
		if len(parts) < 4 {
			continue
		}
		name := parts[0]
		status := parts[2]
		uptime := parts[3]
		result[name] = [2]string{status, uptime}
	}
	return result
}

func readEndpoints(configPath, bastionhubPath string) ([]EndpointView, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	cfg := &endpointsConfig{Endpoints: map[string]Endpoint{}}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", configPath, err)
	}
	if cfg.Endpoints == nil {
		cfg.Endpoints = map[string]Endpoint{}
	}

	// Try to fetch live status — failure is non-fatal; views fall back to "?"
	liveStatus := map[string][2]string{}
	if bastionhubPath != "" {
		cmd := exec.Command(bastionhubPath, "status")
		cmd.Env = append(os.Environ(), "BASTIONHUB_CONFIG="+configPath)
		out, err := cmd.CombinedOutput()
		if err == nil {
			liveStatus = parseBastionhubStatus(string(out))
		}
	}

	var views []EndpointView
	for name, ep := range cfg.Endpoints {
		v := EndpointView{
			Name:        name,
			Port:        ep.Port,
			User:        ep.User,
			Identity:    ep.Identity,
			Description: ep.Description,
			Status:      "UNKNOWN",
			StatusClass: "status-unknown",
			Uptime:      "—",
		}
		if s, ok := liveStatus[name]; ok {
			v.Status = s[0]
			v.Uptime = s[1]
			switch s[0] {
			case "UP":
				v.StatusClass = "status-up"
			case "DOWN":
				v.StatusClass = "status-down"
			}
		}
		views = append(views, v)
	}
	// Sort: UP first, then DOWN, then UNKNOWN; tie-break by name.
	sort.Slice(views, func(i, j int) bool {
		ord := func(s string) int {
			switch s {
			case "UP":
				return 0
			case "DOWN":
				return 1
			default:
				return 2
			}
		}
		if a, b := ord(views[i].Status), ord(views[j].Status); a != b {
			return a < b
		}
		return views[i].Name < views[j].Name
	})
	return views, nil
}
