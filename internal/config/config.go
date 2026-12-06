// Package config holds scan settings. Settings come from built-in defaults,
// then an optional JSON config file, then command-line flags, in that order.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// Config is every setting a scan uses.
type Config struct {
	// OutputDir is where the JSON result (and later the HTML report) is written.
	OutputDir string `json:"output_dir"`
	// Sources limits which OSINT sources are queried. Empty means all.
	Sources []string `json:"sources"`
	// HTTPTimeout is the timeout per OSINT request, e.g. "60s".
	HTTPTimeout Duration `json:"http_timeout"`
	// UserAgent is sent to OSINT sources.
	UserAgent string `json:"user_agent"`

	// Resolver is an optional DNS server ("1.1.1.1" or "1.1.1.1:53").
	Resolver string `json:"resolver"`
	// DNSWorkers is how many DNS lookups run at once.
	DNSWorkers int `json:"dns_workers"`
	// DNSTimeout is the timeout per DNS lookup.
	DNSTimeout Duration `json:"dns_timeout"`
	// BruteForce guesses common subdomain names in DNS.
	BruteForce bool `json:"brute_force"`
	// Wordlist is an optional file with one label per line for guessing.
	Wordlist string `json:"wordlist"`
	// IncludeUnresolved keeps names that no longer resolve in the result.
	IncludeUnresolved bool `json:"include_unresolved"`
}

// Default returns the built-in defaults.
func Default() Config {
	return Config{
		OutputDir:         "osintscanner-results",
		HTTPTimeout:       Duration(60 * time.Second),
		UserAgent:         "osintscanner (+https://github.com/clbi/OsintScanner)",
		DNSWorkers:        50,
		DNSTimeout:        Duration(5 * time.Second),
		BruteForce:        true,
		IncludeUnresolved: true,
	}
}

// Load reads a JSON config file on top of the defaults.
func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Duration is a time.Duration that reads and writes as "30s" in JSON.
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}
