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
	// APIKeys holds optional free API keys by source name, e.g.
	// {"alienvault": "..."}. OTX_API_KEY in the environment also works.
	APIKeys map[string]string `json:"api_keys,omitempty"`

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
	// DNSRecords collects all DNS records (MX, TXT, SPF, DMARC, DKIM, DNSSEC …)
	// for the target and its subdomains.
	DNSRecords bool `json:"dns_records"`
	// DNSMaxNames caps how many subdomains get the full record lookup.
	DNSMaxNames int `json:"dns_max_names"`
	// ZoneTransfer tries a zone transfer (AXFR) against the target's name
	// servers. It is also done in aggressive mode.
	ZoneTransfer bool `json:"zone_transfer"`
	// IncludeUnresolved keeps names that no longer resolve in the result.
	IncludeUnresolved bool `json:"include_unresolved"`

	// PortScan turns the TCP port scan on or off.
	PortScan bool `json:"port_scan"`
	// Ports is "top1000", "all" or a list like "22,80,443,8000-8100".
	Ports string `json:"ports"`
	// Aggressive switches to fast, loud scanning. Default is polite.
	Aggressive bool `json:"aggressive"`
	// The fields below override the polite/aggressive presets when non-zero.
	PortWorkers int      `json:"port_workers,omitempty"`
	PortTimeout Duration `json:"port_timeout,omitempty"`
	PortRate    int      `json:"port_rate,omitempty"`
	// IPv6 also scans IPv6 addresses (off by default; many networks lack v6 routes).
	IPv6 bool `json:"ipv6"`
	// MaxHosts stops runaway scans of huge CDN footprints (0 = no limit).
	MaxHosts int `json:"max_hosts"`

	// CryptoScan checks TLS, SSH and VPN crypto and post-quantum status.
	CryptoScan bool `json:"crypto_scan"`
	// VPNProbes sends UDP probes for IKEv2 (500/4500) and OpenVPN (1194)
	// and looks for SSL VPN login pages.
	VPNProbes bool `json:"vpn_probes"`
	// CryptoTimeout is the timeout per crypto handshake.
	CryptoTimeout Duration `json:"crypto_timeout,omitempty"`

	// Fingerprint asks open services what software they run (HTTP headers,
	// page title, greeting banners). One GET / per web port by default.
	Fingerprint bool `json:"fingerprint"`
	// NetOwner looks up who owns each IP's network (RDAP and ASN).
	NetOwner bool `json:"net_owner"`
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
		DNSRecords:        true,
		DNSMaxNames:       500,
		PortScan:          true,
		Ports:             "top1000",
		MaxHosts:          256,
		CryptoScan:        true,
		VPNProbes:         true,
		CryptoTimeout:     Duration(6 * time.Second),
		Fingerprint:       true,
		NetOwner:          true,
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

// Key returns the API key for a source, from the config or the environment.
func (c Config) Key(source string) string {
	if k := c.APIKeys[source]; k != "" {
		return k
	}
	env := map[string]string{"alienvault": "OTX_API_KEY"}[source]
	if env != "" {
		return os.Getenv(env)
	}
	return ""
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
