// Package model holds the data types that make up a scan result. The JSON
// form of Result is what is saved next to the HTML report and what later runs
// are compared against, so field names are part of the file format.
package model

import "time"

// SchemaVersion is bumped whenever the JSON layout changes incompatibly.
const SchemaVersion = 1

// Result is the full outcome of one scan run.
type Result struct {
	SchemaVersion int           `json:"schema_version"`
	Tool          string        `json:"tool"`
	ToolVersion   string        `json:"tool_version"`
	Target        string        `json:"target"`
	StartedAt     time.Time     `json:"started_at"`
	FinishedAt    time.Time     `json:"finished_at"`
	Options       Options       `json:"options"`
	Sources       []SourceStat  `json:"sources"`
	Subdomains    []Subdomain   `json:"subdomains"`
	Wildcard      *WildcardInfo `json:"wildcard,omitempty"`
	// Hosts holds one entry per scanned IP address, with its open ports.
	Hosts []Host `json:"hosts,omitempty"`
}

// Host is one IP address that was port scanned.
type Host struct {
	IP string `json:"ip"`
	// Names are the subdomains that resolve to this IP.
	Names []string `json:"names"`
	Ports []Port   `json:"ports"`
	// Filtered counts ports that did not answer at all (likely firewalled).
	Filtered int `json:"filtered,omitempty"`
}

// Port is one open port.
type Port struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Service  string `json:"service"`
	Banner   string `json:"banner,omitempty"`
}

// Options records the settings a run used, so a report can explain why two
// runs differ (for example a wider port range).
type Options struct {
	Sources    []string `json:"sources"`
	BruteForce bool     `json:"brute_force"`
	Resolver   string   `json:"resolver,omitempty"`
	PortScan   bool     `json:"port_scan"`
	Aggressive bool     `json:"aggressive"`
	Ports      string   `json:"ports,omitempty"`
	PortCount  int      `json:"port_count,omitempty"`
}

// SourceStat tells how one OSINT source did during the run.
type SourceStat struct {
	Name     string `json:"name"`
	Found    int    `json:"found"`
	Error    string `json:"error,omitempty"`
	Skipped  string `json:"skipped,omitempty"`
	Duration string `json:"duration"`
}

// Subdomain is one discovered host name.
type Subdomain struct {
	Name     string   `json:"name"`
	Sources  []string `json:"sources"`
	Resolved bool     `json:"resolved"`
	IPs      []string `json:"ips,omitempty"`
	CNAME    string   `json:"cname,omitempty"`
}

// WildcardInfo is set when the target answers DNS for random names.
type WildcardInfo struct {
	IPs []string `json:"ips"`
}
