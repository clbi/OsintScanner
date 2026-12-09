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
	// Networks tells who owns the address blocks that the resolved IPs are
	// in, one entry per block and AS.
	Networks []Network `json:"networks,omitempty"`
	// DNS holds the DNS records and mail/DNSSEC analysis of the target and
	// its subdomains.
	DNS *DNSReport `json:"dns,omitempty"`
}

// Network is an address block, who holds it and which AS announces it.
// It comes from RDAP (the registries' WHOIS successor) and Team Cymru's
// IP-to-ASN service.
type Network struct {
	// CIDR is the registered block, e.g. "193.10.0.0/16". A block that is
	// not a single prefix holds several, comma-separated.
	CIDR string `json:"cidr,omitempty"`
	// Range is the first and last address of the block.
	Range string `json:"range,omitempty"`
	// Name is the registry's name for the block (netname).
	Name   string `json:"name,omitempty"`
	Handle string `json:"handle,omitempty"`
	// Org is the organisation that holds the block.
	Org     string `json:"org,omitempty"`
	Country string `json:"country,omitempty"`
	// Registry is the RIR: ARIN, RIPE, APNIC, LACNIC or AFRINIC.
	Registry   string `json:"registry,omitempty"`
	AbuseEmail string `json:"abuse_email,omitempty"`
	// ASN and ASName name the autonomous system that announces the IP.
	ASN       int    `json:"asn,omitempty"`
	ASName    string `json:"as_name,omitempty"`
	BGPPrefix string `json:"bgp_prefix,omitempty"`
	// IPs are the scanned addresses that are in this block.
	IPs []string `json:"ips"`
	// Error is set when nothing could be looked up.
	Error string `json:"error,omitempty"`
}

// Owner returns a short name for who owns the network.
func (n *Network) Owner() string {
	switch {
	case n.Org != "":
		return n.Org
	case n.ASName != "":
		return n.ASName
	case n.Name != "":
		return n.Name
	}
	return ""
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
	// Product names a detected product, e.g. "Fortinet SSL VPN".
	Product string  `json:"product,omitempty"`
	Crypto  *Crypto `json:"crypto,omitempty"`
	// Fingerprint is what software the service appears to run.
	Fingerprint *Fingerprint `json:"fingerprint,omitempty"`
}

// Fingerprint is what a service tells about the software behind it, from
// headers, banners and the start page. Nothing here is verified: servers can
// hide or fake these values.
type Fingerprint struct {
	// Summary is one line, e.g. "nginx 1.24.0, PHP 8.2.12, WordPress 6.4".
	Summary  string     `json:"summary,omitempty"`
	Software []Software `json:"software,omitempty"`
	// OS is an operating system named by the service, e.g. "Ubuntu".
	OS   string    `json:"os,omitempty"`
	HTTP *HTTPInfo `json:"http,omitempty"`
}

// Software is one identified product.
type Software struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	// Source tells where it was seen, e.g. "Server header" or "SSH banner".
	Source string `json:"source"`
}

// HTTPInfo is the answer to one GET of the start page.
type HTTPInfo struct {
	URL      string `json:"url"`
	Status   int    `json:"status"`
	Title    string `json:"title,omitempty"`
	Location string `json:"location,omitempty"`
	// Headers holds the response headers that reveal software.
	Headers map[string]string `json:"headers,omitempty"`
}

// Post-quantum status of a service.
const (
	// PQSafe: key exchange and authentication are both post-quantum.
	PQSafe = "safe"
	// PQHybrid: post-quantum (hybrid) key exchange, classical authentication.
	// Traffic is protected against "harvest now, decrypt later".
	PQHybrid = "hybrid"
	// PQVulnerable: classical key exchange only.
	PQVulnerable = "vulnerable"
	// PQUnknown: crypto could not be determined.
	PQUnknown = "unknown"
)

// Crypto describes what cryptography a service uses.
type Crypto struct {
	// Protocol is "tls", "ssh", "ikev2", "openvpn" or "pptp".
	Protocol string `json:"protocol"`
	PQStatus string `json:"pq_status"`
	// Summary is one human-readable line, e.g. "TLS 1.3, X25519MLKEM768, AES-128-GCM".
	Summary string `json:"summary"`
	// PQ splits the post-quantum check in two: does the service support a
	// post-quantum key exchange, and is its certificate (or SSH host key)
	// post-quantum. Results saved before this field existed lack it; use
	// cryptoscan.Classify to derive it from the protocol details.
	PQ     *PQCheck `json:"pq,omitempty"`
	TLS    *TLSInfo `json:"tls,omitempty"`
	SSH    *SSHInfo `json:"ssh,omitempty"`
	IKE    *IKEInfo `json:"ike,omitempty"`
	Issues []Issue  `json:"issues,omitempty"`
}

// Answers in a PQCheck.
const (
	// PQYes: post-quantum.
	PQYes = "yes"
	// PQPartial: only part is post-quantum, e.g. a PQ signature on a
	// classical key.
	PQPartial = "partial"
	// PQNo: classical only.
	PQNo = "no"
	// PQNone: the protocol has no certificate or host key to check.
	PQNone = "none"
)

// PQCheck is the post-quantum check of a service, in two parts.
type PQCheck struct {
	// KEX tells whether the service supports a post-quantum (hybrid) key
	// exchange such as X25519MLKEM768: "yes", "no" or "unknown".
	KEX string `json:"kex"`
	// KEXAlgorithms lists the post-quantum key exchanges it accepts.
	KEXAlgorithms []string `json:"kex_algorithms,omitempty"`
	// KEXPreferred is set when the server picks a post-quantum key
	// exchange by itself when the client offers one.
	KEXPreferred bool `json:"kex_preferred,omitempty"`
	// Cert tells whether the server certificate (SSH: host key) is
	// post-quantum, e.g. ML-DSA or SLH-DSA: "yes", "partial", "no",
	// "unknown" or "none".
	Cert string `json:"cert"`
	// CertAlgorithm names the key and signature, e.g. "ECDSA-P-256 · ECDSA-SHA256".
	CertAlgorithm string `json:"cert_algorithm,omitempty"`
}

// Issue is one finding about a service's crypto.
type Issue struct {
	// Severity is "high", "medium", "low" or "info".
	Severity string `json:"severity"`
	Text     string `json:"text"`
}

// TLSInfo is the result of TLS handshakes with a service.
type TLSInfo struct {
	SNI      string `json:"sni,omitempty"`
	STARTTLS string `json:"starttls,omitempty"`
	Version  string `json:"version"`
	Cipher   string `json:"cipher"`
	// KeyExchange is the negotiated group, e.g. "X25519MLKEM768".
	KeyExchange string `json:"key_exchange"`
	// PQGroups lists hybrid post-quantum groups the server accepts.
	PQGroups []string `json:"pq_groups,omitempty"`
	// LegacyVersions lists accepted versions older than TLS 1.2.
	LegacyVersions []string  `json:"legacy_versions,omitempty"`
	TLS13          bool      `json:"tls13"`
	Cert           *CertInfo `json:"cert,omitempty"`
}

// CertInfo describes the leaf certificate.
type CertInfo struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	SANs               []string  `json:"sans,omitempty"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	KeyType            string    `json:"key_type"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	PQSignature        bool      `json:"pq_signature"`
	// PQKey is set when the certificate's public key is post-quantum.
	PQKey       bool   `json:"pq_key,omitempty"`
	SelfSigned  bool   `json:"self_signed"`
	Trusted     bool   `json:"trusted"`
	VerifyError string `json:"verify_error,omitempty"`
}

// SSHInfo lists what an SSH server offers in its key exchange init.
type SSHInfo struct {
	Banner   string   `json:"banner"`
	Kex      []string `json:"kex"`
	HostKeys []string `json:"host_keys"`
	Ciphers  []string `json:"ciphers"`
	MACs     []string `json:"macs"`
	PQKex    []string `json:"pq_kex,omitempty"`
}

// IKEInfo is what an IKEv2 responder chose from our proposals.
type IKEInfo struct {
	Encryption string `json:"encryption,omitempty"`
	PRF        string `json:"prf,omitempty"`
	Integrity  string `json:"integrity,omitempty"`
	DHGroup    string `json:"dh_group,omitempty"`
	// AdditionalKE is the RFC 9370 additional key exchange, e.g. "ML-KEM-768".
	AdditionalKE string `json:"additional_ke,omitempty"`
	// Notify is set when the responder answered with an error notification.
	Notify string `json:"notify,omitempty"`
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
	CryptoScan bool     `json:"crypto_scan"`
	VPNProbes  bool     `json:"vpn_probes"`
	// Fingerprint is true when services were asked what software they run.
	Fingerprint bool `json:"fingerprint,omitempty"`
	NetOwner    bool `json:"net_owner"`
	DNSRecords  bool `json:"dns_records"`
	// ZoneTransfer is set when AXFR was attempted against the name servers.
	ZoneTransfer bool `json:"zone_transfer"`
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

// DNSReport is everything found in DNS for the target and its subdomains.
type DNSReport struct {
	// Resolver lists the recursive resolvers that were asked.
	Resolver string    `json:"resolver"`
	Names    []DNSName `json:"names"`
	// Truncated is set when there were more names than the configured limit.
	Truncated int         `json:"truncated,omitempty"`
	DNSSEC    *DNSSECInfo `json:"dnssec,omitempty"`
	// DKIM lists keys found under common selectors of the target.
	DKIM          []DKIMKey      `json:"dkim,omitempty"`
	DKIMSelectors int            `json:"dkim_selectors_tried,omitempty"`
	MTASTS        *MTASTSInfo    `json:"mta_sts,omitempty"`
	TLSRPT        string         `json:"tls_rpt,omitempty"`
	BIMI          string         `json:"bimi,omitempty"`
	ZoneTransfer  []ZoneTransfer `json:"zone_transfer,omitempty"`
	Issues        []DNSIssue     `json:"issues,omitempty"`
}

// DNSName holds the records of one name.
type DNSName struct {
	Name    string      `json:"name"`
	Records []DNSRecord `json:"records"`
	SPF     *SPFInfo    `json:"spf,omitempty"`
	DMARC   *DMARCInfo  `json:"dmarc,omitempty"`
	// NXDomain is set when the name does not exist in DNS at all.
	NXDomain bool `json:"nxdomain,omitempty"`
}

// DNSRecord is one resource record in presentation form.
type DNSRecord struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl"`
}

// SPFInfo is a parsed SPF policy (RFC 7208).
type SPFInfo struct {
	Record     string   `json:"record"`
	Mechanisms []string `json:"mechanisms"`
	// All is the qualifier of the final "all": "-", "~", "?", "+" or "" if missing.
	All string `json:"all"`
	// Lookups counts DNS-querying terms, following includes (limit is 10).
	Lookups  int      `json:"lookups"`
	Includes []string `json:"includes,omitempty"`
	Redirect string   `json:"redirect,omitempty"`
	// Count is how many SPF records the name has (more than one is an error).
	Count int `json:"count"`
}

// DMARCInfo is a parsed DMARC policy (RFC 7489).
type DMARCInfo struct {
	Record          string   `json:"record"`
	Policy          string   `json:"policy"`
	SubdomainPolicy string   `json:"subdomain_policy,omitempty"`
	Pct             int      `json:"pct"`
	RUA             []string `json:"rua,omitempty"`
	RUF             []string `json:"ruf,omitempty"`
	ADKIM           string   `json:"adkim,omitempty"`
	ASPF            string   `json:"aspf,omitempty"`
	// Inherited is set when the policy comes from the organisational domain.
	Inherited bool `json:"inherited,omitempty"`
}

// DKIMKey is one DKIM public key found in DNS.
type DKIMKey struct {
	Selector string `json:"selector"`
	KeyType  string `json:"key_type"`
	Bits     int    `json:"bits,omitempty"`
	Revoked  bool   `json:"revoked,omitempty"`
	Record   string `json:"record"`
	PQStatus string `json:"pq_status"`
}

// DNSSECInfo tells whether the zone is signed and with what.
type DNSSECInfo struct {
	Signed bool `json:"signed"`
	// Validated is the resolver's AD flag: the chain of trust checks out.
	Validated  bool     `json:"validated"`
	DS         []string `json:"ds,omitempty"`
	DNSKEY     []string `json:"dnskey,omitempty"`
	Algorithms []string `json:"algorithms,omitempty"`
	// PQStatus is always "vulnerable" for signed zones today: no
	// post-quantum DNSSEC algorithm is standardised yet.
	PQStatus string `json:"pq_status,omitempty"`
}

// MTASTSInfo is the MTA-STS record and policy (RFC 8461).
type MTASTSInfo struct {
	Record string   `json:"record"`
	Mode   string   `json:"mode,omitempty"`
	MX     []string `json:"mx,omitempty"`
	MaxAge int      `json:"max_age,omitempty"`
	Error  string   `json:"error,omitempty"`
}

// ZoneTransfer is one AXFR attempt against a name server.
type ZoneTransfer struct {
	Server  string `json:"server"`
	Allowed bool   `json:"allowed"`
	Records int    `json:"records,omitempty"`
	Error   string `json:"error,omitempty"`
}

// DNSIssue is one finding about a name's DNS.
type DNSIssue struct {
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Text     string `json:"text"`
}
