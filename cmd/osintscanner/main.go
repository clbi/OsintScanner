// Command osintscanner maps a domain's attack surface from public sources.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/clbi/OsintScanner/internal/config"
	"github.com/clbi/OsintScanner/internal/osint"
	"github.com/clbi/OsintScanner/internal/report"
	"github.com/clbi/OsintScanner/internal/scan"
)

// Set by the release build via -ldflags.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

const usage = `osintscanner - map a domain's internet-facing services

Usage:
  osintscanner scan [flags] <domain>   Run a scan
  osintscanner report <file.json>...   Rebuild HTML reports from saved runs
  osintscanner sources                 List OSINT sources
  osintscanner config                  Print the default config as JSON
  osintscanner version                 Print version

Run "osintscanner scan -h" for scan flags.

Only scan domains you own or have permission to test.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "scan":
		os.Exit(runScan(os.Args[2:]))
	case "report":
		os.Exit(runReport(os.Args[2:]))
	case "sources":
		for _, n := range osint.Names() {
			fmt.Println(n)
		}
	case "config":
		b, _ := json.MarshalIndent(config.Default(), "", "  ")
		fmt.Println(string(b))
	case "version", "-v", "--version":
		fmt.Printf("osintscanner %s (commit %s, built %s)\n", version, commit, date)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	var (
		cfgPath     = fs.String("config", "", "JSON config file (see 'osintscanner config')")
		out         = fs.String("o", "", "output directory")
		sources     = fs.String("sources", "", "comma-separated OSINT sources (default all)")
		resolver    = fs.String("resolver", "", "DNS server to use, e.g. 1.1.1.1")
		dnsWorkers  = fs.Int("dns-workers", 0, "parallel DNS lookups")
		noBrute     = fs.Bool("no-brute", false, "do not guess common subdomain names")
		wordlist    = fs.String("wordlist", "", "file with subdomain labels to guess, one per line")
		noDNSRecs   = fs.Bool("no-dns-records", false, "skip the DNS record lookup (MX, TXT, SPF, DMARC, DKIM, DNSSEC …)")
		axfr        = fs.Bool("axfr", false, "try a zone transfer (AXFR) against the name servers (also done with -aggressive)")
		onlyLive    = fs.Bool("only-resolved", false, "drop names that do not resolve")
		httpTimeout = fs.Duration("http-timeout", 0, "timeout per OSINT request")
		quiet       = fs.Bool("q", false, "no progress output")
		noPorts     = fs.Bool("no-portscan", false, "skip the port scan")
		ports       = fs.String("ports", "", `ports to scan: "top1000" (default), "all" or e.g. "22,80,443,8000-8100"`)
		aggressive  = fs.Bool("aggressive", false, "fast, loud port scan (default is polite)")
		portWorkers = fs.Int("port-workers", 0, "parallel connection attempts (overrides mode)")
		portTimeout = fs.Duration("port-timeout", 0, "connect timeout per port (overrides mode)")
		portRate    = fs.Int("rate", 0, "max new connections per second (overrides mode)")
		ipv6        = fs.Bool("ipv6", false, "also port scan IPv6 addresses")
		maxHosts    = fs.Int("max-hosts", -1, "max IPs to port scan, 0 = no limit (default 256)")
		noCrypto    = fs.Bool("no-crypto", false, "skip the crypto / post-quantum checks")
		noVPN       = fs.Bool("no-vpn", false, "skip UDP VPN probes (IKEv2, OpenVPN) and SSL VPN detection")
		cryptoTO    = fs.Duration("crypto-timeout", 0, "timeout per crypto handshake (default 6s)")
		noFP        = fs.Bool("no-fingerprint", false, "do not ask services what software they run (headers, banners)")
		noOwner     = fs.Bool("no-owner", false, "skip looking up who owns each IP's network (RDAP, ASN)")
	)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: osintscanner scan [flags] <domain>")
		fs.PrintDefaults()
	}
	// Allow flags after the domain too: "scan example.com -o out".
	flagArgs, pos := splitArgs(args)
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	pos = append(pos, fs.Args()...)
	if len(pos) != 1 {
		fs.Usage()
		return 2
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 1
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "o":
			cfg.OutputDir = *out
		case "report":
			os.Exit(runReport(os.Args[2:]))
		case "sources":
			cfg.Sources = strings.Split(*sources, ",")
		case "resolver":
			cfg.Resolver = *resolver
		case "dns-workers":
			cfg.DNSWorkers = *dnsWorkers
		case "no-brute":
			cfg.BruteForce = !*noBrute
		case "wordlist":
			cfg.Wordlist = *wordlist
		case "no-dns-records":
			cfg.DNSRecords = !*noDNSRecs
		case "axfr":
			cfg.ZoneTransfer = *axfr
		case "only-resolved":
			cfg.IncludeUnresolved = !*onlyLive
		case "http-timeout":
			cfg.HTTPTimeout = config.Duration(*httpTimeout)
		case "no-portscan":
			cfg.PortScan = !*noPorts
		case "ports":
			cfg.Ports = *ports
		case "aggressive":
			cfg.Aggressive = *aggressive
		case "port-workers":
			cfg.PortWorkers = *portWorkers
		case "port-timeout":
			cfg.PortTimeout = config.Duration(*portTimeout)
		case "rate":
			cfg.PortRate = *portRate
		case "ipv6":
			cfg.IPv6 = *ipv6
		case "max-hosts":
			cfg.MaxHosts = *maxHosts
		case "no-crypto":
			cfg.CryptoScan = !*noCrypto
		case "no-vpn":
			cfg.VPNProbes = !*noVPN
		case "crypto-timeout":
			cfg.CryptoTimeout = config.Duration(*cryptoTO)
		case "no-fingerprint":
			cfg.Fingerprint = !*noFP
		case "no-owner":
			cfg.NetOwner = !*noOwner
		}
	})

	log := func(format string, a ...any) {
		if !*quiet {
			fmt.Fprintf(os.Stderr, format+"\n", a...)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	start := time.Now()
	res, err := scan.Run(ctx, cfg, pos[0], version, log)
	if res == nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		return 1
	}
	if err != nil {
		log("Scan interrupted (%v); saving partial result", err)
	}
	path, werr := scan.WriteJSON(cfg.OutputDir, res)
	if werr != nil {
		fmt.Fprintln(os.Stderr, "write:", werr)
		return 1
	}
	htmlPath, rerr := report.Write(cfg.OutputDir, res)
	if rerr != nil {
		fmt.Fprintln(os.Stderr, "report:", rerr)
		return 1
	}

	live := 0
	for _, s := range res.Subdomains {
		if s.Resolved {
			live++
		}
	}
	open := 0
	for _, h := range res.Hosts {
		open += len(h.Ports)
	}
	log("Done in %s: %d names, %d resolve, %d IPs scanned, %d open ports.",
		time.Since(start).Round(time.Second), len(res.Subdomains), live, len(res.Hosts), open)
	log("Data:   %s", path)
	log("Report: %s", htmlPath)
	if err != nil {
		return 130
	}
	return 0
}

// splitArgs separates flags from positional arguments so that flags may come
// after the domain. A flag's value is kept with it when it is a separate word.
func splitArgs(args []string) (flags, pos []string) {
	boolFlags := map[string]bool{
		"no-brute": true, "only-resolved": true, "q": true, "h": true, "help": true,
		"no-portscan": true, "aggressive": true, "ipv6": true, "no-crypto": true, "no-vpn": true, "no-fingerprint": true,
		"no-owner": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			pos = append(pos, a)
			continue
		}
		flags = append(flags, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") || boolFlags[name] {
			continue
		}
		if i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return flags, pos
}

// runReport rebuilds the HTML report for saved JSON results, comparing each
// with the earlier runs in the same directory.
func runReport(files []string) int {
	if len(files) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: osintscanner report <result.json>...")
		return 2
	}
	status := 0
	for _, f := range files {
		res, err := report.LoadResult(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			status = 1
			continue
		}
		out, err := report.Write(filepath.Dir(f), res)
		if err != nil {
			fmt.Fprintln(os.Stderr, f+":", err)
			status = 1
			continue
		}
		fmt.Println(out)
	}
	return status
}
