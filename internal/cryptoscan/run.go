package cryptoscan

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/clbi/OsintScanner/internal/model"
)

// Scanner probes services for their cryptography.
type Scanner struct {
	Dial    Dialer
	Timeout time.Duration
	Workers int
	// UDP enables the UDP VPN probes (IKEv2 on 500/4500, OpenVPN on 1194).
	UDP bool
	// SSLVPN enables looking for SSL VPN login pages on HTTPS ports.
	SSLVPN bool
}

// New returns a Scanner that uses real network connections.
func New(workers int, timeout time.Duration) *Scanner {
	if workers <= 0 {
		workers = 20
	}
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	d := &net.Dialer{}
	return &Scanner{Dial: d.DialContext, Timeout: timeout, Workers: workers, UDP: true, SSLVPN: true}
}

// Progress is called after each finished probe, never concurrently.
type Progress func(done, total int)

type cryptoJob struct {
	host int
	port int // index into host's Ports, or -1 for a UDP probe
	udp  int // UDP port number when port == -1
}

// Run fills in Crypto (and Product) for every open port in hosts and adds
// UDP VPN services it finds. hosts is changed in place.
func (s *Scanner) Run(ctx context.Context, hosts []model.Host, progress Progress) {
	var jobs []cryptoJob
	for hi, h := range hosts {
		for pi := range h.Ports {
			jobs = append(jobs, cryptoJob{host: hi, port: pi})
		}
		if s.UDP {
			for _, up := range []int{500, 4500, 1194} {
				jobs = append(jobs, cryptoJob{host: hi, port: -1, udp: up})
			}
		}
	}

	var mu sync.Mutex
	var udpFound = map[int][]model.Port{}
	done := 0
	ch := make(chan cryptoJob)
	var wg sync.WaitGroup
	for i := 0; i < s.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				h := hosts[j.host]
				sni := pickSNI(h.Names)
				if j.port >= 0 {
					p := h.Ports[j.port] // copy; written back under lock
					s.probePort(ctx, h.IP, sni, &p)
					mu.Lock()
					hosts[j.host].Ports[j.port] = p
				} else {
					found, ok := s.probeUDP(ctx, h.IP, j.udp)
					mu.Lock()
					if ok {
						udpFound[j.host] = append(udpFound[j.host], found)
					}
				}
				done++
				if progress != nil {
					progress(done, len(jobs))
				}
				mu.Unlock()
			}
		}()
	}
	for _, j := range jobs {
		select {
		case ch <- j:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(ch)
	wg.Wait()

	for hi := range hosts {
		for pi := range hosts[hi].Ports {
			if c := hosts[hi].Ports[pi].Crypto; c != nil {
				c.PQ = Classify(c)
			}
		}
	}
	for hi, ports := range udpFound {
		for i := range ports {
			ports[i].Crypto.PQ = Classify(ports[i].Crypto)
		}
		hosts[hi].Ports = append(hosts[hi].Ports, ports...)
		sort.SliceStable(hosts[hi].Ports, func(a, b int) bool {
			pa, pb := hosts[hi].Ports[a], hosts[hi].Ports[b]
			if pa.Port != pb.Port {
				return pa.Port < pb.Port
			}
			return pa.Protocol < pb.Protocol
		})
	}
}

// probePort decides what to try on one open TCP port.
func (s *Scanner) probePort(ctx context.Context, ip, sni string, p *model.Port) {
	banner := strings.ToLower(p.Banner)
	switch {
	case strings.HasPrefix(banner, "ssh-") || (p.Service == "ssh" && banner == ""):
		if cr, err := s.probeSSH(ctx, ip, p.Port); err == nil {
			p.Service = "ssh"
			p.Crypto = cr
		}
		return
	case p.Port == 1723:
		p.Service = "pptp"
		p.Crypto = pptpCrypto()
		return
	case p.Port == 1194:
		if s.probeOpenVPNTCP(ctx, ip, p.Port) {
			p.Service = "openvpn"
			p.Crypto = openVPNCrypto()
			return
		}
	}

	dialect := ""
	if banner != "" {
		dialect = starttlsFor(p.Port, p.Service)
		if dialect == "" {
			return // plaintext service without STARTTLS (e.g. HTTP)
		}
	}
	cr, ok := s.probeTLS(ctx, tlsTarget{ip: ip, port: p.Port, sni: sni, starttls: dialect})
	if !ok {
		return
	}
	p.Crypto = cr
	if dialect == "" && (p.Service == "unknown" || p.Service == "http" || strings.HasPrefix(p.Service, "http-")) {
		p.Service = "tls"
		if p.Port == 443 || p.Port == 8443 || p.Port == 4443 || p.Port == 10443 || p.Port == 7443 {
			p.Service = "https"
		}
	}
	if s.SSLVPN && (p.Service == "https" || p.Service == "https-alt" || p.Service == "tls") {
		if prod := s.detectSSLVPN(ctx, ip, p.Port, sni); prod != "" {
			p.Product = prod
			p.Crypto.Summary = prod + ": " + p.Crypto.Summary
		}
	}
}

func (s *Scanner) probeUDP(ctx context.Context, ip string, port int) (model.Port, bool) {
	switch port {
	case 500, 4500:
		if cr, ok := s.probeIKE(ctx, ip, port); ok {
			svc := "ike"
			if port == 4500 {
				svc = "ipsec-nat-t"
			}
			return model.Port{Port: port, Protocol: "udp", Service: svc, Crypto: cr}, true
		}
	case 1194:
		if cr, ok := s.probeOpenVPNUDP(ctx, ip, port); ok {
			return model.Port{Port: port, Protocol: "udp", Service: "openvpn", Crypto: cr}, true
		}
	}
	return model.Port{}, false
}

// pickSNI chooses the name to send in TLS: the shortest one, which is
// usually the apex or the main service name.
func pickSNI(names []string) string {
	best := ""
	for _, n := range names {
		if best == "" || len(n) < len(best) || (len(n) == len(best) && n < best) {
			best = n
		}
	}
	return best
}
