// Package portscan finds open TCP ports with plain connect() calls, so it
// needs no raw sockets, no root and no external tools such as nmap.
package portscan

import (
	"context"
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Options controls how hard the scanner pushes.
type Options struct {
	// Workers is how many connection attempts run at once, over all hosts.
	Workers int
	// PerHost caps parallel attempts against a single IP.
	PerHost int
	// Timeout is how long to wait for a connection.
	Timeout time.Duration
	// Rate caps new connection attempts per second (0 = no cap).
	Rate int
	// Retries is how many extra attempts a timed-out port gets.
	Retries int
	// BannerTimeout is how long to wait for a service to speak first.
	BannerTimeout time.Duration
	// NoBanner skips banner grabbing.
	NoBanner bool
}

// Polite is the default: gentle enough not to trip most IDS rate alarms or
// overload small servers.
func Polite() Options {
	return Options{Workers: 200, PerHost: 64, Timeout: 1500 * time.Millisecond, Rate: 300, Retries: 1, BannerTimeout: 3 * time.Second}
}

// Aggressive is fast and loud.
func Aggressive() Options {
	return Options{Workers: 1000, PerHost: 300, Timeout: 1 * time.Second, Rate: 0, Retries: 0, BannerTimeout: 2 * time.Second}
}

// OpenPort is one open port with what the service said.
type OpenPort struct {
	Port    int
	Service string
	Banner  string
}

// HostResult is the scan of one IP.
type HostResult struct {
	IP    string
	Ports []OpenPort
	// Filtered counts ports that timed out (likely firewalled).
	Filtered int
}

// Progress is called after each finished probe, never concurrently.
// It may be nil.
type Progress func(done, total int)

// Dialer opens TCP connections; tests replace it.
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// Scanner runs scans.
type Scanner struct {
	Opts Options
	Dial Dialer
}

// New returns a Scanner using real network connections.
func New(opts Options) *Scanner {
	d := &net.Dialer{}
	return &Scanner{Opts: opts, Dial: d.DialContext}
}

type job struct {
	ip   string
	port int
}

// Scan probes every port on every IP and returns results sorted by IP.
func (s *Scanner) Scan(ctx context.Context, ips []string, ports []int, progress Progress) []HostResult {
	o := s.Opts
	if o.Workers <= 0 {
		o.Workers = 100
	}
	if o.PerHost <= 0 || o.PerHost > o.Workers {
		o.PerHost = o.Workers
	}
	if o.Timeout <= 0 {
		o.Timeout = 2 * time.Second
	}

	total := len(ips) * len(ports)
	results := map[string]*HostResult{}
	hostSem := map[string]chan struct{}{}
	for _, ip := range ips {
		results[ip] = &HostResult{IP: ip}
		hostSem[ip] = make(chan struct{}, o.PerHost)
	}

	var tick <-chan time.Time
	if o.Rate > 0 {
		t := time.NewTicker(time.Second / time.Duration(o.Rate))
		defer t.Stop()
		tick = t.C
	}

	var mu sync.Mutex
	done := 0
	jobs := make(chan job)
	var wg sync.WaitGroup
	for i := 0; i < o.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				sem := hostSem[j.ip]
				sem <- struct{}{}
				st := s.probe(ctx, o, j, tick)
				<-sem
				mu.Lock()
				hr := results[j.ip]
				switch st.state {
				case stateOpen:
					hr.Ports = append(hr.Ports, st.open)
				case stateFiltered:
					hr.Filtered++
				}
				done++
				if progress != nil {
					progress(done, total)
				}
				mu.Unlock()
			}
		}()
	}

	// Interleave hosts so one slow host does not block the others and no
	// single host sees a burst of sequential ports.
feed:
	for _, p := range ports {
		for _, ip := range ips {
			select {
			case jobs <- job{ip, p}:
			case <-ctx.Done():
				break feed
			}
		}
	}
	close(jobs)
	wg.Wait()

	out := make([]HostResult, 0, len(ips))
	for _, ip := range ips {
		hr := results[ip]
		sort.Slice(hr.Ports, func(i, j int) bool { return hr.Ports[i].Port < hr.Ports[j].Port })
		out = append(out, *hr)
	}
	return out
}

type state int

const (
	stateClosed state = iota
	stateOpen
	stateFiltered
)

type probeResult struct {
	state state
	open  OpenPort
}

func (s *Scanner) probe(ctx context.Context, o Options, j job, tick <-chan time.Time) probeResult {
	addr := net.JoinHostPort(j.ip, strconv.Itoa(j.port))
	for attempt := 0; attempt <= o.Retries; attempt++ {
		if tick != nil {
			select {
			case <-tick:
			case <-ctx.Done():
				return probeResult{}
			}
		}
		if ctx.Err() != nil {
			return probeResult{}
		}
		dctx, cancel := context.WithTimeout(ctx, o.Timeout)
		conn, err := s.Dial(dctx, "tcp", addr)
		cancel()
		if err == nil {
			op := OpenPort{Port: j.port}
			if !o.NoBanner {
				op.Banner = grabBanner(conn, j.port, o.BannerTimeout)
			}
			conn.Close()
			op.Service = Identify(j.port, op.Banner)
			return probeResult{state: stateOpen, open: op}
		}
		if isRefused(err) {
			return probeResult{state: stateClosed}
		}
		// Timeouts and unreachable answers: try again if allowed.
	}
	return probeResult{state: stateFiltered}
}

func isRefused(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	// Windows reports WSAECONNREFUSED, which syscall does not map.
	msg := err.Error()
	return strings.Contains(msg, "refused") || strings.Contains(msg, "actively refused")
}
