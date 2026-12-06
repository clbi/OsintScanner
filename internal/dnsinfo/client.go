package dnsinfo

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// Client sends DNS queries to a list of recursive resolvers, trying the next
// one when a server does not answer.
type Client struct {
	Servers []string
	Timeout time.Duration
}

// DefaultServers are used when no resolver is configured. Public resolvers
// are used instead of the system one because they pass DNSSEC data through
// and work the same on every platform.
var DefaultServers = []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}

// NewClient returns a client for server ("1.1.1.1" or "1.1.1.1:53"), or for
// DefaultServers when server is empty.
func NewClient(server string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	c := &Client{Timeout: timeout}
	if server != "" {
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(server, "53")
		}
		c.Servers = []string{server}
	} else {
		c.Servers = append([]string(nil), DefaultServers...)
	}
	return c
}

// Query asks for name/qtype. do requests DNSSEC records (RRSIG etc).
func (c *Client) Query(ctx context.Context, name string, qtype uint16, do bool) (*Msg, error) {
	var last error
	for _, s := range c.Servers {
		m, err := c.exchange(ctx, s, name, qtype, do)
		if err == nil && m.Rcode != RcodeServFail && m.Rcode != RcodeRefused {
			return m, nil
		}
		if err == nil {
			err = fmt.Errorf("%s answered rcode %d", s, m.Rcode)
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last
}

func (c *Client) exchange(ctx context.Context, server, name string, qtype uint16, do bool) (*Msg, error) {
	id := randomID()
	q, err := buildQuery(id, name, qtype, do)
	if err != nil {
		return nil, err
	}
	m, err := c.udp(ctx, server, q, id)
	if err == nil && !m.Truncated {
		return m, nil
	}
	if err != nil && ctx.Err() != nil {
		return nil, err
	}
	// Truncated (or UDP blocked): retry over TCP.
	return c.tcp(ctx, server, q, id)
}

func (c *Client) deadline(ctx context.Context) time.Time {
	d := time.Now().Add(c.Timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(d) {
		return dl
	}
	return d
}

func (c *Client) udp(ctx context.Context, server string, q []byte, id uint16) (*Msg, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(c.deadline(ctx))
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		m, err := parseMsg(buf[:n])
		if err != nil || m.ID != id {
			continue // stray or broken packet; wait for ours
		}
		return m, nil
	}
}

func (c *Client) tcp(ctx context.Context, server string, q []byte, id uint16) (*Msg, error) {
	conn, err := c.dialTCP(ctx, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := writeTCP(conn, q); err != nil {
		return nil, err
	}
	b, err := readTCP(conn)
	if err != nil {
		return nil, err
	}
	m, err := parseMsg(b)
	if err != nil {
		return nil, err
	}
	if m.ID != id {
		return nil, errors.New("dns: id mismatch")
	}
	return m, nil
}

func (c *Client) dialTCP(ctx context.Context, server string) (net.Conn, error) {
	d := net.Dialer{Timeout: c.Timeout}
	conn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(c.deadline(ctx))
	return conn, nil
}

func writeTCP(conn net.Conn, q []byte) error {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
	_, err := conn.Write(append(b, q...))
	return err
}

func readTCP(conn net.Conn) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(conn, b)
	return b, err
}

// AXFRResult is the outcome of one zone transfer attempt.
type AXFRResult struct {
	Allowed bool
	Records int
	Names   []string
	Err     error
}

// AXFR asks server (an authoritative name server, "ip:53") for a full copy of
// zone. It reads at most maxRecords records and never stores record data,
// only the count and the distinct owner names.
func (c *Client) AXFR(ctx context.Context, server, zone string, maxRecords int) AXFRResult {
	conn, err := c.dialTCP(ctx, server)
	if err != nil {
		return AXFRResult{Err: err}
	}
	defer conn.Close()
	id := randomID()
	q, err := buildQuery(id, zone, TypeAXFR, false)
	if err != nil {
		return AXFRResult{Err: err}
	}
	if err := writeTCP(conn, q); err != nil {
		return AXFRResult{Err: err}
	}
	res := AXFRResult{}
	seen := map[string]bool{}
	soas := 0
	for res.Records < maxRecords {
		b, err := readTCP(conn)
		if err != nil {
			if res.Records == 0 {
				res.Err = err
			}
			break
		}
		m, err := parseMsg(b)
		if err != nil {
			res.Err = err
			break
		}
		if m.Rcode != RcodeSuccess {
			res.Err = fmt.Errorf("refused (rcode %d)", m.Rcode)
			break
		}
		if len(m.Answers) == 0 {
			break
		}
		for _, rr := range m.Answers {
			res.Records++
			if rr.Type == TypeSOA {
				soas++
			}
			if !seen[rr.Name] {
				seen[rr.Name] = true
				res.Names = append(res.Names, rr.Name)
			}
		}
		if soas >= 2 {
			break
		}
	}
	res.Allowed = res.Records > 1 && res.Err == nil
	return res
}
