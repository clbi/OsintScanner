package portscan

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	top, err := ParsePorts("")
	if err != nil || len(top) != 1000 {
		t.Fatalf("default = %d ports, %v", len(top), err)
	}
	all, _ := ParsePorts("all")
	if len(all) != 65535 {
		t.Fatalf("all = %d", len(all))
	}
	p, err := ParsePorts("443, 22,80-82,22")
	if err != nil || len(p) != 5 || p[0] != 22 || p[4] != 443 {
		t.Fatalf("list = %v, %v", p, err)
	}
	mixed, _ := ParsePorts("top1000,51820")
	if len(mixed) != 1001 {
		t.Fatalf("mixed = %d", len(mixed))
	}
	for _, bad := range []string{"0", "70000", "10-5", "abc", ","} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestIdentify(t *testing.T) {
	cases := map[string]string{
		"SSH-2.0-OpenSSH_9.6":         "ssh",
		"HTTP/1.1 200 OK":             "http",
		"220 mail.example.com ESMTP":  "smtp",
		"220 ProFTPD Server":          "ftp",
		"* OK [CAPABILITY IMAP4rev1]": "imap",
	}
	for banner, want := range cases {
		if got := Identify(9999, banner); got != want {
			t.Errorf("Identify(%q) = %q want %q", banner, got, want)
		}
	}
	if Identify(443, "") != "https" || Identify(12345, "") != "unknown" {
		t.Error("port fallback wrong")
	}
}

func TestCleanBanner(t *testing.T) {
	got := cleanBanner([]byte("SSH-2.0-OpenSSH\r\n\x00\x01junk\r\nthird line\r\n"))
	if got != "SSH-2.0-OpenSSH | junk" {
		t.Errorf("got %q", got)
	}
}

// TestScanLocal scans real listeners on localhost: one that greets, one
// silent, and a closed port.
func TestScanLocal(t *testing.T) {
	greet, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback:", err)
	}
	defer greet.Close()
	go func() {
		for {
			c, err := greet.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-TestServer\r\n"))
			c.Close()
		}
	}()
	silent, _ := net.Listen("tcp", "127.0.0.1:0")
	defer silent.Close()
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			time.Sleep(300 * time.Millisecond)
			c.Close()
		}
	}()
	closedL, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closedL.Addr().(*net.TCPAddr).Port
	closedL.Close()

	gp := greet.Addr().(*net.TCPAddr).Port
	sp := silent.Addr().(*net.TCPAddr).Port

	opts := Polite()
	opts.Rate = 0
	opts.BannerTimeout = 200 * time.Millisecond
	done := 0
	res := New(opts).Scan(context.Background(), []string{"127.0.0.1"}, []int{gp, sp, closedPort},
		func(d, total int) { done = d })
	if done != 3 {
		t.Errorf("progress done = %d", done)
	}
	if len(res) != 1 || len(res[0].Ports) != 2 {
		t.Fatalf("result = %+v", res)
	}
	byPort := map[int]OpenPort{}
	for _, p := range res[0].Ports {
		byPort[p.Port] = p
	}
	if byPort[gp].Service != "ssh" || byPort[gp].Banner != "SSH-2.0-TestServer" {
		t.Errorf("greeting port = %+v", byPort[gp])
	}
	if _, ok := byPort[sp]; !ok {
		t.Errorf("silent port %s not found", strconv.Itoa(sp))
	}
}

func TestScanTimeoutIsFiltered(t *testing.T) {
	s := &Scanner{
		Opts: Options{Workers: 2, Timeout: 50 * time.Millisecond, Retries: 1},
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	res := s.Scan(context.Background(), []string{"192.0.2.1"}, []int{1, 2}, nil)
	if res[0].Filtered != 2 || len(res[0].Ports) != 0 {
		t.Fatalf("got %+v", res[0])
	}
}
