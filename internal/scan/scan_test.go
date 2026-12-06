package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/clbi/OsintScanner/internal/model"
)

func TestHostLess(t *testing.T) {
	in := []string{"www.example.com", "b.a.example.com", "example.com", "a.example.com", "api.example.com"}
	sort.Slice(in, func(i, j int) bool { return hostLess(in[i], in[j]) })
	want := "example.com a.example.com b.a.example.com api.example.com www.example.com"
	if got := strings.Join(in, " "); got != want {
		t.Fatalf("got %s", got)
	}
}

func TestParseWordlist(t *testing.T) {
	got, err := parseWordlist(strings.NewReader("www\n# comment\n\nWWW\napi\n"))
	if err != nil || strings.Join(got, ",") != "www,api" {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestWriteJSON(t *testing.T) {
	dir := t.TempDir()
	res := &model.Result{SchemaVersion: model.SchemaVersion, Target: "example.com",
		StartedAt: time.Date(2026, 12, 6, 8, 30, 0, 0, time.UTC)}
	path, err := WriteJSON(dir, res)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) != "example.com_20261206T083000Z.json" {
		t.Errorf("name = %s", path)
	}
	b, _ := os.ReadFile(path)
	var back model.Result
	if err := json.Unmarshal(b, &back); err != nil || back.Target != "example.com" {
		t.Fatalf("round trip: %v %+v", err, back)
	}
}

func TestIPNames(t *testing.T) {
	subs := []model.Subdomain{
		{Name: "b.example.com", IPs: []string{"10.0.0.2", "2001:db8::1"}},
		{Name: "a.example.com", IPs: []string{"10.0.0.2", "10.0.0.10"}},
	}
	got := ipNames(subs, false)
	if len(got) != 2 || strings.Join(got["10.0.0.2"], ",") != "a.example.com,b.example.com" {
		t.Fatalf("v4 only: %v", got)
	}
	if len(ipNames(subs, true)) != 3 {
		t.Fatal("ipv6 not included")
	}
	ips := []string{"2001:db8::1", "10.0.0.10", "10.0.0.2"}
	sort.Slice(ips, func(i, j int) bool { return ipLess(ips[i], ips[j]) })
	if strings.Join(ips, " ") != "10.0.0.2 10.0.0.10 2001:db8::1" {
		t.Fatalf("order: %v", ips)
	}
}
