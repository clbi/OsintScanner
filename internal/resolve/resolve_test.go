package resolve

import "testing"

func TestIsWildcardHit(t *testing.T) {
	wc := []string{"1.1.1.1", "2.2.2.2"}
	if !IsWildcardHit(Answer{IPs: []string{"1.1.1.1"}}, wc) {
		t.Error("expected wildcard hit")
	}
	if IsWildcardHit(Answer{IPs: []string{"1.1.1.1", "3.3.3.3"}}, wc) {
		t.Error("mixed answer is not a wildcard hit")
	}
	if IsWildcardHit(Answer{IPs: []string{"1.1.1.1"}}, nil) {
		t.Error("no wildcard means no hit")
	}
}

func TestNewAddsPort(t *testing.T) {
	if r := New("1.1.1.1", 0, 0); r.Server != "1.1.1.1:53" || r.Workers != 50 {
		t.Errorf("got %+v", r)
	}
}
