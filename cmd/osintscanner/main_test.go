package main

import (
	"reflect"
	"testing"
)

func TestSplitArgs(t *testing.T) {
	flags, pos := splitArgs([]string{"example.com", "-o", "out", "--no-brute", "-sources=crtsh"})
	if !reflect.DeepEqual(flags, []string{"-o", "out", "--no-brute", "-sources=crtsh"}) {
		t.Errorf("flags = %v", flags)
	}
	if !reflect.DeepEqual(pos, []string{"example.com"}) {
		t.Errorf("pos = %v", pos)
	}
}
