//go:build windows

package main

import (
	"encoding/binary"
	"reflect"
	"testing"
	"unicode/utf16"
)

func TestRunningDistributionsPreservesBusyUnicodeNames(t *testing.T) {
	want := []string{"Ubuntu-24.04", "Dev Linux", "Test-\u6d4b\u8bd5"}
	text := "\ufeffUbuntu-24.04\r\nDev Linux\r\nTest-\u6d4b\u8bd5\r\n"
	words := utf16.Encode([]rune(text))
	raw := make([]byte, len(words)*2)
	for i, word := range words {
		binary.LittleEndian.PutUint16(raw[i*2:], word)
	}
	if got, err := runningDistributions(raw); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("busy distributions lost: %q", got)
	}
	if got, err := runningDistributions([]byte("Ubuntu-24.04\r\n")); err != nil || !reflect.DeepEqual(got, want[:1]) {
		t.Fatal(got)
	}
	if got, err := runningDistributions([]byte("\r\n")); err != nil || len(got) != 0 {
		t.Fatal("idle output treated as busy", got)
	}
	for _, malformed := range [][]byte{{0}, {0xff, 0xfe, 0}, {0, 0}} {
		if _, err := runningDistributions(malformed); err == nil {
			t.Fatal("invalid inventory could trigger a restart", malformed)
		}
	}
}
