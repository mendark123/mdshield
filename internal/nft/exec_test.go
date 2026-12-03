package nft

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeNFT records every run's input; it fails a run that contains "bad".
func fakeNFT(t *testing.T) string {
	dir := t.TempDir()
	log := filepath.Join(dir, "runs")
	script := filepath.Join(dir, "nft")
	os.WriteFile(script, []byte("#!/bin/sh\nin=$(cat)\nprintf '%s\\n---\\n' \"$in\" >> "+log+"\ncase \"$in\" in *bad*) exit 1;; esac\n"), 0o755)
	old := Binary
	Binary = script
	t.Cleanup(func() { Binary = old })
	return log
}

func TestAddElementLaterBatches(t *testing.T) {
	log := fakeNFT(t)
	for i := 1; i <= 50; i++ {
		AddElementLater("tempdeny4", netip.MustParsePrefix("192.0.2."+strconv.Itoa(i)+"/32"), time.Hour)
	}
	WaitQueued()
	b, _ := os.ReadFile(log)
	runs := strings.Count(string(b), "---")
	if runs > 2 || strings.Count(string(b), "add element inet mdshield tempdeny4 { 192.0.2.") != 50 {
		t.Fatalf("%d runs:\n%s", runs, b)
	}
	if !strings.Contains(string(b), "{ 192.0.2.7 timeout 3600s }") {
		t.Fatal(string(b))
	}
}

func TestAddElementLaterRetriesAlone(t *testing.T) {
	log := fakeNFT(t)
	AddElementLater("tempdeny4", netip.MustParsePrefix("192.0.2.1/32"), time.Hour)
	AddElementLater("bad", netip.MustParsePrefix("192.0.2.2/32"), time.Hour)
	AddElementLater("tempdeny4", netip.MustParsePrefix("192.0.2.3/32"), time.Hour)
	WaitQueued()
	b, _ := os.ReadFile(log)
	// one failed batch, then the three alone
	if n := strings.Count(string(b), "---"); n != 4 {
		t.Fatalf("%d runs:\n%s", n, b)
	}
}
