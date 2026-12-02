package systrack

import (
	"os"
	"testing"

	"github.com/mendark123/mdshield/internal/config"
)

// TestRealScan prints what the scanners report on this machine
// (MDSHIELD_REAL_SCAN=1 go test -run RealScan -v ./internal/systrack).
func TestRealScan(t *testing.T) {
	if os.Getenv("MDSHIELD_REAL_SCAN") == "" {
		t.Skip("set MDSHIELD_REAL_SCAN=1")
	}
	for _, f := range ScanProcesses(config.Default().Process) {
		t.Logf("PROCESS %s | cmd=%q", f.Summary(), f.Cmd)
	}
	for _, f := range ScanDirs(config.Default().DirWatch, "") {
		t.Logf("FILE    %s", f.Summary())
	}
}
