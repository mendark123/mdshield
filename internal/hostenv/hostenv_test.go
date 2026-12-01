package hostenv

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mendark123/mdshield/internal/config"
)

func TestDetection(t *testing.T) {
	Root = t.TempDir()
	defer func() { Root = "" }()
	c := config.Default()
	c.Docker.Interfaces = []string{"nonexistent-if*"}

	if on, _ := Docker(c); on {
		t.Fatal("docker detected on empty root")
	}
	os.MkdirAll(filepath.Join(Root, "run"), 0o755)
	os.WriteFile(filepath.Join(Root, "run/docker.sock"), nil, 0o600)
	if on, why := Docker(c); !on || why != "detected /run/docker.sock" {
		t.Fatalf("docker not detected: %v %s", on, why)
	}
	c.Docker.Mode = "off"
	if on, _ := Docker(c); on {
		t.Fatal("mode off ignored")
	}

	if SELinuxMode() != "disabled" {
		t.Fatal("selinux should be disabled")
	}
	os.MkdirAll(filepath.Join(Root, "sys/fs/selinux"), 0o755)
	os.WriteFile(filepath.Join(Root, "sys/fs/selinux/enforce"), []byte("1"), 0o600)
	if SELinuxMode() != "enforcing" {
		t.Fatal("enforcing not detected")
	}
	os.MkdirAll(filepath.Join(Root, "var/lib/selinux/targeted/active/modules/400/mdshield"), 0o755)
	if !SELinuxModule() {
		t.Fatal("module not detected")
	}
}
