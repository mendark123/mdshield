package qr

import (
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEncodeSizes(t *testing.T) {
	for _, n := range []int{1, 14, 50, 120, 200, 400} {
		c, err := Encode([]byte(strings.Repeat("A", n)), M)
		if err != nil {
			t.Fatal(err)
		}
		if c.Size != c.Version*4+17 {
			t.Fatalf("bad size %d for version %d", c.Size, c.Version)
		}
	}
	if _, err := Encode(make([]byte, 3000), H); err == nil {
		t.Fatal("expected too-long error")
	}
}

// TestWritePNG writes images for an external decoder check
// (QR_OUT=/dir go test -run WritePNG ./internal/qr).
func TestWritePNG(t *testing.T) {
	dir := os.Getenv("QR_OUT")
	if dir == "" {
		t.Skip("QR_OUT not set")
	}
	inputs := []string{
		"hello",
		"otpauth://totp/MDShield%20%28srv5.hostar.lan%29:admin?algorithm=SHA1&digits=6&issuer=MDShield&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
		strings.Repeat("0123456789abcdef", 20),
	}
	for i, s := range inputs {
		for lvl := L; lvl <= H; lvl++ {
			c, err := Encode([]byte(s), lvl)
			if err != nil {
				t.Fatal(err)
			}
			f, _ := os.Create(filepath.Join(dir, string(rune('a'+i))+"-"+string("LMQH"[lvl])+".png"))
			png.Encode(f, c.Image(6, 4))
			f.Close()
			os.WriteFile(filepath.Join(dir, string(rune('a'+i))+"-"+string("LMQH"[lvl])+".txt"), []byte(s), 0o644)
		}
	}
}
