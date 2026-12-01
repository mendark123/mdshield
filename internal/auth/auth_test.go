package auth

import (
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// RFC 6070-style vector for PBKDF2-HMAC-SHA256 (from RFC 7914 section 11).
func TestPBKDF2Vector(t *testing.T) {
	got := hex.EncodeToString(pbkdf2([]byte("passwd"), []byte("salt"), 1, 64))
	want := "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
	if got != want {
		t.Fatalf("pbkdf2 mismatch\n got %s\nwant %s", got, want)
	}
}

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !CheckPassword(h, "correct horse battery") || CheckPassword(h, "wrong password!!") {
		t.Fatal("password check failed")
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
	if CheckPassword("garbage", "x") || CheckPassword("pbkdf2-sha256$1$x$y", "x") {
		t.Fatal("malformed hash accepted")
	}
}

// RFC 6238 appendix B test vectors (SHA1, 8 digits truncated to 6).
func TestTOTPVectors(t *testing.T) {
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	for ts, want8 := range map[int64]string{59: "94287082", 1111111109: "07081804", 1234567890: "89005924", 2000000000: "69279037"} {
		got, err := TOTPCode(secret, time.Unix(ts, 0))
		if err != nil || got != want8[2:] {
			t.Errorf("t=%d got %s want %s", ts, got, want8[2:])
		}
	}
	now := time.Unix(1234567890, 0)
	if _, ok := CheckTOTP(secret, "005924", now); !ok {
		t.Fatal("valid code rejected")
	}
	if _, ok := CheckTOTP(secret, "005924", now.Add(5*time.Minute)); ok {
		t.Fatal("stale code accepted")
	}
	if !strings.HasPrefix(OTPAuthURI(secret, "admin", "srv1"), "otpauth://totp/MDShield%20%28srv1%29:admin?") {
		t.Fatal(OTPAuthURI(secret, "admin", "srv1"))
	}
}

func TestUsersFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "web-users.toml")
	h, _ := HashPassword("a very good password")
	s, _ := NewTOTPSecret()
	if err := SaveUsers(p, []User{{Name: "admin", Password: h, TOTP: s}, {Name: "ops", Password: h}}); err != nil {
		t.Fatal(err)
	}
	us, err := LoadUsers(p)
	if err != nil || len(us) != 2 || us[0].TOTP != s || us[1].HasTOTP() {
		t.Fatalf("%v %v", us, err)
	}
	if _, ok := Find(us, "ADMIN"); !ok {
		t.Fatal("find failed")
	}
}
