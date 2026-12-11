package alert

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// fakeSMTP is a minimal SMTP server: implicit TLS or STARTTLS, AUTH PLAIN.
type fakeSMTP struct {
	mu       sync.Mutex
	authPlan string // decoded AUTH PLAIN
	authTLS  bool   // AUTH happened over TLS
	from     string
	rcpt     []string
	data     string
}

func (f *fakeSMTP) serve(t *testing.T, ln net.Listener, cert tls.Certificate, implicit, offerTLS bool) {
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	for {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			secure := implicit
			if implicit {
				conn = tls.Server(conn, cfg)
			}
			r := bufio.NewReader(conn)
			say := func(s string) { conn.Write([]byte(s + "\r\n")) }
			say("220 localhost ESMTP")
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				cmd := strings.TrimSpace(line)
				up := strings.ToUpper(cmd)
				switch {
				case strings.HasPrefix(up, "EHLO"):
					if offerTLS && !secure {
						say("250-localhost")
						say("250-STARTTLS")
						say("250 AUTH PLAIN")
					} else {
						say("250-localhost")
						say("250 AUTH PLAIN")
					}
				case up == "STARTTLS":
					say("220 go ahead")
					tc := tls.Server(conn, cfg)
					if tc.Handshake() != nil {
						return
					}
					conn, secure = tc, true
					r = bufio.NewReader(conn)
				case strings.HasPrefix(up, "AUTH PLAIN"):
					b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(cmd[len("AUTH PLAIN"):]))
					f.mu.Lock()
					f.authPlan, f.authTLS = string(b), secure
					f.mu.Unlock()
					if strings.HasSuffix(string(b), "\x00good-pass") {
						say("235 ok")
					} else {
						say("535 bad credentials")
					}
				case strings.HasPrefix(up, "MAIL FROM:"):
					f.mu.Lock()
					f.from = cmd[len("MAIL FROM:"):]
					f.mu.Unlock()
					say("250 ok")
				case strings.HasPrefix(up, "RCPT TO:"):
					f.mu.Lock()
					f.rcpt = append(f.rcpt, cmd[len("RCPT TO:"):])
					f.mu.Unlock()
					say("250 ok")
				case up == "DATA":
					say("354 send")
					var b strings.Builder
					for {
						l, err := r.ReadString('\n')
						if err != nil || l == ".\r\n" {
							break
						}
						b.WriteString(l)
					}
					f.mu.Lock()
					f.data = b.String()
					f.mu.Unlock()
					say("250 queued")
				case up == "QUIT":
					say("221 bye")
					return
				default:
					say("250 ok")
				}
			}
		}(raw)
	}
}

func startSMTP(t *testing.T, implicit, offerTLS bool) (*fakeSMTP, string, *x509.CertPool) {
	cert, pool := testCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeSMTP{}
	go f.serve(t, ln, cert, implicit, offerTLS)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return f, port, pool
}

func TestSMTP(t *testing.T) {
	pw := filepath.Join(t.TempDir(), "smtp.secret")
	os.WriteFile(pw, []byte("good-pass\n"), 0o600)
	for _, mode := range []struct {
		name, scheme string
		implicit     bool
	}{{"smtps", "smtps", true}, {"starttls", "smtp", false}} {
		t.Run(mode.name, func(t *testing.T) {
			f, port, pool := startSMTP(t, mode.implicit, true)
			m := Mailer{To: "admin@example.com, ops@example.com", SMTP: mode.scheme + "://localhost:" + port,
				User: "noreply@example.com", PasswordFile: pw, TLS: &tls.Config{RootCAs: pool}}
			if err := m.Send("test subject", "line one\nline two"); err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.authPlan != "\x00noreply@example.com\x00good-pass" || !f.authTLS {
				t.Errorf("auth %q over TLS=%v", f.authPlan, f.authTLS)
			}
			if f.from != "<noreply@example.com>" || len(f.rcpt) != 2 {
				t.Errorf("envelope from=%s rcpt=%v", f.from, f.rcpt)
			}
			if !strings.Contains(f.data, "Subject: [mdshield ") || !strings.Contains(f.data, "line one\r\nline two") {
				t.Errorf("data: %q", f.data)
			}
		})
	}
}

func TestSMTPRefusesPlaintextAndBadPassword(t *testing.T) {
	pw := filepath.Join(t.TempDir(), "smtp.secret")
	os.WriteFile(pw, []byte("wrong"), 0o600)
	// A server without STARTTLS: the password must not be sent.
	f, port, pool := startSMTP(t, false, false)
	m := Mailer{To: "a@example.com", SMTP: "smtp://localhost:" + port, User: "u@example.com", PasswordFile: pw, TLS: &tls.Config{RootCAs: pool}}
	if err := m.Send("s", "b"); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("plaintext server: %v", err)
	}
	if f.authPlan != "" {
		t.Error("password sent without TLS")
	}
	_, port, pool = startSMTP(t, true, true)
	m = Mailer{To: "a@example.com", SMTP: "smtps://localhost:" + port, User: "u@example.com", PasswordFile: pw, TLS: &tls.Config{RootCAs: pool}}
	if err := m.Send("s", "b"); err == nil || !strings.Contains(err.Error(), "login") {
		t.Errorf("bad password: %v", err)
	}
	// An untrusted certificate is refused.
	_, port, _ = startSMTP(t, true, true)
	m = Mailer{To: "a@example.com", SMTP: "smtps://localhost:" + port}
	if err := m.Send("s", "b"); err == nil {
		t.Error("untrusted certificate accepted")
	}
}

func TestCheckSMTP(t *testing.T) {
	for s, ok := range map[string]bool{"": true, "smtps://mail.example.com:465": true, "smtp://mail.example.com": true,
		"smtps://user:pw@mail.example.com": false, "http://x": false, "mail.example.com:465": false} {
		if (CheckSMTP(s) == nil) != ok {
			t.Errorf("%q", s)
		}
	}
}

func TestFromDisplayName(t *testing.T) {
	m := Mailer{To: "a@example.com", From: "MDShield srv3 <mdshield@example.com>"}
	msg := string(m.message("s", "b"))
	if !strings.Contains(msg, "From: \"MDShield srv3\" <mdshield@example.com>\r\n") {
		t.Fatalf("%s", msg)
	}
	m.From = "Firewall Știință <fw@example.com>"
	msg = string(m.message("s", "b"))
	if !strings.Contains(msg, "From: =?utf-8?q?") || strings.Contains(msg, "Ș") && strings.Contains(msg, "From: Firewall Ș") {
		t.Fatalf("not encoded: %s", msg)
	}
}
