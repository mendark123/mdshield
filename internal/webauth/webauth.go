// Package webauth holds what the local web interface and the central panel
// share: sign-in with password and optional TOTP, sessions, CSRF checks,
// security headers and the HTTPS listener that redirects plain HTTP.
package webauth

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/mendark123/mdshield/internal/auth"
)

// Session is one signed-in browser.
type Session struct {
	User    string
	Viewer  bool
	CSRF    string
	last    time.Time
	flash   string
	flashOK bool
}

// Manager keeps sessions and checks sign-ins against a users file.
type Manager struct {
	UsersPath string
	Timeout   time.Duration
	Cookie    string
	LogPrefix string // "web" or "central": used in log messages

	mu        sync.Mutex
	sessions  map[string]*Session
	failures  map[string][]time.Time // per client IP
	usedSteps map[string]int64       // TOTP replay protection per user
}

// NewManager creates a session manager.
func NewManager(usersPath, cookie, logPrefix string, timeout time.Duration) *Manager {
	return &Manager{UsersPath: usersPath, Cookie: cookie, LogPrefix: logPrefix, Timeout: timeout,
		sessions: map[string]*Session{}, failures: map[string][]time.Time{}, usedSteps: map[string]int64{}}
}

const (
	maxFailures = 5
	failureWin  = 15 * time.Minute
	maxSessions = 200
)

// Get returns the session of the request, or nil.
func (m *Manager) Get(r *http.Request) *Session {
	c, err := r.Cookie(m.Cookie)
	if err != nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	sess := m.sessions[c.Value]
	if sess == nil {
		return nil
	}
	if time.Since(sess.last) > m.Timeout {
		delete(m.sessions, c.Value)
		return nil
	}
	sess.last = time.Now()
	return sess
}

// Handler is an authenticated request handler.
type Handler func(w http.ResponseWriter, r *http.Request, sess *Session)

// Authed requires a session. POST requests also need a valid CSRF token and
// a same-origin Origin header (when the browser sends one). View-only users
// cannot POST anything except sign-out; they are sent to home with a note.
func (m *Manager) Authed(h Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := m.Get(r)
		if sess == nil {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
			} else {
				http.Error(w, "Session expired. Sign in again.", http.StatusUnauthorized)
			}
			return
		}
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Request too large", http.StatusRequestEntityTooLarge)
				return
			}
			if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.CSRF)) != 1 || !SameOrigin(r) {
				http.Error(w, "Invalid form token. Reload the page and try again.", http.StatusForbidden)
				return
			}
			if sess.Viewer && r.URL.Path != "/logout" {
				m.SetFlash(sess, false, "Your account can view only. Ask an administrator to make this change.")
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
		}
		h(w, r, sess)
	}
}

// SameOrigin checks the Origin header against the Host.
func SameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" || o == "null" {
		return o == "" // no Origin (older clients): rely on the CSRF token
	}
	u, err := url.Parse(o)
	return err == nil && u.Host == r.Host
}

// SetFlash stores a one-time message for the next page.
func (m *Manager) SetFlash(sess *Session, ok bool, format string, a ...any) {
	m.mu.Lock()
	sess.flash, sess.flashOK = fmt.Sprintf(format, a...), ok
	m.mu.Unlock()
}

// TakeFlash returns and clears the message.
func (m *Manager) TakeFlash(sess *Session) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := sess.flash, sess.flashOK
	sess.flash = ""
	return f, ok
}

func (m *Manager) locked(ip string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	var keep []time.Time
	for _, t := range m.failures[ip] {
		if time.Since(t) < failureWin {
			keep = append(keep, t)
		}
	}
	m.failures[ip] = keep
	return len(keep) >= maxFailures
}

func (m *Manager) recordFailure(ip string) {
	m.mu.Lock()
	m.failures[ip] = append(m.failures[ip], time.Now())
	m.mu.Unlock()
}

// Login checks the posted form. On success it sets the session cookie and
// returns ""; otherwise it returns the HTTP status and message to show.
func (m *Manager) Login(w http.ResponseWriter, r *http.Request) (int, string) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	r.ParseForm()
	ipStr := ClientIP(r).String()
	if m.locked(ipStr) {
		slog.Warn(m.LogPrefix+" login blocked", "ip", ipStr, "reason", "too many failures")
		return http.StatusTooManyRequests, "Too many failed attempts. Try again in 15 minutes."
	}
	name := strings.TrimSpace(r.PostFormValue("user"))
	pass := r.PostFormValue("password")
	code := strings.TrimSpace(r.PostFormValue("code"))

	users, err := auth.LoadUsers(m.UsersPath)
	if err != nil {
		slog.Error("cannot read users", "file", m.UsersPath, "err", err)
	}
	u, found := auth.Find(users, name)
	ok := false
	if found {
		ok = auth.CheckPassword(u.Password, pass)
	} else {
		auth.DummyCheck(pass)
	}
	if ok && u.HasTOTP() {
		step, totpOK := auth.CheckTOTP(u.TOTP, code, time.Now())
		m.mu.Lock()
		if totpOK && m.usedSteps[u.Name] >= step {
			totpOK = false // code already used: replay
		}
		if totpOK {
			m.usedSteps[u.Name] = step
		}
		m.mu.Unlock()
		ok = totpOK
	}
	if !ok {
		m.recordFailure(ipStr)
		// "ip" is logged first so detection rules can anchor on it.
		slog.Warn(m.LogPrefix+" login failed", "ip", ipStr, "user", name)
		return http.StatusUnauthorized, "Wrong user name, password or authentication code."
	}
	tok := Token(32)
	m.mu.Lock()
	if len(m.sessions) >= maxSessions { // drop the least recently used session
		var oldest string
		var oldestT time.Time
		for k, v := range m.sessions {
			if oldest == "" || v.last.Before(oldestT) {
				oldest, oldestT = k, v.last
			}
		}
		delete(m.sessions, oldest)
	}
	m.sessions[tok] = &Session{User: u.Name, Viewer: u.Viewer(), CSRF: Token(32), last: time.Now()}
	delete(m.failures, ipStr)
	m.mu.Unlock()
	slog.Info(m.LogPrefix+" login", "ip", ipStr, "user", u.Name, "role", u.RoleName())
	http.SetCookie(w, &http.Cookie{Name: m.Cookie, Value: tok, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	return 0, ""
}

// Logout ends the session of the request.
func (m *Manager) Logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(m.Cookie); err == nil {
		m.mu.Lock()
		delete(m.sessions, c.Value)
		m.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: m.Cookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

// Janitor expires idle sessions and old failure records until ctx ends.
func (m *Manager) Janitor(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.mu.Lock()
		for k, v := range m.sessions {
			if time.Since(v.last) > m.Timeout {
				delete(m.sessions, k)
			}
		}
		for k, v := range m.failures {
			if len(v) == 0 || time.Since(v[len(v)-1]) > failureWin {
				delete(m.failures, k)
			}
		}
		m.mu.Unlock()
	}
}

// Secure applies the address allow list and security headers.
func Secure(allowed func(netip.Addr) bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed(ClientIP(r)) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin") // not no-referrer: that makes browsers send "Origin: null" on forms
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Cache-Control", "no-store")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}

// AllowList parses addresses and networks; an empty list allows everyone.
func AllowList(entries []string) (func(netip.Addr) bool, error) {
	var nets []netip.Prefix
	for _, a := range entries {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			ad, err2 := netip.ParseAddr(a)
			if err2 != nil {
				return nil, fmt.Errorf("allow_from: %q is not an address or network", a)
			}
			p = netip.PrefixFrom(ad, ad.BitLen())
		}
		nets = append(nets, p)
	}
	return func(ip netip.Addr) bool {
		if len(nets) == 0 {
			return true
		}
		for _, p := range nets {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	}, nil
}

// Token returns n random bytes, base64url encoded.
func Token(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ClientIP is the TCP peer address (no proxy headers are trusted).
func ClientIP(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// ServerLog sends net/http's internal messages to slog. TLS handshake
// failures (browsers rejecting a self-signed certificate, scanners) are
// routine and logged at debug level only.
type ServerLog struct{}

func (ServerLog) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if strings.Contains(msg, "TLS handshake error") {
		slog.Debug(msg)
	} else {
		slog.Warn(msg)
	}
	return len(p), nil
}

// Certificate loads certFile/keyFile, or (when certFile is empty) a
// self-signed certificate kept in stateDir, created on first use. It
// returns the SHA-256 fingerprint for the log.
func Certificate(certFile, keyFile, stateDir string) (tls.Certificate, string, error) {
	if certFile == "" {
		certFile = filepath.Join(stateDir, "selfsigned.crt")
		keyFile = filepath.Join(stateDir, "selfsigned.key")
		if _, err := os.Stat(certFile); os.IsNotExist(err) {
			if err := selfSigned(certFile, keyFile); err != nil {
				return tls.Certificate{}, "", fmt.Errorf("creating self-signed certificate: %w", err)
			}
			slog.Info("created self-signed certificate", "file", certFile)
		}
	}
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return c, "", err
	}
	sum := sha256.Sum256(c.Certificate[0])
	return c, strings.ToUpper(hex.EncodeToString(sum[:])), nil
}

func selfSigned(certFile, keyFile string) error {
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host, Organization: []string{"MDShield"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(5, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

// AutoTLS is a listener that hands TLS connections to the HTTP server and
// answers plain HTTP connections with a redirect to https://.
type AutoTLS struct {
	net.Listener
	cfg     *tls.Config
	allowed func(netip.Addr) bool
	conns   chan net.Conn
	errc    chan error
}

// NewAutoTLS wraps ln.
func NewAutoTLS(ln net.Listener, cfg *tls.Config, allowed func(netip.Addr) bool) *AutoTLS {
	a := &AutoTLS{Listener: ln, cfg: cfg, allowed: allowed, conns: make(chan net.Conn), errc: make(chan error, 1)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				a.errc <- err
				return
			}
			go a.classify(c)
		}
	}()
	return a
}

func (a *AutoTLS) Accept() (net.Conn, error) {
	select {
	case c := <-a.conns:
		return c, nil
	case err := <-a.errc:
		a.errc <- err // keep reporting it to later calls
		return nil, err
	}
}

type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekConn) Read(b []byte) (int, error) { return p.r.Read(b) }

var hostRe = regexp.MustCompile(`^[A-Za-z0-9.\-]+(:[0-9]{1,5})?$|^\[[0-9A-Fa-f:.]+\](:[0-9]{1,5})?$`)

func (a *AutoTLS) classify(c net.Conn) {
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		c.Close()
		return
	}
	c.SetReadDeadline(time.Time{})
	pc := &peekConn{Conn: c, r: br}
	if first[0] == 0x16 { // TLS handshake record
		a.conns <- tls.Server(pc, a.cfg)
		return
	}
	defer c.Close()
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err != nil || !a.allowed(ap.Addr().Unmap()) {
		return
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	host := req.Host
	if !hostRe.MatchString(host) {
		host = c.LocalAddr().String()
	}
	loc := "https://" + host + "/"
	if req.URL != nil && strings.HasPrefix(req.URL.RequestURI(), "/") {
		loc = "https://" + host + req.URL.RequestURI()
	}
	fmt.Fprintf(c, "HTTP/1.1 301 Moved Permanently\r\nLocation: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", loc)
}
