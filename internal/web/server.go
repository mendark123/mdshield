// Package web is the MDShield web interface. It runs as an unprivileged
// user and talks to the daemon only through the local API socket.
package web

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
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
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

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/auth"
	"github.com/mendark123/mdshield/internal/config"
)

//go:embed templates/*.html static/*
var assets embed.FS

const cookieName = "mdshield_session"

type session struct {
	user    string
	csrf    string
	last    time.Time
	flash   string
	flashOK bool
}

type Server struct {
	cfg       *config.Config
	client    *api.Client
	usersPath string
	pages     map[string]*template.Template
	allow     []netip.Prefix

	mu        sync.Mutex
	sessions  map[string]*session
	failures  map[string][]time.Time // per client IP
	usedSteps map[string]int64       // TOTP replay protection per user
}

// New prepares the web server from the main configuration.
func New(cfg *config.Config) (*Server, error) {
	s := &Server{
		cfg:       cfg,
		client:    api.NewClient(cfg.Paths.Socket),
		usersPath: cfg.Paths.WebUsers,
		sessions:  map[string]*session{},
		failures:  map[string][]time.Time{},
		usedSteps: map[string]int64{},
	}
	for _, a := range cfg.Web.AllowFrom {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			ad, err2 := netip.ParseAddr(a)
			if err2 != nil {
				return nil, err
			}
			p = netip.PrefixFrom(ad, ad.BitLen())
		}
		s.allow = append(s.allow, p)
	}
	if err := s.loadTemplates(); err != nil {
		return nil, err
	}
	return s, nil
}

// Run serves HTTPS on the configured address until ctx is cancelled.
func (s *Server) Run(ctx context.Context, stateDir string) error {
	ln, err := net.Listen("tcp", s.cfg.Web.Listen)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln, stateDir)
}

// Serve serves on ln. TLS connections get the interface; plain HTTP requests
// on the same port (someone typed http://) are redirected to https://.
func (s *Server) Serve(ctx context.Context, ln net.Listener, stateDir string) error {
	cert, fp, err := s.certificate(stateDir)
	if err != nil {
		ln.Close()
		return err
	}
	if users, _ := auth.LoadUsers(s.usersPath); len(users) == 0 {
		slog.Warn("no web users yet: create one with 'mdshield web-user add admin'")
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(serverLog{}, "", 0),
	}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	go s.janitor(ctx)
	slog.Info("web interface listening", "addr", "https://"+ln.Addr().String(), "cert_sha256", fp)
	err = srv.Serve(newAutoTLS(ln, tlsCfg, s.allowed))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// serverLog sends net/http's internal messages to slog. TLS handshake
// failures (browsers rejecting the self-signed certificate, scanners) are
// routine and logged at debug level only.
type serverLog struct{}

func (serverLog) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if strings.Contains(msg, "TLS handshake error") {
		slog.Debug(msg)
	} else {
		slog.Warn(msg)
	}
	return len(p), nil
}

// allowed applies web.allow_from (empty = everyone).
func (s *Server) allowed(ip netip.Addr) bool {
	if len(s.allow) == 0 {
		return true
	}
	for _, p := range s.allow {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// autoTLS is a listener that hands TLS connections to the HTTP server and
// answers plain HTTP connections with a redirect to https://.
type autoTLS struct {
	net.Listener
	cfg     *tls.Config
	allowed func(netip.Addr) bool
	conns   chan net.Conn
	errc    chan error
}

func newAutoTLS(ln net.Listener, cfg *tls.Config, allowed func(netip.Addr) bool) *autoTLS {
	a := &autoTLS{Listener: ln, cfg: cfg, allowed: allowed, conns: make(chan net.Conn), errc: make(chan error, 1)}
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

func (a *autoTLS) Accept() (net.Conn, error) {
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

func (a *autoTLS) classify(c net.Conn) {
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

// certificate loads the configured certificate or creates a self-signed one.
func (s *Server) certificate(stateDir string) (tls.Certificate, string, error) {
	certFile, keyFile := s.cfg.Web.CertFile, s.cfg.Web.KeyFile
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

func token(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// clientIP is the TCP peer address (no proxy headers are trusted).
func clientIP(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// Handler returns the full HTTP handler (exported for tests).
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	static, _ := fs.Sub(assets, "static")
	m.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	m.HandleFunc("GET /login", s.loginPage)
	m.HandleFunc("POST /login", s.loginPost)
	m.HandleFunc("POST /logout", s.authed(s.logout))
	m.HandleFunc("GET /{$}", s.authed(s.dashboard))
	m.HandleFunc("GET /lists/{name}", s.authed(s.listPage))
	m.HandleFunc("POST /lists/{name}/add", s.authed(s.listAdd))
	m.HandleFunc("POST /lists/{name}/remove", s.authed(s.listRemove))
	m.HandleFunc("GET /search", s.authed(s.searchPage))
	m.HandleFunc("GET /rules", s.authed(s.rulesPage))
	m.HandleFunc("POST /rules/test", s.authed(s.rulesTest))
	m.HandleFunc("GET /rules/edit", s.authed(s.ruleEdit))
	m.HandleFunc("POST /rules/edit", s.authed(s.ruleSave))
	m.HandleFunc("GET /config", s.authed(s.configPage))
	m.HandleFunc("POST /config", s.authed(s.configSave))
	m.HandleFunc("GET /activity", s.authed(s.activityPage))
	m.HandleFunc("GET /feeds", s.authed(s.feedsPage))
	m.HandleFunc("POST /feeds/update", s.authed(s.feedsUpdate))
	m.HandleFunc("GET /feeds/edit", s.authed(s.blocklistsPage))
	m.HandleFunc("POST /feeds/edit", s.authed(s.blocklistsSave))
	m.HandleFunc("POST /firewall/{action}", s.authed(s.firewallAction))
	return s.secure(m)
}

// secure applies the address allow list and security headers to everything.
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.allowed(clientIP(r)) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin") // not no-referrer: that makes browsers send "Origin: null" on forms
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Cache-Control", "no-store")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) getSession(r *http.Request) (string, *session) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return "", nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[c.Value]
	if sess == nil {
		return "", nil
	}
	if time.Since(sess.last) > s.cfg.Web.SessionTimeout.Duration {
		delete(s.sessions, c.Value)
		return "", nil
	}
	sess.last = time.Now()
	return c.Value, sess
}

type authedHandler func(w http.ResponseWriter, r *http.Request, sess *session)

// authed requires a session; POST requests also need a valid CSRF token and
// a same-origin Origin header (when the browser sends one).
func (s *Server) authed(h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, sess := s.getSession(r)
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
			if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.csrf)) != 1 || !sameOrigin(r) {
				http.Error(w, "Invalid form token. Reload the page and try again.", http.StatusForbidden)
				return
			}
		}
		h(w, r, sess)
	}
}

func sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" || o == "null" {
		return o == "" // no Origin (older clients): rely on the CSRF token
	}
	u, err := url.Parse(o)
	return err == nil && u.Host == r.Host
}

func (s *Server) setFlash(sess *session, ok bool, format string, a ...any) {
	s.mu.Lock()
	sess.flash, sess.flashOK = fmt.Sprintf(format, a...), ok
	s.mu.Unlock()
}

func (s *Server) takeFlash(sess *session) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := sess.flash, sess.flashOK
	sess.flash = ""
	return f, ok
}

const (
	maxFailures = 5
	failureWin  = 15 * time.Minute
	maxSessions = 200
)

func (s *Server) locked(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	var keep []time.Time
	for _, t := range s.failures[ip] {
		if time.Since(t) < failureWin {
			keep = append(keep, t)
		}
	}
	s.failures[ip] = keep
	return len(keep) >= maxFailures
}

func (s *Server) recordFailure(ip string) {
	s.mu.Lock()
	s.failures[ip] = append(s.failures[ip], time.Now())
	s.mu.Unlock()
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, sess := s.getSession(r); sess != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, "login", page{Title: "Sign in"})
}

func (s *Server) loginPost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	r.ParseForm()
	ip := clientIP(r)
	ipStr := ip.String()
	if s.locked(ipStr) {
		slog.Warn("web login blocked", "ip", ipStr, "reason", "too many failures")
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, "login", page{Title: "Sign in", Error: "Too many failed attempts. Try again in 15 minutes."})
		return
	}
	name := strings.TrimSpace(r.PostFormValue("user"))
	pass := r.PostFormValue("password")
	code := strings.TrimSpace(r.PostFormValue("code"))

	users, err := auth.LoadUsers(s.usersPath)
	if err != nil {
		slog.Error("cannot read web users", "err", err)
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
		s.mu.Lock()
		if totpOK && s.usedSteps[u.Name] >= step {
			totpOK = false // code already used: replay
		}
		if totpOK {
			s.usedSteps[u.Name] = step
		}
		s.mu.Unlock()
		ok = totpOK
	}
	if !ok {
		s.recordFailure(ipStr)
		// "ip" is logged first so the detection rule can anchor on it.
		slog.Warn("web login failed", "ip", ipStr, "user", name)
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, "login", page{Title: "Sign in", Error: "Wrong user name, password or authentication code."})
		return
	}
	tok := token(32)
	s.mu.Lock()
	if len(s.sessions) >= maxSessions { // drop the least recently used session
		var oldest string
		var oldestT time.Time
		for k, v := range s.sessions {
			if oldest == "" || v.last.Before(oldestT) {
				oldest, oldestT = k, v.last
			}
		}
		delete(s.sessions, oldest)
	}
	s.sessions[tok] = &session{user: u.Name, csrf: token(32), last: time.Now()}
	delete(s.failures, ipStr)
	s.mu.Unlock()
	slog.Info("web login", "ip", ipStr, "user", u.Name)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, sess *session) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// janitor expires idle sessions and old failure records.
func (s *Server) janitor(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.mu.Lock()
		for k, v := range s.sessions {
			if time.Since(v.last) > s.cfg.Web.SessionTimeout.Duration {
				delete(s.sessions, k)
			}
		}
		for k, v := range s.failures {
			if len(v) == 0 || time.Since(v[len(v)-1]) > failureWin {
				delete(s.failures, k)
			}
		}
		s.mu.Unlock()
	}
}
