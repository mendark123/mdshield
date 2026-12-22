// Package web is the MDShield web interface. It runs as an unprivileged
// user and talks to the daemon only through the local API socket.
package web

import (
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/auth"
	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/webauth"
)

//go:embed templates/*.html static/*
var assets embed.FS

// Static returns the shared stylesheet, script and icon (the central panel
// serves the same files).
func Static() fs.FS {
	f, _ := fs.Sub(assets, "static")
	return f
}

const cookieName = "mdshield_session"

type session = webauth.Session

type Server struct {
	cfg     *config.Config
	client  *api.Client // standalone: the local daemon
	pages   map[string]*template.Template
	allowed func(netip.Addr) bool
	auth    *webauth.Manager

	// Embedded in the central panel (see embed.go).
	layout      fs.FS
	layoutFiles []string
	extraFuncs  template.FuncMap
	chrome      func(*http.Request, *session) any
	userPrefix  string
}

// New prepares the web server from the main configuration.
func New(cfg *config.Config) (*Server, error) {
	allowed, err := webauth.AllowList(cfg.Web.AllowFrom)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:     cfg,
		client:  api.NewClient(cfg.Paths.Socket),
		allowed: allowed,
		auth:    webauth.NewManager(cfg.Paths.WebUsers, cookieName, "web", cfg.Web.SessionTimeout.Duration),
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
	cert, fp, err := webauth.Certificate(s.cfg.Web.CertFile, s.cfg.Web.KeyFile, stateDir)
	if err != nil {
		ln.Close()
		return err
	}
	if users, _ := auth.LoadUsers(s.cfg.Paths.WebUsers); len(users) == 0 {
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
		ErrorLog:          log.New(webauth.ServerLog{}, "", 0),
	}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	go s.auth.Janitor(ctx)
	slog.Info("web interface listening", "addr", "https://"+ln.Addr().String(), "cert_sha256", fp)
	err = srv.Serve(webauth.NewAutoTLS(ln, tlsCfg, s.allowed))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Handler returns the full HTTP handler (exported for tests).
func (s *Server) Handler() http.Handler {
	a := s.auth.Authed
	m := http.NewServeMux()
	m.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(Static()))))
	m.HandleFunc("GET /login", s.loginPage)
	m.HandleFunc("POST /login", s.loginPost)
	m.HandleFunc("POST /logout", a(s.logout))
	s.pageRoutes(m)
	return webauth.Secure(s.allowed, m)
}

// pageRoutes are the pages shared with the central panel.
func (s *Server) pageRoutes(m *http.ServeMux) {
	a := s.auth.Authed
	m.HandleFunc("GET /{$}", a(s.dashboard))
	m.HandleFunc("GET /lists/{name}", a(s.listPage))
	m.HandleFunc("POST /lists/{name}/add", a(s.listAdd))
	m.HandleFunc("POST /lists/{name}/remove", a(s.listRemove))
	m.HandleFunc("GET /lists/{name}/edit", a(s.listEdit))
	m.HandleFunc("POST /lists/{name}/edit", a(s.listEditPost))
	m.HandleFunc("POST /dyndns/add", a(s.dynAdd))
	m.HandleFunc("POST /dyndns/remove", a(s.dynRemove))
	m.HandleFunc("GET /search", a(s.searchPage))
	m.HandleFunc("GET /rules", a(s.rulesPage))
	m.HandleFunc("POST /rules/test", a(s.rulesTest))
	m.HandleFunc("GET /rules/edit", a(s.ruleEdit))
	m.HandleFunc("POST /rules/edit", a(s.ruleSave))
	m.HandleFunc("GET /config", a(s.configPage))
	m.HandleFunc("POST /config", a(s.configSave))
	m.HandleFunc("POST /config/form", a(s.configForm))
	m.HandleFunc("GET /activity", a(s.activityPage))
	m.HandleFunc("GET /connections", a(s.connectionsPage))
	m.HandleFunc("GET /audit", a(s.auditPage))
	m.HandleFunc("GET /feeds", a(s.feedsPage))
	m.HandleFunc("POST /feeds/update", a(s.feedsUpdate))
	m.HandleFunc("GET /feeds/edit", a(s.blocklistsPage))
	m.HandleFunc("POST /feeds/edit", a(s.blocklistsSave))
	m.HandleFunc("POST /firewall/{action}", a(s.firewallAction))
	m.HandleFunc("POST /update/{action}", a(s.updateAction))
	m.HandleFunc("GET /history", a(s.historyPage))
	m.HandleFunc("POST /history/restore", a(s.historyRestore))
}

func (s *Server) setFlash(sess *session, ok bool, format string, a ...any) {
	s.auth.SetFlash(sess, ok, format, a...)
}

func (s *Server) takeFlash(sess *session) (string, bool) { return s.auth.TakeFlash(sess) }

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.auth.Get(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, "login", page{Title: "Sign in"})
}

func (s *Server) loginPost(w http.ResponseWriter, r *http.Request) {
	if code, msg := s.auth.Login(w, r); code != 0 {
		w.WriteHeader(code)
		s.render(w, "login", page{Title: "Sign in", Error: msg})
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, sess *session) {
	s.auth.Logout(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
