package web

import (
	"context"
	"html/template"
	"io/fs"
	"net/http"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/webauth"
)

// The central panel shows these same pages for each of its servers. It
// mounts them under a prefix (/server/<id>/ui), signs users in itself and
// passes, per request, a client that reaches that server's API through its
// agent connection.

type backendKey struct{}

type backend struct {
	client *api.Client
	base   string
}

// WithBackend attaches the server's API client and the URL prefix of its
// pages to a request (r.URL.Path must already be stripped of the prefix).
func WithBackend(r *http.Request, c *api.Client, base string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), backendKey{}, backend{client: c, base: base}))
}

func (s *Server) cl(r *http.Request) *api.Client {
	if b, ok := r.Context().Value(backendKey{}).(backend); ok {
		return b.client
	}
	return s.client
}

func baseOf(r *http.Request) string {
	if b, ok := r.Context().Value(backendKey{}).(backend); ok {
		return b.base
	}
	return ""
}

func (s *Server) redirect(w http.ResponseWriter, r *http.Request, path string) {
	http.Redirect(w, r, baseOf(r)+path, http.StatusSeeOther)
}

// EmbedOptions configures the pages inside the central panel.
type EmbedOptions struct {
	Auth        *webauth.Manager // the panel's sessions (CSRF, view-only users)
	Layout      fs.FS            // replaces templates/layout.html
	LayoutFiles []string         // files in Layout defining "page" (and helpers)
	Funcs       template.FuncMap // helpers the layout needs
	Chrome      func(*http.Request, *webauth.Session) any
	UserPrefix  string // prepended to the user in audit logs ("central:")
}

// NewEmbedded prepares the pages for the central panel.
func NewEmbedded(o EmbedOptions) (*Server, error) {
	s := &Server{auth: o.Auth, layout: o.Layout, layoutFiles: o.LayoutFiles, extraFuncs: o.Funcs,
		chrome: o.Chrome, userPrefix: o.UserPrefix}
	if err := s.loadTemplates(); err != nil {
		return nil, err
	}
	return s, nil
}

// EmbeddedHandler serves the pages; requests must carry WithBackend.
// Address checks and security headers are the panel's job.
func (s *Server) EmbeddedHandler() http.Handler {
	m := http.NewServeMux()
	s.pageRoutes(m)
	return m
}
