package central

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/mendark123/mdshield/internal/api"
	"github.com/mendark123/mdshield/internal/webauth"
)

const maxQueue = 500 // per server, while it is offline

// Hub connects the panel to its servers: it queues API requests per server,
// hands them out on sync and returns the answers.
type Hub struct {
	Store *Store
	CA    *CA

	mu         sync.Mutex
	queues     map[string][]Command
	wake       map[string]chan struct{}
	waiting    map[string]chan Result
	polling    map[string]int    // syncs in progress per server
	bg         map[string]string // background command id -> description, for failure reports
	sentShared map[string]string // server id -> shared lists version last sent at once

	// Feeds downloads lists once for all servers (nil in some tests).
	Feeds *PanelFeeds
}

// NewHub creates the hub.
func NewHub(store *Store, ca *CA) *Hub {
	return &Hub{Store: store, CA: ca, queues: map[string][]Command{}, wake: map[string]chan struct{}{},
		waiting: map[string]chan Result{}, polling: map[string]int{}, bg: map[string]string{}, sentShared: map[string]string{}}
}

func (h *Hub) wakeLocked(id string) {
	if c, ok := h.wake[id]; ok {
		close(c)
		delete(h.wake, id)
	}
}

func (h *Hub) enqueue(id string, c Command) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.queues[id]) >= maxQueue {
		return errors.New("too many requests waiting for this server")
	}
	h.queues[id] = append(h.queues[id], c)
	h.wakeLocked(id)
	return nil
}

// Call sends one request to a server's local API and waits for the answer.
func (h *Hub) Call(ctx context.Context, id, method, path string, body []byte, user string) (int, []byte, error) {
	n, ok := h.Store.Node(id)
	if !ok {
		return 0, nil, errors.New("unknown server")
	}
	if !n.Online() {
		return 0, nil, fmt.Errorf("%s is offline (last seen %s ago)", n.Name, time.Since(n.LastSeen).Round(time.Second))
	}
	c := Command{ID: webauth.Token(12), Method: method, Path: path, Body: body, User: user}
	ch := make(chan Result, 1)
	h.mu.Lock()
	h.waiting[c.ID] = ch
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.waiting, c.ID)
		h.mu.Unlock()
	}()
	if err := h.enqueue(id, c); err != nil {
		return 0, nil, err
	}
	select {
	case r := <-ch:
		return r.Status, r.Body, nil
	case <-ctx.Done():
		return 0, nil, fmt.Errorf("%s did not answer in time", n.Name)
	}
}

// Send queues a request without waiting. Offline servers get it when they
// reconnect. Failures are recorded as panel events with desc.
func (h *Hub) Send(id, method, path string, body any, user, desc string) error {
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
	}
	c := Command{ID: webauth.Token(12), Method: method, Path: path, Body: raw, User: user}
	h.mu.Lock()
	h.bg[c.ID] = desc
	if len(h.bg) > 10000 { // results that never came back
		for k := range h.bg {
			delete(h.bg, k)
			if len(h.bg) < 5000 {
				break
			}
		}
	}
	h.mu.Unlock()
	return h.enqueue(id, c)
}

// WakeAll ends every waiting sync, so servers fetch changes (shared lists,
// group moves) right away.
func (h *Hub) WakeAll() {
	h.mu.Lock()
	for id := range h.wake {
		h.wakeLocked(id)
	}
	h.mu.Unlock()
}

// Wake ends the waiting sync of one server.
func (h *Hub) Wake(id string) {
	h.mu.Lock()
	h.wakeLocked(id)
	h.mu.Unlock()
}

// Pending reports how many requests wait for a server.
func (h *Hub) Pending(id string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.queues[id])
}

// Drop forgets everything queued for a removed server.
func (h *Hub) Drop(id string) {
	h.mu.Lock()
	delete(h.queues, id)
	h.wakeLocked(id)
	h.mu.Unlock()
}

// Client returns a local-API client that reaches server id through the hub,
// tagged with the panel user for the server's audit log.
func (h *Hub) Client(id, user string) *api.Client {
	n, _ := h.Store.Node(id)
	return api.NewClientTransport(&nodeTransport{hub: h, id: id}, 30*time.Second).
		Unreachable("cannot reach " + n.Name).WithUser("central:" + user)
}

// RawClient reaches server id without a user; the caller sets one with
// WithUser for changes (the embedded server pages do).
func (h *Hub) RawClient(id string) *api.Client {
	n, _ := h.Store.Node(id)
	return api.NewClientTransport(&nodeTransport{hub: h, id: id}, 30*time.Second).Unreachable("cannot reach " + n.Name)
}

type nodeTransport struct {
	hub *Hub
	id  string
}

func (t *nodeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		b, err := io.ReadAll(io.LimitReader(req.Body, 4<<20))
		req.Body.Close()
		if err != nil {
			return nil, err
		}
		body = b
	}
	ctx, cancel := context.WithTimeout(req.Context(), 25*time.Second)
	defer cancel()
	status, out, err := t.hub.Call(ctx, t.id, req.Method, req.URL.RequestURI(), body, req.Header.Get(api.UserHeader))
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(out)),
		ContentLength: int64(len(out)), Request: req, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}, nil
}

// Log records a panel event (shown in Activity).
func (h *Hub) Log(level, msg string, attrs map[string]string) {
	slog.Info(msg, flatten(attrs)...)
	h.Store.AddEvents([]FleetEvent{{Event: api.Event{Time: time.Now(), Level: level, Msg: msg, Attrs: attrs}}})
}

func flatten(m map[string]string) []any {
	var out []any
	for k, v := range m {
		out = append(out, k, v)
	}
	return out
}

// ---- the agent port ----

// AgentHandler serves the API servers connect to.
func (h *Hub) AgentHandler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /agent/v1/ca", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Write(h.CA.PEM)
	})
	m.HandleFunc("POST /agent/v1/enroll", h.enroll)
	m.HandleFunc("POST /agent/v1/sync", h.sync)
	m.HandleFunc("GET /agent/v1/feed/{kind}/{name}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := h.node(r); !ok || h.Feeds == nil {
			agentFail(w, http.StatusUnauthorized, "unknown server")
			return
		}
		h.Feeds.serve(w, r)
	})
	return m
}

// AgentTLS is the TLS configuration of the agent port: a certificate from
// the panel's CA, and client certificates verified when presented.
func (h *Hub) AgentTLS(dir string) (*tls.Config, error) {
	cert, err := h.CA.ServerCert(dir)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    h.CA.Pool(),
		NextProtos:   []string{"http/1.1"},
	}, nil
}

func agentFail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(api.ErrorResponse{Error: msg})
}

func peerAddr(r *http.Request) string {
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap().String()
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

func (h *Hub) enroll(w http.ResponseWriter, r *http.Request) {
	var req EnrollRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	if err := dec.Decode(&req); err != nil {
		agentFail(w, http.StatusBadRequest, "invalid request")
		return
	}
	secret, _, _ := strings.Cut(req.Token, ".")
	tok, err := h.Store.consumeToken(secret)
	if err != nil {
		slog.Warn("central enrollment refused", "ip", peerAddr(r), "hostname", req.Hostname)
		agentFail(w, http.StatusForbidden, err.Error())
		return
	}
	// The certificate is issued for a fresh id; the CN of the CSR is ignored.
	pending := h.Store.enroll(tok, req.Hostname, "", peerAddr(r))
	certPEM, err := h.CA.SignCSR([]byte(req.CSR), pending.ID)
	if err != nil {
		h.Store.Remove(pending.ID)
		agentFail(w, http.StatusBadRequest, err.Error())
		return
	}
	fp, err := certFingerprint(certPEM)
	if err != nil {
		h.Store.Remove(pending.ID)
		agentFail(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.Store.update(pending.ID, func(n *Node) { n.CertFP = fp })
	if err := h.Store.Save(); err != nil {
		agentFail(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.Log("INFO", "server joined", map[string]string{"server": pending.Name, "ip": pending.Addr, "group": pending.Group})
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(EnrollResponse{ID: pending.ID, Cert: string(certPEM), CA: string(h.CA.PEM)})
}

// node authenticates a request by its client certificate.
func (h *Hub) node(r *http.Request) (Node, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return Node{}, false
	}
	c := r.TLS.PeerCertificates[0]
	n, ok := h.Store.Node(c.Subject.CommonName)
	if !ok || n.CertFP == "" || n.CertFP != Fingerprint(c.Raw) {
		return Node{}, false
	}
	return n, true
}

func (h *Hub) sync(w http.ResponseWriter, r *http.Request) {
	send := func(resp SyncResponse) {
		if h.Feeds != nil {
			resp.Feeds = h.Feeds.Version()
		}
		reply(w, resp)
	}
	n, ok := h.node(r)
	if !ok {
		agentFail(w, http.StatusUnauthorized, "this server is not registered with the panel (removed?): run 'mdshield join' again")
		return
	}
	var req SyncRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&req); err != nil {
		agentFail(w, http.StatusBadRequest, "invalid request")
		return
	}
	h.mu.Lock()
	h.polling[n.ID]++
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.polling[n.ID]--
		h.mu.Unlock()
	}()

	wasOnline := n.Online()
	var fresh []FleetEvent
	var ack uint64
	h.Store.update(n.ID, func(x *Node) {
		x.LastSeen = time.Now()
		x.Addr = peerAddr(r)
		x.Hostname, x.Version, x.Policy = req.Hostname, req.Version, req.Policy
		if !req.Push {
			x.Shared = req.Shared
			x.Bundle, x.BundleOK, x.BundleError = req.Bundle, req.BundleOK, req.BundleError
		}
		if req.Status != nil {
			x.Status = req.Status
		}
		if req.Boot != x.Boot { // daemon restarted: its event numbers start over
			x.Boot, x.LastSeq = req.Boot, 0
		}
		for _, e := range req.Events {
			if e.Seq > x.LastSeq {
				fresh = append(fresh, FleetEvent{Node: x.ID, Event: e})
				x.LastSeq = e.Seq
			}
		}
		ack = x.LastSeq
	})
	h.Store.AddEvents(fresh)
	h.shareBans(n, fresh)
	h.deliver(n, req.Results)
	// The shared lists and the bundle go out whenever the server's version
	// differs.
	shared := func() *SharedLists {
		if req.Push || !req.SharedOK {
			return nil
		}
		cur, _ := h.Store.Node(n.ID)
		want := h.Store.SharedFor(cur.Group)
		if want.Version == req.Shared {
			return nil
		}
		return &want
	}
	bundle := func() *Bundle {
		if req.Push || !req.BundleOK {
			return nil
		}
		cur, _ := h.Store.Node(n.ID)
		want := h.Store.BundleFor(cur)
		if want.Version == req.Bundle {
			return nil
		}
		return &want
	}
	if req.Push || !wasOnline {
		// Pushes are answered at once; so is the first sync after being
		// offline, so the server knows right away that it is connected.
		send(SyncResponse{AckSeq: ack, Shared: shared(), Bundle: bundle()})
		return
	}
	// A new version goes out at once, but only once: a server that keeps
	// reporting an older version (applying failed) gets it again only at
	// the normal pace, never in a tight loop. Queued requests go along.
	sharedNow := func() bool {
		sl, bd := shared(), bundle()
		if sl == nil && bd == nil {
			return false
		}
		key := ""
		if sl != nil {
			key += sl.Version
		}
		key += "/"
		if bd != nil {
			key += bd.Version + "b"
		}
		h.mu.Lock()
		if h.sentShared[n.ID] == key {
			h.mu.Unlock()
			return false
		}
		h.sentShared[n.ID] = key
		cmds := h.queues[n.ID]
		delete(h.queues, n.ID)
		h.mu.Unlock()
		send(SyncResponse{Commands: cmds, AckSeq: ack, Shared: sl, Bundle: bd})
		return true
	}
	if sharedNow() {
		return
	}

	// Hand out queued requests, or hold the connection until one arrives.
	deadline := time.NewTimer(PollWait)
	defer deadline.Stop()
	for {
		h.mu.Lock()
		cmds := h.queues[n.ID]
		if len(cmds) > 0 {
			delete(h.queues, n.ID)
			h.mu.Unlock()
			send(SyncResponse{Commands: cmds, AckSeq: ack, Shared: shared(), Bundle: bundle()})
			return
		}
		ch, ok := h.wake[n.ID]
		if !ok {
			ch = make(chan struct{})
			h.wake[n.ID] = ch
		}
		h.mu.Unlock()
		select {
		case <-ch:
			if _, still := h.Store.Node(n.ID); !still {
				agentFail(w, http.StatusUnauthorized, "this server was removed from the panel")
				return
			}
			if sharedNow() {
				return
			}
		case <-deadline.C:
			send(SyncResponse{AckSeq: ack, Shared: shared(), Bundle: bundle()})
			return
		case <-r.Context().Done():
			return
		}
	}
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// deliver passes results to waiting calls, and reports failed background
// requests as panel events.
func (h *Hub) deliver(n Node, results []Result) {
	for _, res := range results {
		h.mu.Lock()
		ch, waiting := h.waiting[res.ID]
		desc, bg := h.bg[res.ID]
		delete(h.bg, res.ID)
		h.mu.Unlock()
		if waiting {
			ch <- res
			continue
		}
		if bg && res.Status >= 300 {
			var e api.ErrorResponse
			json.Unmarshal(res.Body, &e)
			if e.Error == "" {
				e.Error = http.StatusText(res.Status)
			}
			h.Log("WARN", "action failed", map[string]string{"server": n.Name, "action": desc, "error": e.Error})
		}
	}
}

// IsBan reports whether a server event is a ban by its detection daemon.
func IsBan(e api.Event) bool { return e.Msg == "temporary ban" || e.Msg == "permanent ban" }

// shareBans repeats a server's own bans on the other servers of its group
// when the group shares bans. Bans that came from the panel are not shared
// again (they are API additions, not detection bans).
func (h *Hub) shareBans(n Node, evs []FleetEvent) {
	g, ok := h.Store.Group(n.Group)
	if !ok || !g.ShareBans {
		return
	}
	for _, e := range evs {
		if !IsBan(e.Event) {
			continue
		}
		ip := e.Attrs["ip"]
		if ip == "" {
			continue
		}
		comment := fmt.Sprintf("banned on %s (%s)", n.Name, e.Attrs["rule"])
		for _, other := range h.Store.Nodes() {
			if other.ID == n.ID || other.Group != n.Group {
				continue
			}
			desc := "shared ban of " + ip + " from " + n.Name
			if e.Msg == "permanent ban" {
				h.Send(other.ID, "POST", "/v1/lists/deny", api.AddRequest{IP: ip, Comment: comment}, "central", desc)
			} else {
				dur := e.Attrs["duration"]
				if dur == "" {
					dur = "1h"
				}
				h.Send(other.ID, "POST", "/v1/lists/temp", api.AddRequest{IP: ip, Comment: comment, Duration: dur, Kind: "deny"}, "central", desc)
			}
		}
	}
}

func certFingerprint(certPEM []byte) (string, error) {
	b, _ := pem.Decode(certPEM)
	if b == nil || b.Type != "CERTIFICATE" {
		return "", errors.New("invalid certificate")
	}
	return Fingerprint(b.Bytes), nil
}
