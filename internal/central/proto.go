// Package central is the optional MDShield central panel: one place to watch
// and manage the firewalls of several servers.
//
// Servers connect to the panel (never the other way around), so they need
// no extra open port and can sit behind NAT. Each server enrolls once with a
// one-time token and from then on authenticates with a client certificate
// issued by the panel's own certificate authority. The token also carries
// the fingerprint of that authority, so the server knows it is talking to
// the right panel before it sends anything.
//
// The panel never runs commands on a server directly: it queues requests
// for the server's local API, and the server decides with its own policy
// ([central] read_only, allow_config) whether to run them.
package central

import (
	"encoding/json"
	"time"

	"github.com/mendark123/mdshield/internal/api"
)

// Policy is what a server lets the panel do; the server enforces it.
type Policy struct {
	ReadOnly    bool `json:"read_only"`
	AllowConfig bool `json:"allow_config"`
}

// SyncRequest is sent by a server on every poll.
type SyncRequest struct {
	Hostname string              `json:"hostname"`
	Version  string              `json:"version"`
	Boot     int64               `json:"boot"` // daemon start (unix ns): event numbers restart with it
	Policy   Policy              `json:"policy"`
	Status   *api.StatusResponse `json:"status,omitempty"`
	Events   []api.Event         `json:"events,omitempty"`
	Results  []Result            `json:"results,omitempty"`
	Push     bool                `json:"push,omitempty"`           // events only: answer at once, hand out nothing
	Shared   string              `json:"shared_version,omitempty"` // version of the shared lists it has
	SharedOK bool                `json:"shared_ok,omitempty"`      // it can install shared lists
	// The bundle (blocklists from the panel): the version installed, whether
	// this server supports it, and why the last one was refused.
	Bundle      string `json:"bundle_version,omitempty"`
	BundleOK    bool   `json:"bundle_ok,omitempty"`
	BundleError string `json:"bundle_error,omitempty"`
}

// SharedLists are the panel's shared allow and deny lists for one server,
// in list file format.
type SharedLists struct {
	Version string `json:"version"`
	Allow   string `json:"allow"`
	Deny    string `json:"deny"`
}

// SyncResponse carries the requests queued for the server.
type SyncResponse struct {
	Commands []Command    `json:"commands,omitempty"`
	AckSeq   uint64       `json:"ack_seq"`          // events up to here are stored
	Shared   *SharedLists `json:"shared,omitempty"` // sent when the server's version differs
	Bundle   *Bundle      `json:"bundle,omitempty"` // likewise
	// Feeds changes when the panel has new copies of lists (blocklists,
	// country data): the server then asks for them right away.
	Feeds string `json:"feeds,omitempty"`
}

// Command is a request for the server's local API.
type Command struct {
	ID     string          `json:"id"`
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
	User   string          `json:"user"` // panel user, for the server's audit log
}

// Result is the local API's answer to a Command.
type Result struct {
	ID     string          `json:"id"`
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// EnrollRequest is sent once by `mdshield join`.
type EnrollRequest struct {
	Token    string `json:"token"`
	CSR      string `json:"csr"` // PEM
	Hostname string `json:"hostname"`
}

// EnrollResponse returns the server's identity.
type EnrollResponse struct {
	ID   string `json:"id"`
	Cert string `json:"cert"` // PEM, signed by the panel's CA
	CA   string `json:"ca"`   // PEM
}

// Timing shared by both sides.
const (
	PollWait    = 25 * time.Second // the panel holds a sync this long when idle
	OfflineTime = 75 * time.Second // no sync for this long: server offline
)
