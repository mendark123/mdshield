package engine

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/state"
	"github.com/mendark123/mdshield/internal/systrack"
)

// hexAddr writes an IPv4 address:port the way /proc/net/tcp does.
func hexAddr(ap string) string {
	a := netip.MustParseAddrPort(ap)
	b := a.Addr().As4()
	return fmt.Sprintf("%02X%02X%02X%02X:%04X", b[3], b[2], b[1], b[0], a.Port())
}

func TestConnections(t *testing.T) {
	root := t.TempDir()
	systrack.Root = root
	defer func() { systrack.Root = "" }()
	os.MkdirAll(filepath.Join(root, "proc/net"), 0o755)
	line := func(i int, local, remote, st string, inode int) string {
		return fmt.Sprintf("%4d: %s %s %s 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0",
			i, hexAddr(local), hexAddr(remote), st, inode)
	}
	tcp := []string{"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		line(0, "0.0.0.0:993", "0.0.0.0:0", "0A", 1001),    // imaps, open
		line(1, "0.0.0.0:9443", "0.0.0.0:0", "0A", 1002),   // admin, filtered
		line(2, "127.0.0.1:7000", "0.0.0.0:0", "0A", 1003), // local only
		line(3, "81.196.120.211:993", "203.0.113.5:50001", "01", 2001),
		line(4, "81.196.120.211:993", "203.0.113.5:50002", "01", 2002),
		line(5, "81.196.120.211:9443", "192.168.0.231:50003", "01", 2003),
		line(6, "81.196.120.211:993", "198.51.100.9:50004", "01", 2004),
		line(7, "81.196.120.211:993", "198.51.100.10:50005", "06", 2005),  // time-wait: left out
		line(8, "81.196.120.211:41000", "192.168.93.25:5044", "01", 3001), // outgoing
		line(9, "127.0.0.1:7000", "127.0.0.1:41001", "01", 3002),          // local: left out
	}
	os.WriteFile(filepath.Join(root, "proc/net/tcp"), []byte(strings.Join(tcp, "\n")+"\n"), 0o644)
	proc := func(pid int, name string, inodes ...int) {
		dir := filepath.Join(root, "proc", fmt.Sprint(pid))
		os.MkdirAll(filepath.Join(dir, "fd"), 0o755)
		os.WriteFile(filepath.Join(dir, "comm"), []byte(name+"\n"), 0o644)
		for i, n := range inodes {
			os.Symlink(fmt.Sprintf("socket:[%d]", n), filepath.Join(dir, "fd", fmt.Sprint(i+3)))
		}
	}
	proc(100, "imap-login", 1001, 2001, 2002, 2004)
	proc(200, "axigen", 1002, 2003)
	proc(300, "filebeat", 3001)

	dir := t.TempDir()
	c := config.Default()
	c.Ports.TCPIn = []string{"80", "443", "993"}
	c.ConnTrack.Enabled, c.ConnTrack.Limit = true, 2
	c.Paths.AllowList = filepath.Join(dir, "allow.list")
	c.Paths.DenyList = filepath.Join(dir, "deny.list")
	c.Paths.IgnoreList = filepath.Join(dir, "ignore.list")
	c.Paths.StateDir = dir
	os.WriteFile(c.Paths.AllowList, []byte("192.168.0.0/24 # local\n192.168.93.0/24\n"), 0o644)
	st, _ := state.Open(dir)
	st.TempDeny = append(st.TempDeny, state.Temp{IP: "198.51.100.9", Until: time.Now().Add(time.Hour)})
	st.Save()
	e := &Engine{Cfg: c, Now: time.Now}

	got := e.Connections()
	if got.In != 4 || got.Out != 1 || got.Limit != 2 {
		t.Fatalf("in %d out %d limit %d", got.In, got.Out, got.Limit)
	}
	svc := map[int]ConnService{}
	for _, s := range got.Services {
		svc[s.Port] = s
	}
	if s := svc[993]; s.Reach != "open" || s.Program != "imap-login" || s.Conns != 3 || s.Remotes != 2 {
		t.Fatalf("993: %+v", s)
	}
	if svc[9443].Reach != "filtered" || svc[7000].Reach != "local" {
		t.Fatalf("reach: %+v %+v", svc[9443], svc[7000])
	}
	peers := map[string]ConnPeer{}
	for _, p := range got.Incoming {
		peers[p.IP] = p
	}
	if p := peers["203.0.113.5"]; p.Conns != 2 || p.Status != "near-limit" || p.Services[0] != "993 imap-login" {
		t.Fatalf("203.0.113.5: %+v", p)
	}
	if peers["192.168.0.231"].Status != "allowed" || peers["198.51.100.9"].Status != "banned" {
		t.Fatalf("statuses: %+v", peers)
	}
	if got.Incoming[0].IP != "203.0.113.5" {
		t.Fatal("busiest first")
	}
	if o := got.Outgoing[0]; o.Program != "filebeat" || o.IP != "192.168.93.25" || o.Port != 5044 || o.Status != "allowed" {
		t.Fatalf("out: %+v", o)
	}
}
