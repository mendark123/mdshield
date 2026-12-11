package systrack

import (
	"bufio"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Socket is one TCP or UDP socket of this host, with the program that owns
// it when known.
type Socket struct {
	Proto   string // "tcp" or "udp"
	Local   netip.AddrPort
	Remote  netip.AddrPort
	State   string // "listen", "established", "syn-recv", "time-wait"...
	Inode   string
	PID     int
	Program string // the process name (/proc/<pid>/comm)
	UID     int
	User    string
}

var tcpStates = map[string]string{
	"01": "established", "02": "syn-sent", "03": "syn-recv", "04": "fin-wait1",
	"05": "fin-wait2", "06": "time-wait", "07": "close", "08": "close-wait",
	"09": "last-ack", "0A": "listen", "0B": "closing",
}

// Sockets reads the TCP and UDP sockets of the host and finds the program of
// each (a process holding it open). Closed sockets are left out; UDP
// sockets are "listen" (bound, no peer) or "connected".
func Sockets() []Socket {
	var out []Socket
	for _, f := range []struct{ file, proto string }{{"tcp", "tcp"}, {"tcp6", "tcp"}, {"udp", "udp"}, {"udp6", "udp"}} {
		fh, err := os.Open(filepath.Join(Root, "/proc/net", f.file))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		sc.Scan() // header
		for sc.Scan() {
			x := strings.Fields(sc.Text())
			if len(x) < 10 {
				continue
			}
			local, ok1 := parseAddrPort(x[1])
			remote, ok2 := parseAddrPort(x[2])
			if !ok1 || !ok2 {
				continue
			}
			s := Socket{Proto: f.proto, Local: local, Remote: remote, Inode: x[9], PID: -1, UID: -1}
			if uid, err := strconv.Atoi(x[7]); err == nil {
				s.UID = uid
			}
			if f.proto == "tcp" {
				s.State = tcpStates[x[3]]
				if s.State == "" || s.State == "close" {
					continue
				}
			} else if remote.Port() == 0 {
				s.State = "listen"
			} else {
				s.State = "connected"
			}
			out = append(out, s)
		}
		fh.Close()
	}
	owners := socketOwners()
	users := userCache{}
	for i := range out {
		if pid, ok := owners[out[i].Inode]; ok {
			out[i].PID = pid
			out[i].Program = comm(pid)
		}
		if out[i].UID >= 0 {
			out[i].User = users.name(out[i].UID)
		}
	}
	return out
}

func parseAddrPort(s string) (netip.AddrPort, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	a, ok := parseHexAddr(h)
	if !ok {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a, uint16(port)), true
}

// socketOwners maps socket inodes to the first process found holding them.
func socketOwners() map[string]int {
	out := map[string]int{}
	ents, err := os.ReadDir(filepath.Join(Root, "/proc"))
	if err != nil {
		return out
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join(Root, "/proc", e.Name(), "fd")
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			l, err := os.Readlink(filepath.Join(dir, fd.Name()))
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")
			if _, ok := out[inode]; !ok {
				out[inode] = pid
			}
		}
	}
	return out
}

func comm(pid int) string {
	b, err := os.ReadFile(filepath.Join(Root, "/proc", strconv.Itoa(pid), "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
