package systrack

import (
	"bufio"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mendark123/mdshield/internal/config"
)

// TCP states in /proc/net/tcp.
const (
	stateTimeWait = "06"
	stateClose    = "07"
	stateListen   = "0A"
)

// parseHexAddr decodes /proc/net/tcp addresses: IPv4 is one little-endian
// 32-bit word, IPv6 four of them.
func parseHexAddr(h string) (netip.Addr, bool) {
	b, err := hex.DecodeString(h)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return netip.Addr{}, false
	}
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, ok := netip.AddrFromSlice(b)
	return a.Unmap(), ok
}

// CountConnections counts TCP connections per remote address to this host
// (CSF CT_LIMIT). ports limits the count to these local ports (empty = all).
func CountConnections(ports []config.PortSpec, skipTimeWait bool) map[netip.Addr]int {
	counts := map[netip.Addr]int{}
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(filepath.Join(Root, "/proc/net", name))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan() // header
		for sc.Scan() {
			x := strings.Fields(sc.Text())
			if len(x) < 4 {
				continue
			}
			st := x[3]
			if st == stateListen || st == stateClose || (skipTimeWait && st == stateTimeWait) {
				continue
			}
			lh, lp, ok1 := strings.Cut(x[1], ":")
			rh, _, ok2 := strings.Cut(x[2], ":")
			if !ok1 || !ok2 {
				continue
			}
			if len(ports) > 0 {
				port, err := strconv.ParseInt(lp, 16, 32)
				if err != nil {
					continue
				}
				match := false
				for _, p := range ports {
					if int(port) >= p.From && int(port) <= p.To {
						match = true
						break
					}
				}
				if !match {
					continue
				}
			}
			local, ok := parseHexAddr(lh)
			remote, ok3 := parseHexAddr(rh)
			if !ok || !ok3 || remote.IsUnspecified() || local == remote {
				continue
			}
			counts[remote]++
		}
		f.Close()
	}
	return counts
}
