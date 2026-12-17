package systrack

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// LoadAvg reads the 1, 5 and 15 minute load averages.
func LoadAvg() ([3]float64, error) {
	var l [3]float64
	b, err := os.ReadFile(filepath.Join(Root, "/proc/loadavg"))
	if err != nil {
		return l, err
	}
	f := strings.Fields(string(b))
	if len(f) < 3 {
		return l, fmt.Errorf("unexpected /proc/loadavg: %q", b)
	}
	for i := range l {
		if l[i], err = strconv.ParseFloat(f[i], 64); err != nil {
			return l, err
		}
	}
	return l, nil
}

// CPUs is the number of processors the load is shared by.
var CPUs = runtime.NumCPU

// LoadLevel is the level that triggers an alert: the configured one, or
// twice the number of CPUs.
func LoadLevel(level int) float64 {
	if level > 0 {
		return float64(level)
	}
	return float64(2 * CPUs())
}

// ProcUsage is a process's share of CPU time over a short sample.
type ProcUsage struct {
	PID   int
	User  string
	CPU   float64 // percent of one CPU
	RSSMB float64
	Cmd   string
}

// cpuTimes reads utime+stime (clock ticks) of every process.
func cpuTimes() map[int]uint64 {
	out := map[int]uint64{}
	ents, _ := os.ReadDir(filepath.Join(Root, "/proc"))
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(Root, "/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		// the command may contain spaces: fields start after the last ')'
		s := string(b)
		i := strings.LastIndexByte(s, ')')
		if i < 0 {
			continue
		}
		f := strings.Fields(s[i+1:])
		if len(f) < 13 {
			continue
		}
		ut, _ := strconv.ParseUint(f[11], 10, 64)
		st, _ := strconv.ParseUint(f[12], 10, 64)
		out[pid] = ut + st
	}
	return out
}

// TopProcesses samples CPU use over the given time and returns the n
// busiest processes.
func TopProcesses(sample time.Duration, n int) []ProcUsage {
	a := cpuTimes()
	time.Sleep(sample)
	b := cpuTimes()
	const hz = 100 // USER_HZ on Linux
	users := userCache{}
	var out []ProcUsage
	for pid, t := range b {
		t0, ok := a[pid]
		if !ok || t < t0 {
			t0 = t
		}
		cpu := float64(t-t0) / hz / sample.Seconds() * 100
		p, ok := readProc(pid, time.Time{})
		if !ok {
			continue // kernel thread or gone
		}
		cmd := p.cmd
		if cmd == "" {
			cmd = p.exe
		}
		if len(cmd) > 120 {
			cmd = cmd[:117] + "..."
		}
		out = append(out, ProcUsage{PID: pid, User: users.name(p.uid), CPU: cpu, Cmd: cmd, RSSMB: float64(p.rssMB)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CPU != out[j].CPU {
			return out[i].CPU > out[j].CPU
		}
		return out[i].RSSMB > out[j].RSSMB
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// memInfo returns total and available memory in MB.
func memInfo() (total, avail float64) {
	b, err := os.ReadFile(filepath.Join(Root, "/proc/meminfo"))
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseFloat(f[1], 64)
		switch f[0] {
		case "MemTotal:":
			total = v / 1024
		case "MemAvailable:":
			avail = v / 1024
		}
	}
	return total, avail
}

// CheckLoad reports a high load: the load average over average minutes
// (1, 5 or 15) at or above level. The report lists the busiest processes.
func CheckLoad(average, levelSetting int) (Finding, bool) {
	l, err := LoadAvg()
	if err != nil {
		return Finding{}, false
	}
	idx := map[int]int{1: 0, 5: 1, 15: 2}[average]
	level := LoadLevel(levelSetting)
	if l[idx] < level {
		return Finding{}, false
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Load average: %.2f %.2f %.2f (1, 5, 15 minutes); alert level %.2f over %d minutes, %d CPUs.\n",
		l[0], l[1], l[2], level, average, CPUs())
	if total, avail := memInfo(); total > 0 {
		fmt.Fprintf(&b, "Memory: %.0f MB free of %.0f MB.\n", avail, total)
	}
	b.WriteString("\nBusiest processes now (CPU over 2 seconds):\n")
	fmt.Fprintf(&b, "%7s  %-12s %6s %8s  %s\n", "PID", "USER", "CPU%", "RSS MB", "COMMAND")
	for _, p := range TopProcesses(2*time.Second, 15) {
		fmt.Fprintf(&b, "%7d  %-12s %6.1f %8.1f  %s\n", p.PID, p.User, p.CPU, p.RSSMB, p.Cmd)
	}
	return Finding{Kind: "load", User: "root",
		Reason: fmt.Sprintf("high load: %.2f (%d-minute average, level %.2f)", l[idx], average, level),
		Detail: b.String(), Key: "load"}, true
}
