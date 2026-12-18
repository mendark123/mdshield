// Package tail follows log files (surviving rotation and truncation) and
// systemd journal units, delivering complete lines on a channel.
package tail

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// Line is one log line and where it came from ("file:/var/log/secure" or
// "journal:sshd.service").
type Line struct {
	Source string
	Text   string
}

// MaxLine caps line length so a giant line cannot exhaust memory.
const MaxLine = 16 * 1024

// PollInterval is how often files are checked for new data and rotation.
var PollInterval = time.Second

func inode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

// File follows path starting at its current end. When the file is rotated
// (inode changes) or truncated, it reopens and reads from the beginning.
func File(ctx context.Context, path string, out chan<- Line) { follow(ctx, path, out, false) }

// NewFileLimit is how much of a newly found log NewFile reads from the start.
const NewFileLimit = 1 << 20

// NewFile follows a log found after the daemon started (a new website):
// it is read from the start when it is small, so the lines written since
// it appeared are not missed.
func NewFile(ctx context.Context, path string, out chan<- Line) { follow(ctx, path, out, true) }

func follow(ctx context.Context, path string, out chan<- Line, isNew bool) {
	src := "file:" + path
	var f *os.File
	var ino uint64
	var offset int64
	var partial []byte
	buf := make([]byte, 64*1024)

	warned := false
	open := func(fromStart bool) bool {
		nf, err := os.Open(path)
		if err != nil {
			if os.IsPermission(err) && !warned {
				warned = true
				slog.Error("permission denied reading log; if SELinux is enforcing, check denials with: ausearch -m avc -ts recent",
					"file", path)
			}
			return false
		}
		fi, err := nf.Stat()
		if err != nil {
			nf.Close()
			return false
		}
		if f != nil {
			f.Close()
		}
		f, ino, partial = nf, inode(fi), nil
		offset = 0
		if !fromStart {
			offset = fi.Size()
		}
		return true
	}
	defer func() {
		if f != nil {
			f.Close()
		}
	}()

	fromStart := false
	if isNew {
		if fi, err := os.Stat(path); err == nil && fi.Size() <= NewFileLimit {
			fromStart = true
		}
	}
	open(fromStart)
	ticker := time.NewTicker(PollInterval)
	defer ticker.Stop()
	for {
		if f != nil {
			for {
				n, err := f.ReadAt(buf, offset)
				if n > 0 {
					offset += int64(n)
					data := append(partial, buf[:n]...)
					start := 0
					for i, c := range data {
						if c == '\n' {
							line := data[start:i]
							if len(line) > MaxLine {
								line = line[:MaxLine]
							}
							select {
							case out <- Line{Source: src, Text: string(line)}:
							case <-ctx.Done():
								return
							}
							start = i + 1
						}
					}
					partial = append([]byte(nil), data[start:]...)
					if len(partial) > MaxLine {
						partial = partial[:0] // drop runaway line
					}
				}
				if err == io.EOF || n == 0 {
					break
				}
				if err != nil {
					slog.Warn("read failed", "file", path, "err", err)
					break
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		fi, err := os.Stat(path)
		switch {
		case err != nil:
			// rotated away and not yet recreated; keep draining the old handle
		case f == nil:
			open(true)
		case inode(fi) != ino:
			// drain whatever is left in the old file is done above; switch
			slog.Info("log rotated, reopening", "file", path)
			open(true)
		case fi.Size() < offset:
			slog.Info("log truncated, rewinding", "file", path)
			offset, partial = 0, nil
		}
	}
}

// Journal follows the given systemd units via journalctl, restarting it if
// it exits. Lines are tagged with source.
func Journal(ctx context.Context, source string, units []string, out chan<- Line) {
	args := []string{"-f", "-n", "0", "-o", "cat", "--no-pager"}
	for _, u := range units {
		if u == "kernel" {
			args = append(args, "-k")
		} else {
			args = append(args, "-u", u)
		}
	}
	src := source
	backoff := time.Second
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, "journalctl", args...)
		stdout, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			slog.Warn("cannot start journalctl", "units", units, "err", err)
		} else {
			sc := bufio.NewScanner(stdout)
			sc.Buffer(make([]byte, 64*1024), 1024*1024)
			for sc.Scan() {
				t := sc.Text()
				if len(t) > MaxLine {
					t = t[:MaxLine]
				}
				select {
				case out <- Line{Source: src, Text: t}:
				case <-ctx.Done():
				}
			}
			cmd.Wait()
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}
