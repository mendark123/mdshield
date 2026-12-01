package tail

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func expect(t *testing.T, ch <-chan Line, want string) {
	t.Helper()
	select {
	case l := <-ch:
		if l.Text != want {
			t.Fatalf("got %q want %q", l.Text, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for %q", want)
	}
}

func TestFileFollowRotateTruncate(t *testing.T) {
	PollInterval = 50 * time.Millisecond
	dir := t.TempDir()
	p := filepath.Join(dir, "x.log")
	os.WriteFile(p, []byte("old line ignored\n"), 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan Line, 10)
	go File(ctx, p, ch)
	time.Sleep(100 * time.Millisecond)

	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("one\ntw")
	f.Sync()
	expect(t, ch, "one")
	f.WriteString("o\n")
	f.Close()
	expect(t, ch, "two")

	// rotation: move away, create new file
	os.Rename(p, p+".1")
	os.WriteFile(p, []byte("after rotate\n"), 0o600)
	expect(t, ch, "after rotate")

	// truncation
	os.WriteFile(p, []byte("t\n"), 0o600)
	expect(t, ch, "t")
}
