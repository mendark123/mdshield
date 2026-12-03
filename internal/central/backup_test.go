package central

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupRoundTrip(t *testing.T) {
	src := t.TempDir()
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(src, "data")
	cfg.Users = filepath.Join(src, "users.toml")
	cfg.Alerts.SMTPPasswordFile = filepath.Join(src, "smtp.secret")
	cfg.Backup.Dir = filepath.Join(cfg.DataDir, "backups")
	cfg.path = filepath.Join(src, "central.toml")
	os.WriteFile(cfg.path, []byte("listen = \"0.0.0.0:8444\"\n"), 0o640)
	os.WriteFile(cfg.Users, []byte("# users\n"), 0o640)
	os.WriteFile(cfg.Alerts.SMTPPasswordFile, []byte("pw\n"), 0o600)
	st, _ := OpenStore(cfg.DataDir)
	ca, _ := LoadOrCreateCA(cfg.DataDir)
	st.enroll(Token{Group: DefaultGroup, Name: "alpha"}, "a", "fp", "192.0.2.1")
	st.AddShared(SharedEntry{List: "allow", IP: "10.8.0.0/24", By: "boss"})
	os.MkdirAll(cfg.Backup.Dir, 0o700)
	os.WriteFile(filepath.Join(cfg.Backup.Dir, "central-old.tar.gz"), []byte("old"), 0o600) // not backed up again

	for _, pass := range []string{"", "correct horse battery"} {
		var buf bytes.Buffer
		if err := WriteBackup(cfg, cfg.path, "test", &buf, pass); err != nil {
			t.Fatal(err)
		}
		data := buf.Bytes()
		if Encrypted(data) != (pass != "") {
			t.Fatalf("encrypted=%v with pass %q", Encrypted(data), pass)
		}
		if pass != "" {
			if _, _, err := ReadBackup(data, "wrong passphrase"); err == nil || !strings.Contains(err.Error(), "wrong passphrase") {
				t.Errorf("wrong passphrase: %v", err)
			}
			bad := append([]byte(nil), data...)
			bad[len(bad)-5] ^= 1
			if _, _, err := ReadBackup(bad, pass); err == nil {
				t.Error("tampered backup accepted")
			}
		}
		man, files, err := ReadBackup(data, pass)
		if err != nil {
			t.Fatal(err)
		}
		if man.Servers != 1 {
			t.Errorf("manifest: %+v", man)
		}
		if _, ok := files["data/backups/central-old.tar.gz"]; ok {
			t.Error("backups were backed up")
		}
		dst := t.TempDir()
		rc := DefaultConfig()
		rc.DataDir = filepath.Join(dst, "data")
		rc.Users = filepath.Join(dst, "users.toml")
		rc.Alerts.SMTPPasswordFile = filepath.Join(dst, "smtp.secret")
		os.MkdirAll(rc.DataDir, 0o700)
		os.WriteFile(filepath.Join(rc.DataDir, "state.json"), []byte("{}"), 0o600)
		kept, err := RestoreBackup(rc, filepath.Join(dst, "central.toml"), files)
		if err != nil {
			t.Fatal(err)
		}
		if kept == "" {
			t.Error("previous data not kept")
		}
		st2, err := OpenStore(rc.DataDir)
		if err != nil {
			t.Fatal(err)
		}
		ca2, err := LoadOrCreateCA(rc.DataDir)
		if err != nil || ca2.Fingerprint() != ca.Fingerprint() {
			t.Fatalf("CA after restore: %v", err)
		}
		if len(st2.Nodes()) != 1 || len(st2.Shared()) != 1 {
			t.Errorf("restored %d servers, %d shared entries", len(st2.Nodes()), len(st2.Shared()))
		}
		for _, p := range []string{filepath.Join(dst, "central.toml"), rc.Users, rc.Alerts.SMTPPasswordFile} {
			if _, err := os.Stat(p); err != nil {
				t.Errorf("%s not restored", p)
			}
		}
	}
	if _, _, err := ReadBackup([]byte("not a backup"), ""); err == nil {
		t.Error("junk accepted")
	}
}
