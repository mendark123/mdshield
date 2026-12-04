package central

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mendark123/mdshield/internal/auth"
)

// A backup is a .tar.gz with the panel's data directory (certificate
// authority, servers, groups, shared lists, events, tokens) and its files in
// /etc/mdshield-central (central.toml, users, SMTP password). With a
// passphrase it is encrypted: AES-256-GCM, key from PBKDF2-SHA256.

const (
	encMagic = "MDSHIELD-BACKUP-1\n"
	encIter  = 600000
)

// Manifest describes a backup.
type Manifest struct {
	Version string    `json:"version"`
	Created time.Time `json:"created"`
	Host    string    `json:"host"`
	DataDir string    `json:"data_dir"`
	Servers int       `json:"servers"`
}

// BackupInfo is a stored automatic backup.
type BackupInfo struct {
	Name string
	Size int64
	Time time.Time
}

// WriteBackup writes a backup of the panel to w.
func WriteBackup(cfg *Config, cfgPath, version string, w io.Writer, passphrase string) error {
	var plain bytes.Buffer
	gz := gzip.NewWriter(&plain)
	tw := tar.NewWriter(gz)
	add := func(name string, data []byte, mode int64) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data)), ModTime: time.Now(), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	host, _ := os.Hostname()
	st := stateFile{}
	readJSON(filepath.Join(cfg.DataDir, "state.json"), &st)
	man, _ := json.MarshalIndent(Manifest{Version: version, Created: time.Now(), Host: host, DataDir: cfg.DataDir, Servers: len(st.Nodes)}, "", " ")
	if err := add("manifest.json", man, 0o600); err != nil {
		return err
	}
	backupDir, _ := filepath.Abs(cfg.Backup.Dir)
	err := filepath.WalkDir(cfg.DataDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if abs, _ := filepath.Abs(p); d.IsDir() && abs == backupDir {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() || strings.HasSuffix(p, ".lock") || strings.Contains(filepath.Base(p), ".tmp") {
			return nil
		}
		rel, err := filepath.Rel(cfg.DataDir, p)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return add("data/"+filepath.ToSlash(rel), data, 0o600)
	})
	if err != nil {
		return fmt.Errorf("reading %s: %w", cfg.DataDir, err)
	}
	for name, p := range map[string]string{"etc/central.toml": cfgPath, "etc/users.toml": cfg.Users, "etc/smtp.secret": cfg.Alerts.SMTPPasswordFile} {
		data, err := os.ReadFile(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if err := add(name, data, 0o600); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	out := plain.Bytes()
	if passphrase != "" {
		out = Encrypt(out, passphrase)
	}
	_, err = w.Write(out)
	return err
}

// Encrypt wraps a backup with a passphrase.
func Encrypt(plain []byte, passphrase string) []byte {
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	rand.Read(salt)
	rand.Read(nonce)
	block, _ := aes.NewCipher(auth.DeriveKey([]byte(passphrase), salt, encIter, 32))
	gcm, _ := cipher.NewGCM(block)
	var hdr bytes.Buffer
	hdr.WriteString(encMagic)
	hdr.Write(salt)
	binary.Write(&hdr, binary.BigEndian, uint32(encIter))
	hdr.Write(nonce)
	return append(hdr.Bytes(), gcm.Seal(nil, nonce, plain, hdr.Bytes())...)
}

// Encrypted reports whether a backup needs a passphrase.
func Encrypted(data []byte) bool { return bytes.HasPrefix(data, []byte(encMagic)) }

func decrypt(data []byte, passphrase string) ([]byte, error) {
	if !Encrypted(data) {
		return data, nil
	}
	if passphrase == "" {
		return nil, errors.New("this backup is encrypted: give its passphrase")
	}
	h := len(encMagic)
	if len(data) < h+16+4+12+16 {
		return nil, errors.New("backup file is truncated")
	}
	salt := data[h : h+16]
	iter := int(binary.BigEndian.Uint32(data[h+16 : h+20]))
	nonce := data[h+20 : h+32]
	if iter < 1000 || iter > 10_000_000 {
		return nil, errors.New("backup file is damaged")
	}
	block, _ := aes.NewCipher(auth.DeriveKey([]byte(passphrase), salt, iter, 32))
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, nonce, data[h+32:], data[:h+32])
	if err != nil {
		return nil, errors.New("wrong passphrase, or the backup file is damaged")
	}
	return plain, nil
}

// ReadBackup unpacks a backup into its files (name -> content) and checks
// that it contains a certificate authority.
func ReadBackup(data []byte, passphrase string) (Manifest, map[string][]byte, error) {
	var man Manifest
	plain, err := decrypt(data, passphrase)
	if err != nil {
		return man, nil, err
	}
	gz, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return man, nil, errors.New("not an MDShield central backup")
	}
	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return man, nil, err
		}
		name := path.Clean(h.Name)
		if h.Typeflag != tar.TypeReg || strings.HasPrefix(name, "..") || strings.HasPrefix(name, "/") {
			return man, nil, fmt.Errorf("unexpected entry %q in backup", h.Name)
		}
		b, err := io.ReadAll(io.LimitReader(tr, 256<<20))
		if err != nil {
			return man, nil, err
		}
		files[name] = b
	}
	if err := json.Unmarshal(files["manifest.json"], &man); err != nil {
		return man, nil, errors.New("backup has no manifest")
	}
	if len(files["data/ca.crt"]) == 0 || len(files["data/ca.key"]) == 0 {
		return man, nil, errors.New("backup has no certificate authority")
	}
	return man, files, nil
}

// RestoreBackup writes a backup's files back. The current data directory
// is kept next to it as <data_dir>.before-restore-<time>.
func RestoreBackup(cfg *Config, cfgPath string, files map[string][]byte) (kept string, err error) {
	if _, err := os.Stat(cfg.DataDir); err == nil {
		kept = cfg.DataDir + ".before-restore-" + time.Now().Format("20060102-150405")
		if err := os.Rename(cfg.DataDir, kept); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return kept, err
	}
	for name, data := range files {
		var dst string
		switch {
		case strings.HasPrefix(name, "data/"):
			dst = filepath.Join(cfg.DataDir, filepath.FromSlash(strings.TrimPrefix(name, "data/")))
		case name == "etc/central.toml":
			dst = cfgPath
		case name == "etc/users.toml":
			dst = cfg.Users
		case name == "etc/smtp.secret":
			dst = cfg.Alerts.SMTPPasswordFile
		default:
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return kept, err
		}
		mode := os.FileMode(0o600)
		if strings.HasPrefix(name, "etc/central.toml") || name == "etc/users.toml" {
			mode = 0o640
		}
		if err := os.WriteFile(dst, data, mode); err != nil {
			return kept, err
		}
	}
	return kept, nil
}

// ListBackups returns the automatic backups, newest first.
func ListBackups(dir string) []BackupInfo {
	ents, _ := os.ReadDir(dir)
	var out []BackupInfo
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), "central-") || !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		if fi, err := e.Info(); err == nil {
			out = append(out, BackupInfo{Name: e.Name(), Size: fi.Size(), Time: fi.ModTime()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out
}

// backupLoop makes a backup every day (the first a few minutes after the
// panel starts) and keeps the newest cfg.Backup.Keep.
func (s *Server) backupLoop(ctx interface{ Done() <-chan struct{} }) {
	t := time.NewTimer(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		// read at every turn: daily backups can be turned on and off in Settings
		if s.conf().Backup.Daily {
			if err := s.dailyBackup(); err != nil {
				slog.Error("central backup failed", "err", err)
				s.hub.Log("WARN", "backup failed", map[string]string{"error": err.Error()})
			}
		}
		t.Reset(24 * time.Hour)
	}
}

func (s *Server) dailyBackup() error {
	cfg := s.conf()
	dir := cfg.Backup.Dir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	s.hub.Store.Save()
	name := "central-" + time.Now().Format("20060102-150405") + ".tar.gz"
	var buf bytes.Buffer
	if err := WriteBackup(cfg, cfg.path, s.version, &buf, ""); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name), buf.Bytes(), 0o600); err != nil {
		return err
	}
	for _, old := range ListBackups(dir)[min(len(ListBackups(dir)), cfg.Backup.Keep):] {
		os.Remove(filepath.Join(dir, old.Name))
	}
	slog.Info("central backup written", "file", filepath.Join(dir, name))
	return nil
}
