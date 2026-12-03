package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/daemon"
	"github.com/mendark123/mdshield/internal/lists"
)

func cmdSMTPPassword(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("run as root: the password file is readable by root only")
	}
	path := cfg.Alerts.SMTPPasswordFile
	in := bufio.NewReader(os.Stdin)
	pw, err := readSecret(fmt.Sprintf("SMTP password for %s: ", orNone(cfg.Alerts.SMTPUser)), in)
	if err != nil {
		return err
	}
	if pw == "" {
		return errors.New("empty password: nothing saved")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	if err := lists.WriteAtomic(path, []byte(pw+"\n"), 0o600); err != nil {
		return err
	}
	os.Chown(path, 0, 0)
	fmt.Printf("Saved to %s (root only). Test it with: mdshield test-alert\n", path)
	return nil
}

func cmdTestAlert(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	a := cfg.Alerts
	if a.Email == "" {
		return errors.New("alerts.email is empty: set where alerts go in [alerts]")
	}
	via := "sendmail (" + a.Sendmail + ")"
	if a.SMTP != "" {
		via = a.SMTP
		if a.SMTPUser != "" {
			via += " as " + a.SMTPUser
		}
	}
	host, _ := os.Hostname()
	fmt.Printf("Sending a test alert to %s via %s...\n", a.Email, via)
	err = daemon.NewMailer(cfg).Send("test alert", fmt.Sprintf(
		"This is a test alert from MDShield on %s, sent %s.\nIf you can read it, alerts work.\n", host, time.Now().Format("2006-01-02 15:04:05")))
	if err != nil {
		return err
	}
	fmt.Println("Sent. Check the mailbox (and the spam folder).")
	return nil
}
