// Package alert sends e-mail notifications, through the local MTA
// (sendmail) or an SMTP server (smtps:// on 465, or smtp:// with STARTTLS).
package alert

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

type Mailer struct {
	To       string // one or more addresses, comma separated
	From     string
	Sendmail string

	// SMTP, when set, is used instead of sendmail:
	// smtps://mail.example.com:465 or smtp://mail.example.com:587 (STARTTLS
	// required: the password is never sent unencrypted).
	SMTP         string
	User         string
	PasswordFile string      // read at send time; keep it 0600 root
	TLS          *tls.Config // tests only
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return ' '
		}
		return r
	}, s)
}

// CheckSMTP validates an smtp setting.
func CheckSMTP(s string) error {
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "smtps" && u.Scheme != "smtp") || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return errors.New(`alerts.smtp must look like "smtps://mail.example.com:465" or "smtp://mail.example.com:587" (user and password go in smtp_user and smtp_password_file)`)
	}
	return nil
}

func (m Mailer) from() string {
	if m.From != "" {
		return m.From
	}
	if m.SMTP != "" && strings.Contains(m.User, "@") {
		return m.User
	}
	host, _ := os.Hostname()
	return "mdshield@" + host
}

func (m Mailer) message(subject, body string) []byte {
	host, _ := os.Hostname()
	from := m.from()
	id := make([]byte, 12)
	rand.Read(id)
	domain := host
	if a, err := mail.ParseAddress(from); err == nil {
		if _, d, ok := strings.Cut(a.Address, "@"); ok {
			domain = d
		}
		from = a.String() // a display name with diacritics is encoded (RFC 2047)
	}
	var msg bytes.Buffer
	fmt.Fprintf(&msg, "To: %s\r\nFrom: %s\r\nSubject: [mdshield %s] %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\n",
		clean(m.To), clean(from), clean(host), clean(subject), time.Now().Format(time.RFC1123Z), hex.EncodeToString(id), clean(domain))
	msg.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\nAuto-Submitted: auto-generated\r\n\r\n")
	// SMTP DATA needs CRLF line ends.
	msg.WriteString(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n"))
	msg.WriteString("\r\n")
	return msg.Bytes()
}

// Send delivers a plain-text message. Header values are stripped of line
// breaks to prevent header injection.
func (m Mailer) Send(subject, body string) error {
	if m.To == "" {
		return nil
	}
	msg := m.message(subject, body)
	if m.SMTP != "" {
		return m.sendSMTP(msg)
	}
	cmd := exec.Command(m.Sendmail, "-t", "-i")
	cmd.Stdin = bytes.NewReader(msg)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("sendmail: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m Mailer) sendSMTP(msg []byte) error {
	if err := CheckSMTP(m.SMTP); err != nil {
		return err
	}
	u, _ := url.Parse(m.SMTP)
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = map[string]string{"smtps": "465", "smtp": "587"}[u.Scheme]
	}
	addr := net.JoinHostPort(host, port)
	tc := m.TLS
	if tc == nil {
		tc = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	tc = tc.Clone()
	tc.ServerName = host

	dialer := &net.Dialer{Timeout: 20 * time.Second}
	var conn net.Conn
	var err error
	if u.Scheme == "smtps" {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, tc)
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp %s: %w", addr, err)
	}
	conn.SetDeadline(time.Now().Add(90 * time.Second))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp %s: %w", addr, err)
	}
	defer c.Close()
	me, _ := os.Hostname()
	if err := c.Hello(me); err != nil {
		return fmt.Errorf("smtp hello: %w", err)
	}
	if u.Scheme == "smtp" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("smtp %s does not offer STARTTLS; use smtps:// or a server that encrypts", addr)
		}
		if err := c.StartTLS(tc); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}
	if m.User != "" {
		pass, err := os.ReadFile(m.PasswordFile)
		if err != nil {
			return fmt.Errorf("smtp password: %w (create it with 'mdshield smtp-password')", err)
		}
		if err := c.Auth(smtp.PlainAuth("", m.User, strings.TrimRight(string(pass), "\r\n"), host)); err != nil {
			return fmt.Errorf("smtp login as %s: %w", m.User, err)
		}
	}
	envFrom := m.from()
	if a, err := mail.ParseAddress(envFrom); err == nil {
		envFrom = a.Address
	}
	if err := c.Mail(envFrom); err != nil {
		return fmt.Errorf("smtp sender %s: %w", envFrom, err)
	}
	for _, to := range strings.Split(m.To, ",") {
		to = strings.TrimSpace(to)
		if a, err := mail.ParseAddress(to); err == nil {
			to = a.Address
		}
		if to == "" {
			continue
		}
		if err := c.Rcpt(to); err != nil {
			return fmt.Errorf("smtp recipient %s: %w", to, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp: message refused: %w", err)
	}
	c.Quit() // accepted: an error here must not send it twice
	return nil
}
