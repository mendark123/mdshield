// Package alert sends notifications (e-mail via the local MTA for now).
package alert

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

type Mailer struct {
	To       string
	From     string
	Sendmail string
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return ' '
		}
		return r
	}, s)
}

// Send delivers a plain-text message. Header values are stripped of line
// breaks to prevent header injection; recipients are passed via -t headers.
func (m Mailer) Send(subject, body string) error {
	if m.To == "" {
		return nil
	}
	host, _ := os.Hostname()
	from := m.From
	if from == "" {
		from = "mdshield@" + host
	}
	var msg bytes.Buffer
	fmt.Fprintf(&msg, "To: %s\r\nFrom: %s\r\nSubject: [mdshield %s] %s\r\nDate: %s\r\n",
		clean(m.To), clean(from), clean(host), clean(subject), time.Now().Format(time.RFC1123Z))
	msg.WriteString("Content-Type: text/plain; charset=utf-8\r\nAuto-Submitted: auto-generated\r\n\r\n")
	msg.WriteString(body)
	msg.WriteString("\r\n")
	cmd := exec.Command(m.Sendmail, "-t", "-i")
	cmd.Stdin = &msg
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("sendmail: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
