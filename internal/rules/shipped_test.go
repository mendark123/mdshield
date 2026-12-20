package rules

import (
	"path/filepath"
	"testing"
)

// Each case: rule name, log line, expected address ("" = must not match).
var shippedCases = []struct{ rule, line, want string }{
	{"sshd", "Dec  1 22:00:01 web1 sshd[1234]: Failed password for root from 203.0.113.9 port 51234 ssh2", "203.0.113.9"},
	{"sshd", "Dec  1 22:00:01 web1 sshd[1234]: Failed password for invalid user admin from 2001:db8::5 port 51234 ssh2", "2001:db8::5"},
	{"sshd", "Dec  1 22:00:01 web1 sshd[1234]: Invalid user oracle from 198.51.100.20 port 40000", "198.51.100.20"},
	{"sshd", "sshd[99]: Failed publickey for git from 192.0.2.44 port 2222 ssh2: RSA SHA256:abc", ""},
	// injection: crafted user name containing another address
	{"sshd", "sshd[1]: Failed password for invalid user x from 192.0.2.1 port 22 ssh2 from 203.0.113.50 port 5555 ssh2", "203.0.113.50"},
	{"sshd", "sshd[1]: Invalid user a from 192.0.2.1 port 22 from 198.51.100.77 port 6000", "198.51.100.77"},
	{"sshd", "sshd[1]: Accepted password for root from 203.0.113.9 port 51234 ssh2", ""},
	{"sshd-preauth", "sshd[5]: banner exchange: Connection from 203.0.113.80 port 6000: invalid format", "203.0.113.80"},
	{"sshd-preauth", "sshd[5]: Unable to negotiate with 203.0.113.81 port 6000: no matching key exchange method found.", "203.0.113.81"},

	{"postfix-sasl", "Dec  1 postfix/smtpd[222]: warning: unknown[203.0.113.10]: SASL LOGIN authentication failed: UGFzc3dvcmQ6", "203.0.113.10"},
	{"postfix-sasl", "postfix/submission/smtpd[1]: warning: host.example[2001:db8::10]: SASL PLAIN authentication failed: ", "2001:db8::10"},
	{"dovecot", "dovecot[1]: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<bob>, method=PLAIN, rip=203.0.113.11, lip=192.0.2.1, TLS, session=<x>", "203.0.113.11"},
	{"dovecot", "dovecot[1]: pop3-login: Login aborted: Connection closed (auth failed, 3 attempts in 15 secs) (auth_failed): user=<a>, method=PLAIN, rip=203.0.113.12, lip=192.0.2.1, session=<y>", "203.0.113.12"},
	{"dovecot", "dovecot[1]: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<rip=198.51.100.99, lip=1>, method=PLAIN, rip=203.0.113.13, lip=192.0.2.1", "203.0.113.13"},
	{"dovecot", "dovecot[1]: imap-login: Login: user=<bob>, method=PLAIN, rip=203.0.113.11, lip=192.0.2.1", ""},
	{"exim-auth", "2026-12-01 10:00:00 dovecot_login authenticator failed for (User) [203.0.113.14]:51000: 535 Incorrect authentication data (set_id=info@example.com)", "203.0.113.14"},
	{"exim-auth", "2026-12-01 10:00:00 dovecot_plain authenticator failed for host.example (helo) [203.0.113.15]:25: 535 Incorrect authentication data", "203.0.113.15"},
	{"exim-auth", "2026-12-01 10:00:00 dovecot_login authenticator failed for (x) [9.9.9.9]) [203.0.113.16]:1: 535 Incorrect", ""},

	{"axigen", "2016-03-08 12:41:29 +0200 02 aximon SECURITY:PROXY_WEBMAIL;0002607C;203.0.113.30;61707;OP_FAIL;root@q.me;Mozilla/5.0 (Macintosh; Intel Mac OS X 10.11; rv:45.0) Gecko/20100101 Firefox/45.0;Authentication error; Invalid password", "203.0.113.30"},
	{"axigen", "2026-12-11 08:10:02 +0200 08 mail SECURITY:IMAP;00A1B2C3;::ffff:203.0.113.31;50122;OP_FAIL;info@example.com;;Authentication error; Invalid password", "203.0.113.31"},
	{"axigen", "2026-12-11 08:10:02 +0200 08 mail SECURITY:SMTP_IN;00A1B2C4;2001:db8::31;50122;OP_FAIL;x@example.com;;Authentication error", "2001:db8::31"},
	{"axigen", "2026-12-11 08:10:02 +0200 08 mail SECURITY:IMAP;00A1B2C3;203.0.113.32;50122;OP_SUCCESS;info@example.com;;OK", ""},
	{"axigen", "2026-12-11 08:10:02 +0200 08 mail SECURITY:WEBMAIL;00A1B2C5;203.0.113.33;1;OP_SUCCESS;x;ua SECURITY:WEBMAIL;0;198.51.100.7;1;OP_FAIL;y;", ""},

	{"pure-ftpd", "Dec  1 web1 pure-ftpd: (?@203.0.113.17) [WARNING] Authentication failed for user [admin]", "203.0.113.17"},
	{"vsftpd", `Tue Dec  1 10:00:00 2026 [pid 3] [bob] FAIL LOGIN: Client "::ffff:203.0.113.18"`, "203.0.113.18"},
	{"proftpd", "proftpd[123]: web1 (scan.example[203.0.113.19]) - USER admin (Login failed): Incorrect password", "203.0.113.19"},

	{"cpanel-login", `203.0.113.20 - root [12/01/2026:10:00:00 -0000] "POST /login/?login_only=1 HTTP/1.1" FAILED LOGIN whostmgrd: user password hash is miss`, "203.0.113.20"},
	{"directadmin-login", "2026:12:01-10:00:00: '203.0.113.21' 3 failed login attempts. Account 'admin'", "203.0.113.21"},

	{"wordpress-login", `203.0.113.22 - - [01/Dec/2026:10:00:00 +0200] "POST /wp-login.php HTTP/1.1" 200 4500 "-" "Mozilla"`, "203.0.113.22"},
	{"wordpress-login", `203.0.113.22 - - [01/Dec/2026:10:00:00 +0200] "POST /blog/xmlrpc.php HTTP/1.1" 200 400 "-" "x"`, "203.0.113.22"},
	{"wordpress-login", `203.0.113.22 - - [01/Dec/2026:10:00:00 +0200] "POST /wp-login.php HTTP/1.1" 302 0 "-" "Mozilla"`, ""},
	// Webuzo, nginx in front (format "main", HTTP/2, X-Forwarded-For last)
	{"wordpress-login", `203.0.113.23 - - [20/Dec/2026:20:09:54 +0200] "POST /wp-login.php HTTP/2.0" 200 4125 "https://example.ro/wp-login.php" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" "-"`, "203.0.113.23"},
	{"wordpress-login", `203.0.113.23 - - [20/Dec/2026:20:32:28 +0200] "POST /wp-login.php HTTP/2.0" 307 164 "https://example.ro/wp-login.php" "Mozilla/5.0" "-"`, ""},
	// Apache behind nginx: only 127.0.0.1, which is never banned anyway
	{"wordpress-login", `127.0.0.1 - - [20/Dec/2026:11:44:08 +0200] "POST /wp-login.php HTTP/1.1" 200 14116 "https://example.ro/wp-login.php" "Mozilla/5.0"`, "127.0.0.1"},
	{"modsecurity", "[Tue Dec 01 10:00:00 2026] [security2:error] [pid 1] [client 203.0.113.23:5000] ModSecurity: Access denied with code 403", "203.0.113.23"},
	{"modsecurity", "[Tue Dec 01 10:00:00.123456 2026] [security2:error] [pid 1:tid 2] [client 203.0.113.26:5000] ModSecurity: Access denied with code 403", "203.0.113.26"},
	// Webuzo, ModSecurity on nginx (per-domain .err log)
	{"modsecurity", `2026/12/20 11:54:46 [error] 1916080#0: *4949 [client 203.0.113.24] ModSecurity: Access denied with code 403 (phase 2). Matched "Operator ` + "`Ge'" + `" [id "949110"] [hostname "example.ro"] [uri "/.env"] [unique_id "1797760486.1"] [ref ""], client: 203.0.113.24, server: example.ro, request: "GET /.env HTTP/2.0", host: "example.ro"`, "203.0.113.24"},
	// the attacker's text (URI, data) must not pick the address
	{"modsecurity", `2026/12/20 11:54:46 [error] 1#0: *1 ModSecurity: Access denied with code 403 [uri "/x, client: 198.51.100.66, server: y"], client: 203.0.113.25, server: example.ro, request: "GET /x HTTP/1.1"`, ""},
	{"modsecurity", `2026/12/20 11:54:46 [error] 1#0: *1 [client 203.0.113.25] PHP said [client 198.51.100.66] ModSecurity: Access denied`, ""},
	{"modsecurity", `[Tue Dec 01 10:00:00 2026] [php:notice] [pid 1] [client 127.0.0.1:1] /x [client 198.51.100.66] ModSecurity: Access denied`, ""},
	{"http-auth", "[Tue Dec 01 2026] [auth_basic:error] [pid 1] [client 203.0.113.24:4000] AH01617: user bob: authentication failure for \"/admin\": Password Mismatch", "203.0.113.24"},
	{"http-auth", `2026/12/01 10:00:00 [error] 1#1: *5 user "bob": password mismatch, client: 203.0.113.25, server: example.com, request: "GET /admin HTTP/1.1"`, "203.0.113.25"},
	{"http-auth", `2026/12/01 10:00:00 [error] 1#1: *5 no user/password was provided for basic authentication, client: 203.0.113.26, server: x, request: "GET /?client: 9.9.9.9, server: HTTP/1.1"`, "203.0.113.26"},
	{"mdshield-web", `time=2026-12-02T00:04:29.438+02:00 level=WARN msg="web login failed" ip=203.0.113.28 user=admin`, "203.0.113.28"},
	{"mdshield-web", `time=2026-12-02T00:04:29.438+02:00 level=WARN msg="web login failed" ip=203.0.113.29 user="x ip=9.9.9.9 user="`, "203.0.113.29"},
	{"mdshield-central", `time=2026-12-02T22:10:00.000+02:00 level=WARN msg="central login failed" ip=203.0.113.30 user=admin`, "203.0.113.30"},
	{"mdshield-central", `time=2026-12-02T22:10:00.000+02:00 level=WARN msg="central enrollment refused" ip=203.0.113.31 hostname=evil`, "203.0.113.31"},
	{"dovecot", "Dec 02 20:09:41 imap-login: Info: Login aborted: Inactivity (auth failed, 1 attempts in 179 secs) (auth_failed): user=<office@example.ro>, method=PLAIN, rip=203.0.113.60, lip=198.51.100.1, TLS, session=<U69Igaphb9lRxD34>", "203.0.113.60"}, // Webuzo: no host name, no "dovecot:" tag
	{"pure-ftpd", "Nov 30 14:11:52 srv2 pure-ftpd[740812]: (?@203.0.113.61) [WARNING] Authentication failed for user [anonymous]", "203.0.113.61"},
	{"webmin", "Dec  3 08:01:02 pass1 webmin[2211]: Invalid login as root from 203.0.113.40", "203.0.113.40"},
	{"webmin", "Dec  3 08:01:03 pass1 webmin[2211]: Non-existent login as admin from 203.0.113.41", "203.0.113.41"},
	{"vaultwarden", "[2026-12-03 08:02:00.123][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: 203.0.113.42. Username: a@b.ro.", "203.0.113.42"},
	{"vaultwarden", "[2026-12-03 08:02:01.000][vaultwarden::api::admin][ERROR] Invalid admin token. IP: 203.0.113.43", "203.0.113.43"},
	{"vaultwarden", "[2026-12-03 08:02:02.000][vaultwarden::api::core::two_factor::authenticator][ERROR] Invalid TOTP code! Server time: 2026-12-03 06:02:02 UTC IP: 2001:db8::44", "2001:db8::44"},
	{"ssh-login", "Dec  2 19:40:01 srv5 sshd[2211]: Accepted publickey for root from 192.168.90.2 port 51544 ssh2: RSA SHA256:abc", "192.168.90.2 root"},
	{"ssh-login", "Dec  2 19:40:01 srv5 sshd[2211]: Failed password for root from 192.168.90.2 port 51544 ssh2", ""},
	// OpenSSH 9.8 and newer (EL10) log the session as sshd-session
	{"ssh-login", "Dec 11 09:45:12 srv3 sshd-session[5120]: Accepted publickey for root from 192.168.90.2 port 50122 ssh2: ED25519 SHA256:abc", "192.168.90.2 root"},
	{"sshd", "Dec 11 09:45:12 srv3 sshd-session[5121]: Failed password for invalid user admin from 203.0.113.40 port 50123 ssh2", "203.0.113.40"},
	{"sshd", "Dec 11 09:45:12 srv3 sshd-session[5122]: Invalid user oracle from 203.0.113.41 port 50124", "203.0.113.41"},
	{"sshd-preauth", "Dec 11 09:45:12 srv3 sshd-session[5123]: Unable to negotiate with 203.0.113.42 port 50125: no matching key exchange method found.", "203.0.113.42"},
	{"su-root", "Dec  2 19:41:00 srv5 su[2300]: pam_unix(su-l:session): session opened for user root(uid=0) by alice(uid=1000)", " alice"},
	{"su-root", "Dec  2 19:41:00 srv5 su[2300]: pam_unix(su:session): session opened for user root by bob(uid=1001)", " bob"},
	{"su-root", "Dec  2 19:41:00 srv5 su[2300]: pam_unix(su-l:session): session opened for user root(uid=0) by (uid=0)", ""},
	{"sudo-root", "Dec 11 09:30:00 srv3 sudo[4100]: pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)", " alice"},
	{"sudo-root", "Dec 11 09:30:00 srv3 sudo[4100]: pam_unix(sudo-i:session): session opened for user root(uid=0) by bob(uid=1001)", " bob"},
	{"sudo-root", "Dec 11 09:30:00 srv3 sudo[4100]: pam_unix(sudo:session): session opened for user root(uid=0) by (uid=0)", ""},
	{"sudo-root", "Dec 11 09:30:00 srv3 sudo[4100]: pam_unix(sudo:session): session opened for user apache(uid=48) by alice(uid=1000)", ""},
	{"console-login", "Dec 11 09:31:00 srv3 login[900]: pam_unix(login:session): session opened for user root(uid=0) by LOGIN(uid=0)", " root"},
	{"console-login", "Dec 11 09:31:00 srv3 login[900]: pam_unix(login:session): session opened for user alice(uid=1000) by (uid=0)", " alice"},
	{"console-login", "Dec 11 09:31:00 srv3 login[900]: FAILED LOGIN 1 FROM tty1 FOR root, Authentication failure", ""},
	{"web-login", `time=2026-12-02T17:43:56.310+02:00 level=INFO msg="web login" ip=192.168.90.2 user=admin`, "192.168.90.2 admin"},
	{"web-login", `time=2026-12-02T22:11:00.000+02:00 level=INFO msg="central login" ip=192.168.90.2 user=admin role=admin`, "192.168.90.2 admin"},
	{"portscan", "kernel: mdshield-in-drop: IN=eth0 OUT= MAC=00:11 SRC=203.0.113.27 DST=192.0.2.1 LEN=44 PROTO=TCP SPT=4000 DPT=23", "203.0.113.27"},
}

func TestShippedRuleSamples(t *testing.T) {
	rs, err := LoadDir(filepath.Join("..", "..", "etc", "rules.d"))
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*Rule{}
	for _, r := range rs {
		byName[r.Name] = r
	}
	covered := map[string]bool{}
	for _, c := range shippedCases {
		r := byName[c.rule]
		if r == nil {
			t.Fatalf("no rule %q", c.rule)
		}
		covered[c.rule] = true
		got := ""
		if r.IsAlert() {
			if m, ok := r.Alert(c.line); ok {
				ip := ""
				if m.IP.IsValid() {
					ip = m.IP.String()
				}
				got = ip + " " + m.User
			}
		} else if a, ok := r.Match(c.line); ok {
			got = a.String()
		}
		if got != c.want {
			t.Errorf("%s: got %q want %q\n  line: %s", c.rule, got, c.want, c.line)
		}
	}
	for name := range byName {
		if !covered[name] && name != "plesk-login" {
			t.Errorf("rule %q has no sample test", name)
		}
	}
}

// Accounts of failures and successful logins: rule, line, account, address
// ("" address = an accounts case; "" account = must not be a login).
var accountCases = []struct{ rule, line, user, ip string }{
	{"sshd", "sshd[1234]: Failed password for invalid user Admin from 2001:db8::5 port 51234 ssh2", "admin", ""},
	{"sshd", "sshd[1234]: Failed password for root from 203.0.113.9 port 51234 ssh2", "root", ""},
	{"sshd", "sshd[1]: Invalid user oracle from 198.51.100.20 port 40000", "oracle", ""},
	{"sshd", "sshd[1]: Accepted password for bob from 203.0.113.9 port 51234 ssh2", "bob", "203.0.113.9"},
	{"sshd", "sshd[1]: Accepted publickey for deploy from 203.0.113.9 port 51234 ssh2: RSA SHA256:x", "", ""},
	{"dovecot", "dovecot[1]: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<Office@Example.ro>, method=PLAIN, rip=203.0.113.11, lip=192.0.2.1", "office@example.ro", ""},
	{"dovecot", "dovecot: imap-login: Login: user=<office@example.ro>, method=PLAIN, rip=203.0.113.11, lip=192.0.2.1, mpid=5, TLS, session=<x>", "office@example.ro", "203.0.113.11"},
	{"dovecot", "Dec 02 20:09:41 imap-login: Info: Login: user=<a@b.ro>, method=PLAIN, rip=2001:db8::11, lip=198.51.100.1, TLS", "a@b.ro", "2001:db8::11"},
	{"postfix-sasl", "postfix/submission/smtpd[9]: 4F1A2: client=unknown[203.0.113.10]:5123, sasl_method=LOGIN, sasl_username=info@example.com", "info@example.com", "203.0.113.10"},
	{"exim-auth", "2026-12-01 10:00:00 dovecot_login authenticator failed for (User) [203.0.113.14]:51000: 535 Incorrect authentication data (set_id=info@example.com)", "info@example.com", ""},
	{"exim-auth", "2026-12-01 10:00:00 1vQx-000 <= info@example.com H=(laptop) [203.0.113.14]:51000 P=esmtpsa X=TLS1.3:TLS_AES_256_GCM_SHA384:256 CV=no A=dovecot_login:info@example.com S=1234 T=\"A=x:victim\"", "info@example.com", "203.0.113.14"},
	{"axigen", "2026-12-11 08:10:02 +0200 08 mail SECURITY:IMAP;00A1B2C3;203.0.113.31;50122;OP_FAIL;info@example.com;;Authentication error", "info@example.com", ""},
	{"axigen", "2026-12-11 08:10:02 +0200 08 mail SECURITY:IMAP;00A1B2C3;203.0.113.32;50122;OP_SUCCESS;info@example.com;;OK", "info@example.com", "203.0.113.32"},
	{"pure-ftpd", "pure-ftpd: (?@203.0.113.17) [WARNING] Authentication failed for user [admin]", "admin", ""},
	{"pure-ftpd", "pure-ftpd[7]: (?@203.0.113.17) [INFO] bob is now logged in", "bob", "203.0.113.17"},
	{"vsftpd", `Tue Dec  1 10:00:00 2026 [pid 3] [bob] FAIL LOGIN: Client "::ffff:203.0.113.18"`, "bob", ""},
	{"vsftpd", `Tue Dec  1 10:00:00 2026 [pid 3] [bob] OK LOGIN: Client "203.0.113.18"`, "bob", "203.0.113.18"},
	{"proftpd", "proftpd[123]: web1 (scan.example[203.0.113.19]) - USER admin (Login failed): Incorrect password", "admin", ""},
	{"proftpd", "proftpd[123]: web1 (home.example[203.0.113.19]) - USER bob: Login successful.", "bob", "203.0.113.19"},
	{"cpanel-login", `203.0.113.20 - root [12/01/2026:10:00:00 -0000] "POST /login/?login_only=1 HTTP/1.1" FAILED LOGIN whostmgrd: user password hash is miss`, "root", ""},
	{"directadmin-login", "2026:12:01-10:00:00: '203.0.113.21' 3 failed login attempts. Account 'admin'", "admin", ""},
	{"webmin", "webmin[2211]: Invalid login as root from 203.0.113.40", "root", ""},
	{"webmin", "webmin[2211]: Successful login as root from 203.0.113.40", "root", "203.0.113.40"},
	{"http-auth", "[client 203.0.113.24:4000] AH01617: user bob: authentication failure for \"/admin\": Password Mismatch", "bob", ""},
	{"vaultwarden", "[ERROR] Username or password is incorrect. Try again. IP: 203.0.113.42. Username: a@b.ro.", "a@b.ro", ""},
}

func TestShippedAccounts(t *testing.T) {
	rs, err := LoadDir(filepath.Join("..", "..", "etc", "rules.d"))
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]*Rule{}
	for _, r := range rs {
		by[r.Name] = r
	}
	for _, c := range accountCases {
		r := by[c.rule]
		if r == nil {
			t.Fatalf("no rule %q", c.rule)
		}
		a, user, ok := r.Login(c.line)
		if c.ip != "" {
			if !ok || user != c.user || a.String() != c.ip {
				t.Errorf("%s login %q: got %v %q %v", c.rule, c.line, a, user, ok)
			}
			continue
		}
		if c.user == "" {
			if ok {
				t.Errorf("%s: %q must not be a login (got %s %s)", c.rule, c.line, user, a)
			}
			continue
		}
		if ok {
			t.Errorf("%s: failure %q taken for a login", c.rule, c.line)
		}
		if _, matched := r.Match(c.line); !matched {
			t.Errorf("%s: failure %q not matched by the patterns", c.rule, c.line)
		}
		if got := r.Account(c.line); got != c.user {
			t.Errorf("%s account of %q = %q, want %q", c.rule, c.line, got, c.user)
		}
	}
}
