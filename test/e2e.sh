#!/bin/bash
# End-to-end test. Run as root from the repo root:
#   make build && unshare -n test/e2e.sh
# unshare -n gives it a private network namespace, so the host firewall is untouched.
set -u
S=$(readlink -f "${MDSHIELD:-./mdshield}")
T=$(mktemp -d)
mkdir -p $T/rules.d $T/state
R=$(cd "$(dirname "$0")/.." && pwd)
cp "$R"/etc/*.list $T/
cat > $T/mdshield.toml <<CFG
[general]
testing = false
[ports]
tcp_in = ["22", "80", "443", "30000:35000"]
[protection]
smtp_block = true
[[protection.conn_limit]]
port = 80
limit = 20
[docker]
mode = "off"
[ban]
perm_after = 2
perm_window = "1h"
[weblogs]
files = ["$T/www/*.log"]
[distributed]
addresses = 3
[alerts]
email = "admin@example.com"
sendmail = "$T/sendmail"
[process_tracking]
interval = "10s"
[dir_watch]
interval = "10s"
paths = ["$T/watch"]
quarantine = true
[paths]
rules_dir = "$T/rules.d"
allow_list = "$T/allow.list"
deny_list = "$T/deny.list"
ignore_list = "$T/ignore.list"
state_dir = "$T/state"
blocklists = "$T/blocklists.toml"
dyndns_list = "$T/dyndns.list"
socket = "$T/run/api.sock"
CFG
cat > $T/rules.d/test.toml <<RULE
[[rule]]
name = "sshd"
files = ["$T/secure"]
patterns = ['sshd\[\d+\]: Failed password for .* from %IP% port \d+(?: ssh2)?\s*$']
threshold = 3
window = "1m"
ban = "3s"
accounts = ['Failed \S+ for (?:invalid user )?(?P<user>\S*) from ']
logins = ['sshd\[\d+\]: Accepted password for (?P<user>\S+) from %IP% port \d+']

[[rule]]
name = "ssh-login"
description = "SSH login"
action = "alert"
files = ["$T/secure"]
patterns = ['sshd\[\d+\]: Accepted (?:password|publickey) for (?P<user>\S+) from %IP% port \d+']

[[rule]]
name = "test-web"
description = "login form in the websites' logs"
files = ["%WEBLOGS%"]
patterns = ['^%IP% \S+ \S+ \[[^\]]+\] "POST /wp-login\.php[^"]*" 200 ']
threshold = 2
window = "1m"
ban = "3s"
RULE
mkdir -p $T/www && touch $T/www/first.log $T/www/first.error.log
printf '#!/bin/sh\ncat >> %s/mail.out\n' "$T" > $T/sendmail; chmod +x $T/sendmail
touch $T/secure
c() { echo "\$ mdshield $*"; $S -c $T/mdshield.toml "$@"; echo "  [exit $?]"; }
fail=0; FAILED=""; check() { if eval "$2"; then echo "  PASS: $1"; else echo "  FAIL: $1"; fail=1; FAILED="$FAILED|$1"; return 1; fi; }

ip link set lo up 2>/dev/null || python3 -c '
import socket, fcntl, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
flags = struct.unpack("16sh", fcntl.ioctl(s, 0x8913, struct.pack("16sh", b"lo", 0)))[1]
fcntl.ioctl(s, 0x8914, struct.pack("16sh", b"lo", flags | 1))'
echo "=== basics"
c check
c start
# config-update: an old configuration gets the new settings, values stay
mkdir -p $T/cu && sed "s|^state_dir.*|state_dir  = \"$T/cu/state\"|; s|^tcp_in = .*|tcp_in = [\"22\", \"2222\"]|" internal/cfgform/testdata/v0.1.0.toml > $T/cu/mdshield.toml
check "config-update adds new settings" "$S -c $T/cu/mdshield.toml config-update | grep -q lists_new_only && grep -q '^lists_new_only' $T/cu/mdshield.toml && grep -q '^tcp_in = \[\"22\", \"2222\"\]' $T/cu/mdshield.toml"
check "config-update second run adds nothing" "$S -c $T/cu/mdshield.toml config-update | grep -q 'already have'"
check "table loaded" "nft list table inet mdshield >/dev/null 2>&1"
c allow 192.0.2.10 office
c deny 198.51.100.0/24 spammers
c deny 192.0.2.10
c tempdeny 203.0.113.5 1h brute
c tempallow 2001:db8::1 10m
check "allow in set"    "nft get element inet mdshield allow4 { 192.0.2.10 } >/dev/null 2>&1"
check "deny CIDR in set" "nft get element inet mdshield deny4 { 198.51.100.77 } >/dev/null 2>&1"
check "tempdeny has timeout" "nft list set inet mdshield tempdeny4 | grep -q 'timeout'"
check "tempallow v6"    "nft get element inet mdshield tempallow6 { 2001:db8::1 } >/dev/null 2>&1"
c grep 198.51.100.77
c ignore 192.0.2.77 proxy
check "ignore adds to ignore.list" "grep -q '^192.0.2.77' $T/ignore.list"
check "ignore opens no port" "! nft get element inet mdshield allow4 { 192.0.2.77 } >/dev/null 2>&1"
c unignore 192.0.2.77
check "unignore removes it" "! grep -q '^192.0.2.77' $T/ignore.list"
check "security check runs" "$S -c $T/mdshield.toml audit | grep -q 'to fix,'"
check "blacklist check without a public address" "$S -c $T/mdshield.toml rbl | grep -q 'No public IPv4 address'"
# no DNS in the test namespace: the name is kept, with no address yet
check "dyndns add keeps a name it cannot look up" "$S -c $T/mdshield.toml dyndns add Home.Example.net 'my home' | grep -q 'no public address right now' && grep -q '^home.example.net # my home' $T/dyndns.list"
check "dyndns list shows the failed lookup" "$S -c $T/mdshield.toml dyndns | grep -q 'home.example.net .*last lookup'"
check "dyndns refuses an address" "! $S -c $T/mdshield.toml dyndns add 203.0.113.9 2>/dev/null"
check "status counts host names" "$S -c $T/mdshield.toml status | grep -q 'DynDNS:    1 host name (allowed)'"
check "dyndns remove" "$S -c $T/mdshield.toml dyndns remove home.example.net | grep -q Removed && ! grep -q '^home.example.net' $T/dyndns.list"
echo "=== SSH self-protection"
SSH_CLIENT="203.0.113.200 5555 22" $S -c $T/mdshield.toml deny 203.0.113.0/24; echo "  [exit $?]"
check "own ssh ip not denied" "! grep -q 203.0.113.0 $T/deny.list"
echo "=== restart keeps temp bans"
c restart
check "tempdeny survived restart" "nft get element inet mdshield tempdeny4 { 203.0.113.5 } >/dev/null 2>&1"
c remove 203.0.113.5
check "removed from set" "! nft get element inet mdshield tempdeny4 { 203.0.113.5 } >/dev/null 2>&1"
c status

echo "=== daemon: temp ban, then escalation to permanent"
$S -c $T/mdshield.toml daemon > $T/daemon.log 2>&1 &
DP=$!
# a long-running program started from a temp dir: a copy of mdshield that
# only waits (rollback with an unknown token does nothing after the wait)
cp $S $T/kworker
$T/kworker -c $T/mdshield.toml rollback --wait 120 no-such-token >/dev/null 2>&1 &
KW=$!
mkdir -p $T/watch && printf '#!/bin/sh\necho pwned\n' > $T/watch/evil.sh && chmod +x $T/watch/evil.sh
printf 'just text\n' > $T/watch/notes.txt
sleep 1.5
for i in 1 2 3; do echo "Dec  1 10:00:0$i web1 sshd[77]: Failed password for root from 198.18.0.9 port 4000 ssh2" >> $T/secure; done
# injection attempt: must ban 198.18.0.66, never 192.0.2.99
for i in 1 2 3; do echo "Dec  1 web1 sshd[77]: Failed password for invalid user x from 192.0.2.99 port 1 ssh2 from 198.18.0.66 port 4000 ssh2" >> $T/secure; done
sleep 2.5
check "temp ban applied by daemon" "nft get element inet mdshield tempdeny4 { 198.18.0.9 } >/dev/null 2>&1"
check "injected address NOT banned" "! nft get element inet mdshield tempdeny4 { 192.0.2.99 } >/dev/null 2>&1"
check "real attacker banned" "nft get element inet mdshield tempdeny4 { 198.18.0.66 } >/dev/null 2>&1"
sleep 3
check "temp ban expired in kernel" "! nft get element inet mdshield tempdeny4 { 198.18.0.9 } >/dev/null 2>&1"
for i in 4 5 6; do echo "Dec  1 10:00:0$i web1 sshd[77]: Failed password for root from 198.18.0.9 port 4000 ssh2" >> $T/secure; done
sleep 2.5
check "escalated to permanent deny" "nft get element inet mdshield deny4 { 198.18.0.9 } >/dev/null 2>&1 && grep -q 198.18.0.9 $T/deny.list"
echo "=== protected address: allow-listed IP never banned"
for i in 1 2 3 4; do echo "web1 sshd[77]: Failed password for root from 192.0.2.10 port 4000 ssh2" >> $T/secure; done
sleep 2.5
check "allow-listed not banned" "! grep -q '192.0.2.10' <(nft list set inet mdshield tempdeny4)"
echo "=== login alert"
echo "Dec  1 10:01:00 web1 sshd[78]: Accepted publickey for alice from 192.0.2.9 port 5000 ssh2: RSA SHA256:x" >> $T/secure
sleep 2.5
check "login alert in daemon log"          "grep -q 'msg=\"SSH login\" rule=ssh-login user=alice ip=192.0.2.9' $T/daemon.log"
for i in 1 2 3 4 5; do [ -s $T/mail.out ] && grep -q '^Subject' $T/mail.out && break; sleep 1; done
check "alert e-mail sent with user and IP" "grep -q 'Subject: \[mdshield .*\] SSH login: alice from 192.0.2.9' $T/mail.out"
check "login is not banned"                "! nft get element inet mdshield tempdeny4 { 192.0.2.9 } >/dev/null 2>&1"
echo "=== process tracking and directory watching"
for i in $(seq 1 20); do grep -q 'quarantined to' $T/daemon.log && grep -q "exe=$T/kworker" $T/daemon.log && break; sleep 1; done
check "program in a temp dir reported"     "grep -q 'msg=\"executable in a temporary directory\".*exe=$T/kworker' $T/daemon.log" || {
  echo "    diag: kworker pid $KW alive: $(kill -0 $KW 2>/dev/null && echo yes || echo no)"
  echo "    diag: exe link: $(readlink /proc/$KW/exe 2>&1)"
  echo "    diag: processes named sleep/kworker: $(pgrep -a -f kworker | head -3)"
  echo "    diag: findings in daemon log:"; grep -E 'temporary directory|deleted from disk|memfd|listening' $T/daemon.log | head -8 | sed 's/^/      /'
}
check "script in watched dir reported"     "grep -q 'msg=\"executable script in a temporary directory\".*path=$T/watch/evil.sh' $T/daemon.log"
check "script moved to quarantine"         "[ ! -e $T/watch/evil.sh ] && ls $T/state/quarantine/ | grep -q evil.sh"
check "plain text file left alone"         "[ -e $T/watch/notes.txt ] && ! grep -q 'notes.txt' $T/daemon.log"
check "system alert e-mailed"              "grep -q 'Subject: \[mdshield .*\] executable in a temporary directory' $T/mail.out"
kill $KW 2>/dev/null
echo "=== log rotation"
mv $T/secure $T/secure.1; touch $T/secure; sleep 1.5
for i in 1 2 3; do echo "web1 sshd[77]: Failed password for root from 198.18.0.44 port 4000 ssh2" >> $T/secure; done
sleep 2.5
check "ban after rotation" "nft get element inet mdshield tempdeny4 { 198.18.0.44 } >/dev/null 2>&1"
kill $DP; wait $DP 2>/dev/null
echo "--- daemon log:"; sed 's/^/  /' $T/daemon.log

echo "=== port-only bans (ban.port_only)"
sed -i 's/^perm_after = 2$/perm_after = 2\nport_only = true/; s/^\[alerts\]$/[alerts]\non_ban = true/' $T/mdshield.toml
sed -i '0,/^ban = "3s"$/s//ban = "3s"\nports = ["22", "2222"]/' $T/rules.d/test.toml
c restart >/dev/null
check "port-only sets loaded" "nft list set inet mdshield tempport4 >/dev/null 2>&1"
MDSHIELD_RESCAN_INTERVAL=1s $S -c $T/mdshield.toml daemon > $T/daemon-p.log 2>&1 &
DP=$!
sleep 1.5
for i in 1 2 3; do echo "Dec  1 10:02:0$i web1 sshd[77]: Failed password for root from 198.18.0.77 port 4000 ssh2" >> $T/secure; done
for i in $(seq 1 10); do nft list set inet mdshield tempport4 | grep -q '198.18.0.77 . 2222' && break; sleep 0.3; done
check "banned only on the rule's ports" "nft list set inet mdshield tempport4 | grep -q '198.18.0.77 . 22 ' && nft list set inet mdshield tempport4 | grep -q '198.18.0.77 . 2222'"
check "not banned on every port"        "! nft get element inet mdshield tempdeny4 { 198.18.0.77 } >/dev/null 2>&1"
check "bans lists the ports"            "$S -c $T/mdshield.toml bans | grep -q '198.18.0.77 *ports 22, 2222'"
check "daemon log names the ports"      "grep -q 'blocked_on=\"ports 22, 2222\"' $T/daemon-p.log"
echo "=== distributed attack and compromised account ([distributed])"
for i in 1 2 3; do echo "Dec  1 10:03:0$i web1 sshd[77]: Failed password for carol from 198.18.1.$i port 4000 ssh2" >> $T/secure; done
for i in $(seq 1 40); do grep -q 'msg="distributed attack"' $T/daemon-p.log && nft list set inet mdshield tempport4 | grep -q '198.18.1.3 . 22 ' && break; sleep 0.25; done
check "one failure each from 3 addresses bans all 3" "for i in 1 2 3; do nft list set inet mdshield tempport4 | grep -q \"198.18.1.\$i . 22 \" || exit 1; done"
check "distributed attack logged"       "grep -q 'msg=\"distributed attack\" rule=sshd user=carol addresses=3' $T/daemon-p.log"
echo "Dec  1 10:03:09 web1 sshd[77]: Failed password for carol from 198.18.1.9 port 4000 ssh2" >> $T/secure
for i in $(seq 1 40); do nft list set inet mdshield tempport4 | grep -q '198.18.1.9 . 22 ' && break; sleep 0.25; done
check "a further address is banned at once" "nft list set inet mdshield tempport4 | grep -q '198.18.1.9 . 22 '"
for i in 1 2 3; do echo "Dec  1 10:04:0$i web1 sshd[78]: Accepted password for dave from 198.18.2.$i port 5000 ssh2" >> $T/secure; done
for i in $(seq 1 40); do grep -q 'msg="compromised account"' $T/daemon-p.log && nft list set inet mdshield tempport4 | grep -q '198.18.2.3 . 22 ' && break; sleep 0.25; done
check "logins from 3 addresses: compromised" "grep -q 'msg=\"compromised account\" rule=sshd user=dave addresses=3' $T/daemon-p.log && nft list set inet mdshield tempport4 | grep -q '198.18.2.3 . 22 '"
for i in 1 2 3 4 5; do grep -q 'password probably stolen' $T/mail.out && break; sleep 1; done
check "compromised account e-mailed"    "grep -q 'Subject: \[mdshield .*\] Account dave (sshd) logged in from 3 addresses' $T/mail.out"
echo "=== website logs (%WEBLOGS%) and sites added later"
check "weblogs lists the access logs" "$S -c $T/mdshield.toml weblogs | grep -q '$T/www/first.log' && ! $S -c $T/mdshield.toml weblogs | grep -q error.log"
check "web rule follows the access logs" "grep -q 'source=file:$T/www/first.log rules=test-web' $T/daemon-p.log"
echo '198.18.4.1 - - [01/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5' > $T/www/newsite.log
for i in $(seq 1 20); do grep -q 'watching new log files' $T/daemon-p.log && break; sleep 0.25; done
check "a new site's log is picked up" "grep -q 'msg=\"watching new log files\" count=1 files=$T/www/newsite.log' $T/daemon-p.log"
for i in 1 2; do echo "198.18.4.2 - - [01/Dec/2026:10:00:0$i +0000] \"POST /wp-login.php HTTP/1.1\" 200 4000" >> $T/www/newsite.log; done
for i in $(seq 1 20); do nft get element inet mdshield tempdeny4 { 198.18.4.2 } >/dev/null 2>&1 && break; sleep 0.25; done
check "and its attacks are banned"      "nft get element inet mdshield tempdeny4 { 198.18.4.2 } >/dev/null 2>&1"
check "test-rule counts accounts"       "$S -c $T/mdshield.toml test-rule sshd $T/secure | grep -q 'carol .*4 addresses  <- from enough'"
echo "=== bans while the firewall is stopped"
$S -c $T/mdshield.toml -x >/dev/null
for i in 1 2 3; do echo "Dec  1 10:05:0$i web1 sshd[79]: Failed password for root from 198.18.5.1 port 4000 ssh2" >> $T/secure; done
for i in $(seq 1 24); do grep -q '198.18.5.1 NOT blocked' $T/mail.out && break; sleep 0.25; done
check "stopped: e-mail says not blocked" "grep -q 'Subject: \[mdshield .*\] 198.18.5.1 NOT blocked: the firewall is stopped (sshd)' $T/mail.out && ! grep -q '198.18.5.1 blocked for' $T/mail.out"
check "stopped: log says not blocked"   "grep 'ip=198.18.5.1' $T/daemon-p.log | grep -q 'firewall=\"stopped, not blocked\"'"
echo "=== an alert that cannot be sent is kept"
mv $T/sendmail $T/sendmail.ok; printf '#!/bin/sh\ncat >/dev/null; echo mail is down; exit 75\n' > $T/sendmail; chmod +x $T/sendmail
for i in 4 5 6; do echo "Dec  1 10:06:0$i web1 sshd[80]: Failed password for erin from 198.18.5.2 port 4000 ssh2" >> $T/secure; done
for i in $(seq 1 24); do grep -q 'mail is down' $T/mail-queue.json 2>/dev/null && break; sleep 0.25; done
QF=$(find $T -name mail-queue.json | head -1)
check "unsent alert saved, readable by root only" "grep -q '198.18.5.2' $QF && [ \"\$(stat -c %a $QF)\" = 600 ]"
kill $DP; wait $DP 2>/dev/null
mv $T/sendmail.ok $T/sendmail
$S -c $T/mdshield.toml daemon > $T/daemon-q.log 2>&1 &
DP=$!
for i in $(seq 1 24); do grep -q 'Subject: .*198.18.5.2' $T/mail.out && [ ! -e $QF ] && break; sleep 0.25; done
check "sent after the restart, marked late" "grep -A12 'Subject: .*198.18.5.2' $T/mail.out | grep -q 'This alert is late'"
check "nothing left in the queue" "[ ! -e $QF ]"
kill $DP; wait $DP 2>/dev/null

echo "=== docker / podman forwarding rules"
check "no forward chain without docker" "! nft list chain inet mdshield forward >/dev/null 2>&1"
sed -i 's/^mode = "off"$/mode = "on"\nrestrict_published = true\npublished_tcp = ["8080", "9000-9010"]/' $T/mdshield.toml
c restart
check "forward chain loaded" "nft list chain inet mdshield forward >/dev/null 2>&1"
check "deny lists apply to containers" "nft list chain inet mdshield forward | grep -q 'ip saddr @deny4'"
check "published ports allowed" "nft list chain inet mdshield forward | grep -q 'ct original proto-dst { 8080, 9000-9010 }'"
check "other published ports dropped" "nft list chain inet mdshield forward | grep -q 'ct status dnat counter packets 0 bytes 0 drop'"
c allow 'tcp|in|d=7080|s=192.0.2.31' container-filter >/dev/null
check "filter opens a published port for one IP" "nft list chain inet mdshield forward | grep -Eq 'ip saddr 192.0.2.31 ct status dnat meta l4proto tcp ct original proto-dst (\{ )?7080( \})? accept'"
c remove-allow 'tcp|in|d=7080|s=192.0.2.31' >/dev/null
c status | grep -E "Docker|SELinux"

echo "=== blocklists and countries"
FD=$T/feedsrv; mkdir -p $FD
printf '{"cidr":"45.12.0.0/16","sblid":"SBL1"}\n{"cidr":"2a06:e480::/29","sblid":"SBL2"}\n{"type":"metadata","records":2}\n' > $FD/drop.json
printf '#  DShield\n83.222.191.0\t83.222.191.255\t24\t10\tX\tBG\tx\n10.9.0.0\t10.9.0.255\t24\t1\tLAN\tXX\tx\n' > $FD/block.txt
printf '2.16.0.0,2.16.255.255,RO\n5.2.0.0,5.2.0.255,CN\n2a02:2f00::,2a02:2f0f:ffff:ffff:ffff:ffff:ffff:ffff,RO\n' | gzip > $FD/dbip-$(date -u +%Y-%m).csv.gz
python3 -m http.server 18080 --bind 127.0.0.1 --directory $FD >/dev/null 2>&1 &
HP=$!
sleep 1
cat > $T/blocklists.toml <<CFG
[[blocklist]]
name = "drop"
url = "http://127.0.0.1:18080/drop.json"

[[blocklist]]
name = "dshield"
url = "http://127.0.0.1:18080/block.txt"
format = "dshield"
interval = "6h"

[[blocklist]]
name = "unused"
url = "http://127.0.0.1:18080/none.txt"
enabled = false
CFG
cat >> $T/mdshield.toml <<CFG

[countries]
deny = ["CN"]
allow_only = ["RO"]
allow_only_ports = ["22"]
url = "http://127.0.0.1:18080/dbip-%s.csv.gz"
CFG
c restart | grep -i warning
check "allow_only NOT enforced before data exists" "! nft list chain inet mdshield input | grep -q ccallow4"
c update-lists
check "spamhaus json entry blocked"        "nft get element inet mdshield blocklist4 { 45.12.3.4 } >/dev/null 2>&1"
check "spamhaus ipv6 entry blocked"        "nft get element inet mdshield blocklist6 { 2a06:e480::1 } >/dev/null 2>&1"
check "dshield entry blocked"              "nft get element inet mdshield blocklist4 { 83.222.191.7 } >/dev/null 2>&1"
check "private range from list ignored"    "! nft get element inet mdshield blocklist4 { 10.9.0.1 } >/dev/null 2>&1"
check "denied country loaded"              "nft get element inet mdshield ccdeny4 { 5.2.0.9 } >/dev/null 2>&1"
check "allowed country loaded"             "nft get element inet mdshield ccallow4 { 2.16.1.1 } >/dev/null 2>&1"
check "LAN always allowed with allow_only" "nft get element inet mdshield ccallow4 { 192.168.90.2 } >/dev/null 2>&1"
check "allow_only enforced on port 22"     "nft list chain inet mdshield input | grep -q 'th dport 22 ct state new ip saddr != @ccallow4'"
check "grep names the blocklist"           "$S -c $T/mdshield.toml grep 45.12.3.4 | grep -q 'blocklist drop'"
check "grep names the country"             "$S -c $T/mdshield.toml grep 2.16.1.1 | grep -q 'country RO (allowed)'"
c lists
c status | grep -E "Blocklists|Countries"
c lists | grep -q "unused.*disabled" && echo "  PASS: disabled list shown, not downloaded" || { echo "  FAIL: disabled list"; fail=1; }
rm -f $FD/drop.json
c update-lists >/dev/null 2>&1
check "failed download keeps old data"     "nft get element inet mdshield blocklist4 { 45.12.3.4 } >/dev/null 2>&1"
sed -i '0,/name = "drop"/s//name = "drop"\nenabled = false/' $T/blocklists.toml
c restart >/dev/null
check "disabled list stops blocking"       "! nft get element inet mdshield blocklist4 { 45.12.3.4 } >/dev/null 2>&1"
check "other lists keep blocking"          "nft get element inet mdshield blocklist4 { 83.222.191.7 } >/dev/null 2>&1"
echo "=== mdshield -r reloads the daemon, which downloads newly enabled lists"
$S -c $T/mdshield.toml daemon > $T/daemon2.log 2>&1 &
DP2=$!
sleep 1.5
printf '91.240.118.0/24\n' > $FD/late.txt
cat >> $T/blocklists.toml <<CFG

[[blocklist]]
name = "late"
url = "http://127.0.0.1:18080/late.txt"
CFG
$S -c $T/mdshield.toml -r | tee $T/r.out
check "restart reports the daemon reload"  "grep -q 'Detection daemon reloaded' $T/r.out"
check "restart warns the list is pending"  "grep -q 'not downloaded yet: late' $T/r.out"
for i in 1 2 3 4 5 6; do nft get element inet mdshield blocklist4 { 91.240.118.9 } >/dev/null 2>&1 && break; sleep 1; done
check "daemon downloaded and loaded it"    "nft get element inet mdshield blocklist4 { 91.240.118.9 } >/dev/null 2>&1"
check "csf-style -td with seconds"         "$S -c $T/mdshield.toml -td 198.18.9.9 600 test | grep -q 'for 10m'"
check "csf-style -tr removes it"           "$S -c $T/mdshield.toml -tr 198.18.9.9 | grep -q 'Removed 198.18.9.9 from the temp list'"
check "csf-style -g"                       "$S -c $T/mdshield.toml -g 91.240.118.9 | grep -q 'blocklist late'"
kill $DP2; wait $DP2 2>/dev/null
kill $HP 2>/dev/null

echo "=== integrity"
mkdir -p $T/bin && printf 'v1' > $T/bin/tool && printf 'x' > $T/bin/old
cat >> $T/mdshield.toml <<CFG

[integrity]
paths = ["$T/bin"]
verify_rpm = false
CFG
check "first run records a baseline"       "$S -c $T/mdshield.toml integrity | grep -q 'Baseline recorded: 2 files'"
check "no change, nothing reported"        "$S -c $T/mdshield.toml integrity | grep -q 'No unexpected changes'"
sleep 0.05; printf 'v2-trojan' > $T/bin/tool; printf 'y' > $T/bin/new; rm $T/bin/old
$S -c $T/mdshield.toml integrity > $T/int.out
check "changed file reported"              "grep -q 'file changed: $T/bin/tool' $T/int.out"
check "new file reported"                  "grep -q 'new file: $T/bin/new' $T/int.out"
check "removed file reported"              "grep -q 'file removed: $T/bin/old' $T/int.out"
check "reported only once"                 "$S -c $T/mdshield.toml integrity | grep -q 'No unexpected changes'"

echo "=== central panel"
cat > $T/central.toml <<CFG
listen = "127.0.0.1:18444"
agent_listen = "127.0.0.1:18445"
data_dir = "$T/central"
users = "$T/central-users.toml"
CFG
printf 'e2e-password-123\ne2e-password-123\n' | $S central-user add boss --no-2fa --config $T/central.toml >/dev/null 2>&1
printf 'e2e-password-123\ne2e-password-123\n' | $S central-user add watcher --no-2fa --viewer --config $T/central.toml >/dev/null 2>&1
check "panel users created with roles"     "$S central-user list --config $T/central.toml | grep -q 'watcher *viewer'"
$S central --config $T/central.toml > $T/central.log 2>&1 &
CP=$!
for i in $(seq 1 20); do grep -q "central panel listening" $T/central.log && break; sleep 0.3; done
JOIN=$($S central token --config $T/central.toml --name e2e-server --group default | grep 'mdshield join')
TOKEN=$(echo $JOIN | awk '{print $4}')
check "token command printed"              "[ -n '$TOKEN' ]"
check "wrong fingerprint refused"          "! $S -c $T/mdshield.toml join https://127.0.0.1:18445 ${TOKEN%%.*}.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 2>&1"
printf '\n[central]\ndir = "%s/cdir"\n' "$T" >> $T/mdshield.toml
$S -c $T/mdshield.toml daemon > $T/daemon-c.log 2>&1 &
DPC=$!
sleep 1
$S -c $T/mdshield.toml join https://127.0.0.1:18445 "$TOKEN" > $T/join.out 2>&1
check "join succeeded"                     "grep -q 'Joined the panel' $T/join.out"
check "join enabled [central] in config"   "grep -A3 '^\[central\]' $T/mdshield.toml | grep -q 'enabled = true'"
check "token works only once"              "! $S -c $T/mdshield.toml join https://127.0.0.1:18445 '$TOKEN' >/dev/null 2>&1"
for i in $(seq 1 30); do grep -q "central panel connected" $T/daemon-c.log && break; sleep 0.5; done
check "daemon connected to the panel"      "grep -q 'central panel connected' $T/daemon-c.log"
CJ=$T/cjar; CU=https://127.0.0.1:18444
csrf() { curl -sk -b $CJ -c $CJ $CU/ | grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//'; }
curl -sk -c $CJ -b $CJ -o /dev/null -d 'user=boss&password=e2e-password-123' $CU/login
for i in $(seq 1 20); do curl -sk -b $CJ $CU/ | grep -q 'dot st-ok' && break; sleep 0.5; done
check "panel shows the server protected"   "curl -sk -b $CJ $CU/ | grep -q 'e2e-server'"
check "panel shows the server as protected" "curl -sk -b $CJ $CU/ | grep -q 'dot st-ok'"
SID=$(curl -sk -b $CJ $CU/ | grep -o '/server/[a-z0-9]*/ui/' | head -1 | cut -d/ -f3)
curl -sk -b $CJ -c $CJ -o /dev/null -d "csrf=$(csrf)&ip=192.0.2.99&action=block&duration=1h&target=all" $CU/act
for i in $(seq 1 20); do nft get element inet mdshield tempdeny4 { 192.0.2.99 } >/dev/null 2>&1 && break; sleep 0.5; done
check "block from the panel reached nft"   "nft get element inet mdshield tempdeny4 { 192.0.2.99 } >/dev/null 2>&1"
check "server audit names the panel user"  "grep -q 'user=central:boss' $T/daemon-c.log"
check "panel ban shows rule and who"       "$S -c $T/mdshield.toml -t | grep 192.0.2.99 | grep -q 'central .*by central:boss'"
check "full server view: deny list page"   "curl -sk -b $CJ $CU/server/$SID/ui/lists/deny | grep -q 'Blocked addresses'"
check "full server view: rules page"       "curl -sk -b $CJ $CU/server/$SID/ui/rules | grep -q 'Detection rules'"
curl -sk -b $CJ -c $CJ -o /dev/null -d "csrf=$(csrf)&ip=192.0.2.95&comment=full-view" $CU/server/$SID/ui/lists/deny/add
for i in $(seq 1 10); do nft get element inet mdshield deny4 { 192.0.2.95 } >/dev/null 2>&1 && break; sleep 0.5; done
check "full server view: deny reaches nft" "nft get element inet mdshield deny4 { 192.0.2.95 } >/dev/null 2>&1"
check "full server view: audit names user" "grep -q '192.0.2.95.*central:boss' $T/deny.list"
check "full server view: config form"     "curl -sk -b $CJ $CU/server/$SID/ui/config | grep -q 'name=\"f.ports.tcp_in\"'"
check "config form: review shows change"   "curl -sk -b $CJ -c $CJ --data-urlencode \"csrf=\$(csrf)\" --data-urlencode \"base@$T/mdshield.toml\" --data-urlencode 'f.alerts.max_per_hour=31' $CU/server/$SID/ui/config/form | grep -q 'Review 1 change'"
{ cat $T/mdshield.toml; echo "# e2e history marker"; } > $T/cfg-edit.toml
curl -sk -b $CJ -c $CJ -o /dev/null --data-urlencode "csrf=$(csrf)" --data-urlencode "action=save" --data-urlencode "text@$T/cfg-edit.toml" $CU/server/$SID/ui/config
check "history: panel save recorded"       "curl -sk -b $CJ '$CU/server/$SID/ui/history?key=config' | grep -q 'boss (central panel)'"
echo "# edited by hand" >> $T/mdshield.toml
$S -c $T/mdshield.toml -r >/dev/null 2>&1; sleep 2
check "history: hand edit noticed"         "curl -sk -b $CJ '$CU/server/$SID/ui/history?key=config' | grep -q 'changed on the server'"
HID=$(curl -sk -b $CJ "$CU/server/$SID/ui/history?key=config" | grep -o 'id=[0-9]\+' | sed -n 2p | cut -d= -f2)
check "history: diff shows the change"     "curl -sk -b $CJ '$CU/server/$SID/ui/history?key=config&id=$HID' | grep -q 'edited by hand'"
curl -sk -b $CJ -c $CJ -o /dev/null -d "csrf=$(csrf)&key=config&id=$HID" $CU/server/$SID/ui/history/restore
check "history: restore puts it back"      "! grep -q 'edited by hand' $T/mdshield.toml && grep -q 'e2e history marker' $T/mdshield.toml"
curl -sk -b $CJ -c $CJ -o /dev/null -d "csrf=$(csrf)&op=add&ip=192.0.2.120&list=allow&scope=&comment=e2e-shared" $CU/shared
for i in $(seq 1 20); do nft get element inet mdshield allow4 { 192.0.2.120 } >/dev/null 2>&1 && break; sleep 0.5; done
check "shared list reaches nft"            "nft get element inet mdshield allow4 { 192.0.2.120 } >/dev/null 2>&1"
check "shared entry kept apart"            "grep -q 192.0.2.120 $T/cdir/shared-allow.list && ! grep -q 192.0.2.120 $T/allow.list"
check "shared entry marked on server page" "curl -sk -b $CJ $CU/server/$SID/ui/lists/allow | grep -A1 '192.0.2.120' | grep -q 'central panel'"
check "panel shows server up to date"      "curl -sk -b $CJ $CU/shared | grep -q 'The server is up to date with the shared lists'"
curl -sk -b $CJ -c $CJ -o /dev/null -d "csrf=$(csrf)&ip=192.0.2.130&comment=e2e-edit" $CU/server/$SID/ui/lists/allow/add
curl -sk -b $CJ -c $CJ -o /dev/null --data-urlencode "csrf=$(csrf)" --data-urlencode "old=192.0.2.130" --data-urlencode "ip=tcp|in|d=22,443,8000_8010|s=192.0.2.130" --data-urlencode "comment=e2e-edited" $CU/server/$SID/ui/lists/allow/edit
check "edit from the panel: list changed"  "grep -q '^tcp|in|d=22,443,8000_8010|s=192.0.2.130 # e2e-edited$' $T/allow.list && ! grep -q '^192.0.2.130' $T/allow.list"
check "edit from the panel: ports in nft"  "nft list table inet mdshield | grep '192.0.2.130' | grep -q '22, 443, 8000-8010' && ! nft get element inet mdshield allow4 { 192.0.2.130 } >/dev/null 2>&1"
SHID=$(curl -sk -b $CJ $CU/shared | grep -o 'name="id" value="[0-9a-f]*"' | head -1 | sed 's/.*value="//; s/"//')
curl -sk -b $CJ -c $CJ -o /dev/null -d "csrf=$(csrf)&op=remove&id=$SHID" $CU/shared
for i in $(seq 1 20); do nft get element inet mdshield allow4 { 192.0.2.120 } >/dev/null 2>&1 || break; sleep 0.5; done
check "removed shared entry leaves nft"    "! nft get element inet mdshield allow4 { 192.0.2.120 } >/dev/null 2>&1"
curl -sk -b $CJ -c $CJ -o /dev/null --data-urlencode "csrf=$(csrf)" -d "op=save&name=e2e-panel-list&url=https://192.0.2.1/e2e.txt&interval=6h&enabled=on&t=all" $CU/blocklists/save
for i in $(seq 1 20); do grep -q e2e-panel-list $T/cdir/blocklists.toml 2>/dev/null && break; sleep 0.5; done
check "panel blocklist reaches the server"  "grep -q 'enabled  = true' $T/cdir/blocklists.toml && ! grep -q e2e-panel-list $T/blocklists.toml"
check "server marks it as from the panel"  "curl -sk -b $CJ $CU/server/$SID/ui/feeds | grep -A1 'e2e-panel-list' | grep -q 'central panel'"
check "panel shows it per server"          "curl -sk -b $CJ $CU/blocklists | grep -q 'e2e-panel-list'"
BID=$(curl -sk -b $CJ $CU/blocklists | grep -o '/blocklists/edit/[0-9a-f]*' | head -1 | cut -d/ -f4)
curl -sk -b $CJ -c $CJ -o /dev/null --data-urlencode "csrf=$(csrf)" -d "id=$BID&node=$SID" $CU/blocklists/toggle
for i in $(seq 1 20); do grep -q 'enabled  = false' $T/cdir/blocklists.toml && break; sleep 0.5; done
check "turned off on one server"           "grep -q 'enabled  = false' $T/cdir/blocklists.toml"
curl -sk -b $CJ -c $CJ -o /dev/null --data-urlencode "csrf=$(csrf)" -d "id=$BID&node=$SID" $CU/blocklists/toggle
for i in $(seq 1 20); do grep -q 'enabled  = true' $T/cdir/blocklists.toml && break; sleep 0.5; done
# a list the panel downloads once and hands to the server
mkdir -p $T/www && printf '5.188.10.0/24\n45.155.205.0/24\n' > $T/www/list.txt
(cd $T/www && exec python3 -m http.server 18999 --bind 127.0.0.1 > $T/www.log 2>&1) & WWW=$!
sleep 1
curl -sk -b $CJ -c $CJ -o /dev/null --data-urlencode "csrf=$(csrf)" -d "op=save&name=e2e-via-panel&url=http://127.0.0.1:18999/list.txt&interval=6h&enabled=on&source=panel&t=all" $CU/blocklists/save
for i in $(seq 1 60); do nft get element inet mdshield blocklist4 { 5.188.10.7 } >/dev/null 2>&1 && break; sleep 1; done
check "panel copy of a list reaches nft"   "nft get element inet mdshield blocklist4 { 5.188.10.7 } >/dev/null 2>&1"
check "the list was downloaded only once"  "[ \$(grep -c 'GET /list.txt' $T/www.log) = 1 ]"
check "server says it is the panel's copy" "curl -sk -b $CJ $CU/server/$SID/ui/feeds | grep -q 'copy from the central panel'"
check "panel shows its own download"       "curl -sk -b $CJ $CU/blocklists | grep -q 'Downloaded by the panel'"
kill $WWW 2>/dev/null
check "look up runs on the server"         "curl -sk -b $CJ '$CU/search?ip=192.0.2.99' | grep -q 'temporary'"
for i in 1 2 3; do echo "Dec  1 10:00:0$i web1 sshd[77]: Failed password for root from 198.18.0.98 port 4000 ssh2" >> $T/secure; done
for i in $(seq 1 20); do curl -sk -b $CJ $CU/bans | grep -q '198.18.0.98' && break; sleep 0.5; done
check "a ban on the server reaches the panel" "curl -sk -b $CJ $CU/bans | grep -q '198.18.0.98'"
VJ=$T/vjar
curl -sk -c $VJ -b $VJ -o /dev/null -d 'user=watcher&password=e2e-password-123' $CU/login
VC=$(curl -sk -b $VJ $CU/ | grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//')
curl -sk -b $VJ -c $VJ -o /dev/null -d "csrf=$VC&ip=192.0.2.97&action=block&duration=1h&target=all" $CU/act
sleep 2
check "viewer cannot block"                "! nft get element inet mdshield tempdeny4 { 192.0.2.97 } >/dev/null 2>&1"
sed -i 's/^read_only = false/read_only = true/' $T/mdshield.toml
$S -c $T/mdshield.toml -r >/dev/null 2>&1
sleep 3
curl -sk -b $CJ -c $CJ -o /dev/null -d "csrf=$(csrf)&ip=192.0.2.96&action=block&duration=1h&target=all" $CU/act
sleep 3
check "read-only server refuses changes"   "! nft get element inet mdshield tempdeny4 { 192.0.2.96 } >/dev/null 2>&1"
check "refusal reported in the panel"      "curl -sk -b $CJ '$CU/activity?only=warnings' | grep -q 'view only'"
printf '\n' | $S central backup --config $T/central.toml --output $T/panel-backup.tar.gz > $T/backup.out 2>&1
check "panel backup written"               "tar tzf $T/panel-backup.tar.gz | grep -q 'data/ca.key'"
check "backup page lists nothing broken"   "curl -sk -b $CJ $CU/backup | grep -q 'Download backup'"
$S -c $T/mdshield.toml leave > $T/leave.out 2>&1
check "leave disables the connection"      "grep -A3 '^\[central\]' $T/mdshield.toml | grep -q 'enabled = false'"
check "leave deletes the certificate"      "[ ! -e $T/cdir/node.key ]"
check "leave keeps the panel's blocklists"  "grep -q 'e2e-panel-list' $T/blocklists.toml && grep -q 'kept after leaving' $T/blocklists.toml && [ ! -e $T/cdir/blocklists.toml ]"
check "config still valid after leave"     "$S -c $T/mdshield.toml check >/dev/null 2>&1"
kill $DPC $CP 2>/dev/null; wait $DPC $CP 2>/dev/null
for f in $T/mdshield.toml; do sed -i '/^\[central\]/,$d' $f; done

echo "=== advanced filters with real traffic"
if command -v ip >/dev/null 2>&1 && ip netns add mdclient 2>/dev/null; then
  ip link add v0 type veth peer name v1
  ip link set v1 netns mdclient
  ip addr add 192.0.2.1/24 dev v0 && ip link set v0 up
  ip netns exec mdclient ip addr add 192.0.2.50/24 dev v1
  ip netns exec mdclient ip addr add 192.0.2.51/24 dev v1
  ip netns exec mdclient ip link set v1 up
  ip netns exec mdclient ip link set lo up
  python3 -c '
import socket, threading
held = []
def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(64)
    while True:
        c, _ = s.accept()
        if port == 8083: held.append(c)   # keep connections open
        else: c.close()
for p in (8080, 8081, 8082, 8083, 8090):
    threading.Thread(target=serve, args=(p,), daemon=True).start()
threading.Event().wait()' &
  SRV=$!
  sleep 0.5
  conn() { ip netns exec mdclient python3 -c "import socket,sys; socket.create_connection(('192.0.2.1', int(sys.argv[1])), timeout=2, source_address=(sys.argv[2], 0)); print('connected')" "$1" "$2" >/dev/null 2>&1; }
  sed -i 's/tcp_in = \["22", "80", "443", "30000:35000"\]/tcp_in = ["22", "80", "443", "30000:35000", "8082"]/' $T/mdshield.toml
  c restart >/dev/null
  check "port 8080 closed by default"            "! conn 8080 192.0.2.50"
  $S -c $T/mdshield.toml allow 'tcp|in|d=8080|s=192.0.2.50' test >/dev/null
  check "allow filter opens 8080 for .50"        "conn 8080 192.0.2.50"
  check "...but not for .51"                     "! conn 8080 192.0.2.51"
  check "...and not port 8081 for .50"           "! conn 8081 192.0.2.50"
  check "8082 open for everyone (tcp_in)"        "conn 8082 192.0.2.51"
  $S -c $T/mdshield.toml deny 'tcp|in|d=8082|s=192.0.2.51' test >/dev/null
  check "deny filter closes 8082 for .51"        "! conn 8082 192.0.2.51"
  check "...while .50 still gets in"             "conn 8082 192.0.2.50"
  $S -c $T/mdshield.toml -dr 'd=8082|s=192.0.2.51' >/dev/null
  check "removing the filter reopens it"         "conn 8082 192.0.2.51"
  check "filter visible in grep"                 "$S -c $T/mdshield.toml grep 192.0.2.50 | grep -q 'tcp|in|d=8080|s=192.0.2.50'"

  echo "=== port knocking (real traffic)"
  sed -i 's/"8082"\]/"8082", "8083"]/' $T/mdshield.toml
  cat >> $T/mdshield.toml <<CFG

[[port_knocking]]
port = 8090
sequence = [7101, 7102, 7103]
timeout = "10s"

[connection_tracking]
limit = 5
interval = "10s"
ports = ["8083"]
ban = "10m"
CFG
  c restart >/dev/null
  check "knock-protected port closed"            "! conn 8090 192.0.2.50"
  nft monitor > $T/nftmon.log 2>&1 & MON=$!
  sleep 0.3
  ip netns exec mdclient $S knock 192.0.2.1 7101 7102 7103 > $T/knock.out 2>&1
  check "open after the right knock sequence"    "conn 8090 192.0.2.50" || {
    echo "    diag: knock client: $(cat $T/knock.out)"
    echo "    diag: daemons: $(pgrep -af 'mdshield.* daemon' | tr '\n' ';')"
    echo "    diag: nft monitor:"; head -c 3000 $T/nftmon.log | cut -c1-160 | sed 's/^/      /'
    echo "    diag: counters:"; nft list chain inet mdshield input | grep -E 'counter packets [1-9]' | sed 's/^/      /'
    echo "    diag: lo/routes in client:"; ip netns exec mdclient ip route | sed 's/^/      /'
    echo "    diag: lists in host:"; nft list tables | sed 's/^/      /'

    echo "    diag: knock rules:"; nft -a list chain inet mdshield input | grep -nE 'knock|8090' | sed 's/^/      /'
    for st in 1 2 3; do echo "    diag: set s$st: $(nft list set inet mdshield knock_tcp8090_s${st}_4 2>&1 | grep -E 'elements|Error' | tr -s ' ')"; done
  }
  kill $MON 2>/dev/null
  check "...only for the knocking address"       "! conn 8090 192.0.2.51"
  kn() { ip netns exec mdclient python3 -c "
import socket, sys, time
for p in sys.argv[2:]:
    s = socket.socket(); s.bind((sys.argv[1], 0)); s.settimeout(0.3)
    try: s.connect(('192.0.2.1', int(p)))
    except OSError: pass
    s.close(); time.sleep(0.1)" "$@"; }
  kn 192.0.2.51 7103 7102 7101
  check "wrong order does not open it"           "! conn 8090 192.0.2.51"
  kn 192.0.2.51 7101 7102 7103
  check "right order from .51 opens it for .51"  "conn 8090 192.0.2.51"

  echo "=== connection limit (real traffic)"
  $S -c $T/mdshield.toml daemon > $T/daemon3.log 2>&1 &
  DP3=$!
  ip netns exec mdclient python3 -c "
import socket, time
socks = []
for i in range(12):
    s = socket.socket(); s.bind(('192.0.2.51', 0)); s.settimeout(2)
    try: s.connect(('192.0.2.1', 8083)); socks.append(s)
    except OSError: pass
time.sleep(25)" &
  HOLD=$!
  for i in $(seq 1 25); do nft get element inet mdshield tempdeny4 { 192.0.2.51 } >/dev/null 2>&1 && break; sleep 1; done
  check "too many connections: address banned"   "nft get element inet mdshield tempdeny4 { 192.0.2.51 } >/dev/null 2>&1"
  check "ban logged with the reason"             "grep -q 'rule=connection-limit.*connections (limit 5)' $T/daemon3.log"
  check "the other client is not banned"         "! nft get element inet mdshield tempdeny4 { 192.0.2.50 } >/dev/null 2>&1"
  kill $HOLD $DP3 2>/dev/null; wait $DP3 2>/dev/null
  kill $SRV 2>/dev/null
  ip netns del mdclient
else
  echo "  (skipped: needs the ip tool and network namespaces)"
fi

echo "=== testing mode + rollback"
c stop
sed -i 's/testing = false/testing = true\ntesting_timeout = "30s"/' $T/mdshield.toml
c start
TOKEN=$(head -1 $T/state/pending)
check "pending token written" "[ -n '$TOKEN' ]"
c status | head -3
c rollback $TOKEN
check "rolled back to no firewall" "! nft list table inet mdshield >/dev/null 2>&1"
c start
c confirm
TOKEN2=$(cat $T/state/pending 2>/dev/null | head -1)
check "confirm cleared pending" "[ -z '$TOKEN2' ]"
check "table still loaded after confirm" "nft list table inet mdshield >/dev/null 2>&1"
echo "=== invalid config is rejected, nothing changes"
cp $T/mdshield.toml $T/good.toml
sed -i 's/"22", "80"/"22", "99999"/' $T/mdshield.toml
c restart
check "bad config rejected, old rules kept" "nft list table inet mdshield >/dev/null 2>&1"
cp $T/good.toml $T/mdshield.toml
c stop
echo
if [ $fail = 0 ]; then
  echo "ALL E2E CHECKS PASSED"
  rm -rf $T
  exit 0
fi
echo "SOME CHECKS FAILED:$FAILED" | tr '|' '\n'
echo "--- daemon log (last 40 lines):"; tail -40 $T/daemon.log 2>/dev/null
exit 1
