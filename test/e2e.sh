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
[ban]
perm_after = 2
perm_window = "1h"
[paths]
rules_dir = "$T/rules.d"
allow_list = "$T/allow.list"
deny_list = "$T/deny.list"
ignore_list = "$T/ignore.list"
state_dir = "$T/state"
blocklists = "$T/blocklists.toml"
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
RULE
touch $T/secure
c() { echo "\$ mdshield $*"; $S -c $T/mdshield.toml "$@"; echo "  [exit $?]"; }
fail=0; check() { if eval "$2"; then echo "  PASS: $1"; else echo "  FAIL: $1"; fail=1; fi; }

ip link set lo up 2>/dev/null || python3 -c '
import socket, fcntl, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
flags = struct.unpack("16sh", fcntl.ioctl(s, 0x8913, struct.pack("16sh", b"lo", 0)))[1]
fcntl.ioctl(s, 0x8914, struct.pack("16sh", b"lo", flags | 1))'
echo "=== basics"
c check
c start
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
echo "=== log rotation"
mv $T/secure $T/secure.1; touch $T/secure; sleep 1.5
for i in 1 2 3; do echo "web1 sshd[77]: Failed password for root from 198.18.0.44 port 4000 ssh2" >> $T/secure; done
sleep 2.5
check "ban after rotation" "nft get element inet mdshield tempdeny4 { 198.18.0.44 } >/dev/null 2>&1"
kill $DP; wait $DP 2>/dev/null
echo "--- daemon log:"; sed 's/^/  /' $T/daemon.log

echo "=== docker / podman forwarding rules"
check "no forward chain without docker" "! nft list chain inet mdshield forward >/dev/null 2>&1"
cat >> $T/mdshield.toml <<CFG
[docker]
mode = "on"
restrict_published = true
published_tcp = ["8080", "9000-9010"]
CFG
c restart
check "forward chain loaded" "nft list chain inet mdshield forward >/dev/null 2>&1"
check "deny lists apply to containers" "nft list chain inet mdshield forward | grep -q 'ip saddr @deny4'"
check "published ports allowed" "nft list chain inet mdshield forward | grep -q 'ct original proto-dst { 8080, 9000-9010 }'"
check "other published ports dropped" "nft list chain inet mdshield forward | grep -q 'ct status dnat counter packets 0 bytes 0 drop'"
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
echo; [ $fail = 0 ] && echo "ALL E2E CHECKS PASSED" || echo "SOME CHECKS FAILED"
rm -rf $T
