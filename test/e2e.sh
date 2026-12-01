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

ip link set lo up 2>/dev/null || true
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
