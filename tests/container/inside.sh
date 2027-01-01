#!/bin/sh
# One step of install.sh (next to this file), run inside the container.
set -u
cd /src || exit 1
REPORT=/src/report
BAD=0
ok() { echo "  ok    $*"; }
bad() { echo "  WRONG $*"; BAD=1; }
# check <what> <command…>: the command has to succeed.
check() { what=$1; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else bad "$what"; fi; }
check_not() { what=$1; shift; if "$@" >/dev/null 2>&1; then bad "$what"; else ok "$what"; fi; }
is() { if [ "$2" = "$3" ]; then ok "$1: $2"; else bad "$1: \"$2\", not \"$3\""; fi; }
says() { if grep -qF -- "$1" "$REPORT"; then ok "says: $1"; else bad "does not say: $1"; fi; }

ROLES="173.245.48.10 203.0.113.50 198.51.100.7"
CLOUDFLARE=173.245.48.10; VISITOR=8.8.4.4; SERVER=192.0.2.10
# The internet: another namespace at the end of a cable. Gone after a reboot.
network() {
    ip netns add internet
    ip link add eth0 type veth peer name net0 netns internet
    ip addr add $SERVER/32 dev eth0; ip link set eth0 up
    ip route add default dev eth0 src $SERVER
    ip -n internet link set lo up; ip -n internet link set net0 up
    for a in $ROLES $VISITOR; do ip -n internet addr add "$a/32" dev net0; done
    ip -n internet route add $SERVER/32 dev net0
    for p in 80 443 5432; do setsid ./netprobe serve tcp $SERVER $p >/dev/null 2>&1 & done
    systemctl start ssh; sleep 0.5
}
reach() { if ip netns exec internet ./netprobe talk tcp "$1" $SERVER "$2"; then echo yes; else echo no; fi; }
# sshd does not echo, so for it a completed handshake has to do.
ssh_from() {
    ip netns exec internet timeout 3 python3 -c "import socket
s=socket.create_connection(('$SERVER',22),2,('$1',0)); print(s.recv(4).decode())" 2>/dev/null || echo no
}
# Every rule that is not this project's, without counters.
other_rules() {
    nft list tables | grep -v '^table inet ufw\(_.*\)\?$' | while read -r _ f n; do nft -s list table "$f" "$n"; done
}
# Every file that could be left behind, with its content.
files() {
    find / -xdev \( -path /proc -o -path /sys -o -path /run -o -path /src -o -path /tmp \
        -o -path /var/log/journal -o -path /var/lib/dpkg -o -path /var/lib/apt -o -path /var/cache \) -prune \
        -o \( -type f -o -type l \) -print | sort |
        grep -v '^/var/log/\(fail2ban\|dpkg\|ufw\|alternatives\|btmp\|wtmp\|lastlog\|apt/\)' |
        grep -v '^/var/lib/\(fail2ban\|systemd\|dbus\|private\)/\|/__pycache__/\|^/etc/ssh/ssh_host'
}
units() { systemctl list-unit-files --no-legend | awk '{print $1, $2}' | sort; }
ours_running() { ls -l /proc/[0-9]*/exe 2>/dev/null | grep -c 'bin/ufw-\(daemon\|nft\|waf\)'; }

install_it() { ./install.sh </dev/null >"$REPORT" 2>&1; }
up_and_running() {
    for s in firewall-policy ufw-daemon ufw-nft; do is "$s" "$(systemctl is-active $s)" active; done
    is "programs running" "$(ours_running)" 2
    is "failed units" "$(systemctl --failed --no-legend)" ""
    check "rules are loaded" nft list table inet ufw
    check "the console answers" curl -fsS 127.0.0.1:8787/api/whoami
    is "other firewalls' rules" "$(other_rules | cksum)" "$(cat /src/other_rules)"
}

step_install() {
    printf '#!/bin/sh\nexit 0\n' > /usr/bin/cargo; chmod +x /usr/bin/cargo   # built already
    printf 'y\n' | ufw enable >/dev/null
    for p in 22 80 443; do ufw allow $p/tcp >/dev/null; done
    fail2ban-client set sshd banip 198.51.100.66 >/dev/null
    network
    other_rules | cksum > /src/other_rules
    files > /src/files_before; units > /src/units_before

    # Somebody at a terminal who reads the list and says no.
    script -qec ./install.sh /dev/null <<'NO' >"$REPORT" 2>&1
n
NO
    says "Start it now, and at every boot?"
    says "Not started."
    is "after no, running" "$(ours_running)" 0
    is "after no, rules" "$(nft list tables | grep 'inet ufw')" ""
    is "after no, services" "$(units | diff /src/units_before -)" ""

    install_it; is "install.sh ends with" "$?" 0
    check_not "no shell error in its output" grep -n 'not found$\|syntax error\|Permission denied' "$REPORT"
    says "nothing is running yet"
    says "ufw        on. Its rules are counted above."
    says "fail2ban   on."
    says "cannot open a port that another firewall drops"
    at() { grep -nF -- "$1" "$REPORT" | head -1 | cut -d: -f1; }
    check "the port list comes before the first service" [ "$(at 5432/tcp)" -lt "$(at 'installing systemd services')" ]
    is "row for 443" "$(grep ' 443/tcp' "$REPORT" | awk '{print $3, $4}')" "anyone anyone"
    is "row for 5432" "$(grep ' 5432/tcp' "$REPORT" | tr -s ' ' | cut -d' ' -f4-)" "nobody (ufw) nobody (ufw)"
    is "443 from outside" "$(reach $VISITOR 443)" yes
    is "5432 from outside" "$(reach $VISITOR 5432)" no
    is "ssh from outside" "$(ssh_from $VISITOR)" SSH-

    up_and_running
    is "the token is for" "$(stat -c '%a %U' /etc/unified-firewall/console-token)" "600 root"
    is "the WAF is" "$(systemctl is-enabled ufw-waf)" disabled
    check_not "no kernel module" ls /usr/src/unified-firewall-*
}

step_after_reboot() {
    network
    up_and_running
    # Now the policy for such a server, as its owner would do it.
    # ... who is logged in from $VISITOR, which puts the policy on trial.
    SSH_CONNECTION="$VISITOR 50000 $SERVER 22" \
        firewall apply web_server_behind_proxy >"$REPORT" 2>&1; is "apply" "$?" 0
    case "$(grep ' 443/tcp' "$REPORT")" in *anyone*only*networks*) ok "row for 443" ;; *) bad "row for 443" ;; esac
    is "443 from the proxy" "$(reach $CLOUDFLARE 443)" yes
    is "443 from a visitor" "$(reach $VISITOR 443)" no
    is "5432 from the proxy" "$(reach $CLOUDFLARE 5432)" no
    is "ssh" "$(ssh_from $VISITOR)" SSH-
    firewall confirm >>"$REPORT" 2>&1; is "confirm" "$?" 0
}

step_policy_after_reboot() {
    network
    up_and_running
    is "443 from the proxy" "$(reach $CLOUDFLARE 443)" yes
    is "443 from a visitor" "$(reach $VISITOR 443)" no
}

# The daily update of Cloudflare's list, as systemd runs it, against a pretend API.
step_cloudflare() {
    network
    is "its timer is" "$(systemctl is-enabled ufw-cloudflare.timer)" disabled
    api=104.16.132.229 new=185.193.0.9
    for a in $api $new; do ip -n internet addr add $a/32 dev net0; done
    cp /etc/hosts /src/hosts; echo "$api api.cloudflare.com" >> /etc/hosts
    ( cd /src; ec="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
      openssl req -x509 $ec -days 2 -keyout ca.key -out ca.pem -subj /CN=test
      openssl req $ec -keyout api.key -out api.csr -subj /CN=api.cloudflare.com
      echo 'subjectAltName=DNS:api.cloudflare.com' > api.ext
      openssl x509 -req -in api.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
          -extfile api.ext -out api.pem ) 2>/dev/null
    systemctl set-environment CURL_CA_BUNDLE=/src/ca.pem
    mkdir -p /src/client/v4
    # answer <range…>: what the API says from now on.
    answer() {
        v4= v6=
        for r in "$@"; do case $r in *:*) v6="$v6,\"$r\"" ;; *) v4="$v4,\"$r\"" ;; esac; done
        printf 'HTTP/1.0 200 OK\r\n\r\n{"result":{"ipv4_cidrs":[%s],"ipv6_cidrs":[%s]},"success":true}' \
            "${v4#,}" "${v6#,}" > /src/client/v4/ips
    }
    ( cd /src && exec setsid ip netns exec internet openssl s_server -quiet -HTTP -accept $api:443 \
          -cert api.pem -key api.key </dev/null >/dev/null 2>&1 ) &
    sleep 1
    list=$(grep -v '^#' /src/shared/src/cloudflare-ips.conf)
    is "443 from the new range, before" "$(reach $new 443)" no
    answer $list 185.193.0.0/20
    systemctl start ufw-cloudflare; is "the update ends with" "$?" 0
    is "443 from the new range" "$(reach $new 443)" yes
    is "443 from the proxy" "$(reach $CLOUDFLARE 443)" yes
    is "443 from a visitor" "$(reach $VISITOR 443)" no
    answer 0.0.0.0/0 ::/0
    systemctl start ufw-cloudflare 2>/dev/null; is "a list of everybody ends with" "$?" 1
    is "443 from a visitor, still" "$(reach $VISITOR 443)" no
    is "443 from the new range, still" "$(reach $new 443)" yes
    check "the log says why" sh -c 'journalctl -u ufw-cloudflare | grep -q "0.0.0.0/0 is too wide"'
    journalctl -u ufw-cloudflare --no-pager -o cat >"$REPORT"
    systemctl reset-failed ufw-cloudflare; systemctl unset-environment CURL_CA_BUNDLE
    cat /src/hosts > /etc/hosts
}

step_after_update() {
    network
    up_and_running
    ip -n internet addr add 185.193.0.9/32 dev net0
    is "443 from the new range" "$(reach 185.193.0.9 443)" yes
    is "443 from a visitor" "$(reach $VISITOR 443)" no
}

step_reinstall() {
    policy=/etc/unified-firewall/policies/server/web_server_behind_proxy.yaml
    echo "# my change" >> $policy
    echo "# mine" >> /etc/unified-firewall/daemon.toml
    check "the file for your own rules is there" grep -q '^version: 1' /etc/unified-firewall/local-rules.yaml
    printf 'port_groups:\n  ssh: [2222]\n' >> /etc/unified-firewall/local-rules.yaml
    token=$(cat /etc/unified-firewall/console-token)
    install_it; is "install.sh again ends with" "$?" 0
    up_and_running
    is "443 from a visitor, still" "$(reach $VISITOR 443)" no
    check "daemon settings are kept" grep -q '^# mine' /etc/unified-firewall/daemon.toml
    check "the edited policy stays" grep -q '^# my change' $policy
    check "the new version is next to it" cmp /src/policies/server/web_server_behind_proxy.yaml $policy.new
    says "web_server_behind_proxy.yaml.new"
    is "other copies made" "$(find /etc/unified-firewall -name '*.new' -o -name '*.old' | wc -l)" 1
    check "rules of this server are kept" grep -q '^  ssh: \[2222\]' /etc/unified-firewall/local-rules.yaml
    check "the token is the same" [ "$token" = "$(cat /etc/unified-firewall/console-token)" ]
}

left_behind() {
    is "rules left" "$(nft list tables | grep 'inet ufw')" ""
    is "other firewalls' rules" "$(other_rules | cksum)" "$(cat /src/other_rules)"
    is "units changed" "$(units | diff /src/units_before - )" ""
    is "programs still running" "$(ours_running)" 0
    is "failed units" "$(systemctl --failed --no-legend)" ""
    is "/run" "$(ls -d /run/unified-firewall 2>/dev/null)" ""
    is "443 from a visitor" "$(reach $VISITOR 443)" yes
    is "ssh" "$(ssh_from $VISITOR)" SSH-
}

step_uninstall() {
    ./install.sh --uninstall >"$REPORT" 2>&1; is "--uninstall ends with" "$?" 0
    left_behind
    files | diff /src/files_before - | grep '^[<>]' > /src/changed
    unnamed=$(while read -r sign f; do
        for d in $(sed -n 's/^left, because they hold your settings[^:]*://p' "$REPORT"); do
            case "$f" in "$d"/*) continue 2 ;; esac
        done
        echo "$sign $f"
    done < /src/changed)
    is "files left or changed without being named" "$unnamed" ""
    eval "$(sed -n 's/^  to delete them, too: *sudo//p' "$REPORT")"
    is "after the command it gives for the rest" "$(files | diff /src/files_before -)" ""
}

step_deb() {
    dpkg -i unified-firewall.deb >"$REPORT" 2>&1; is "dpkg -i ends with" "$?" 0
    for s in firewall-policy ufw-daemon ufw-nft; do is "$s" "$(systemctl is-active $s)" active; done
    # The package requires a key. Without one it must not claim to protect.
    says "no rules are loaded"
    is "rules without a key" "$(nft list tables | grep 'inet ufw')" ""
    check_not "no kernel module was built" ls -d /var/lib/dkms/unified-firewall
    is "the WAF is" "$(systemctl is-enabled ufw-waf)" disabled
    is "the timer for Cloudflare's list is" "$(systemctl is-enabled ufw-cloudflare.timer)" disabled
    is "the token is for" "$(stat -c '%a %U' /etc/unified-firewall/console-token)" "600 root"
    dpkg --purge unified-firewall >"$REPORT" 2>&1; is "dpkg --purge ends with" "$?" 0
    left_behind
    is "files left" "$(files | diff /src/files_before -)" ""
}

echo "== $1"
"step_$1"
[ $BAD = 0 ] || { echo "--- what was printed last"; cat "$REPORT"; exit 1; }
