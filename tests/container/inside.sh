#!/bin/sh
# One step of install.sh (next to this file), run inside the container.
set -u
umask 022 # as in a login; `docker exec` can have 0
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

# The alerts, with the real systemd, journal and sshd, and a pretend webhook.
step_alerts() {
    network
    is "the timer is" "$(systemctl is-enabled ufw-alerts.timer)" disabled
    hook=162.159.1.1 secret=s3cr3t-T0ken
    ip -n internet addr add $hook/32 dev net0
    cp /etc/hosts /src/hosts; echo "$hook discord.com" >> /etc/hosts
    ( cd /src; ec="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
      openssl req -x509 $ec -days 2 -keyout ca.key -out ca.pem -subj /CN=test
      openssl req $ec -keyout h.key -out h.csr -subj /CN=discord.com
      echo 'subjectAltName=DNS:discord.com' > h.ext
      openssl x509 -req -in h.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile h.ext -out h.pem
    ) 2>/dev/null
    systemctl set-environment CURL_CA_BUNDLE=/src/ca.pem
    cat > /src/hook.py <<'P'
import http.server, ssl, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length'])).decode()
        open('/src/got', 'a').write(body + '\n')
        self.send_response(204); self.end_headers()
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer((sys.argv[1], 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('/src/h.pem', '/src/h.key')
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()
P
    : > /src/got
    setsid ip netns exec internet python3 /src/hook.py $hook >/dev/null 2>&1 &
    printf '[Service]\nExecStart=/bin/sleep infinity\n' > /etc/systemd/system/demo.service
    systemctl daemon-reload; systemctl start demo
    sed -i 's/^# services = .*/services = demo/' /etc/unified-firewall/alerts.conf
    echo "https://discord.com/api/webhooks/1/$secret" | firewall alerts set-webhook >"$REPORT" 2>&1
    is "set-webhook ends with" "$?" 0
    systemctl enable --now ufw-alerts.timer 2>/dev/null
    for _ in $(seq 30); do [ -s /src/got ] && break; sleep 1; done
    n() { wc -l < /src/got; }
    look() { timeout 20 systemctl start ufw-alerts || bad "a look ends with $?"; }
    is "messages after the timer's first run" "$(n)" 1
    check "it watches the named service" grep -q 'Services: .*demo' /src/got
    look; look; is "messages when nothing happens" "$(n)" 1

    # A login, and a line that only claims to be one.
    ls -A /root > /src/root_before
    mkdir -p -m 700 /root/.ssh; ssh-keygen -q -t ed25519 -N '' -f /src/me
    cp /src/me.pub /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
    setpriv --reuid=65534 --clear-groups logger -t sshd 'Accepted publickey for root from 203.0.113.99 port 1 ssh2'
    ip netns exec internet timeout 20 ssh -n -i /src/me -b $VISITOR -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@$SERVER true
    is "a real login ends with" "$?" 0
    look; is "messages after a login" "$(n)" 2
    check "it names the address" grep -q "root.* from $VISITOR" /src/got
    check_not "a line from anybody is not believed" grep -q 203.0.113.99 /src/got

    # Somebody stays logged in. systemd then holds a pipe open next to the file of
    # the login, and a look that reads it does not end before they leave.
    ip -n internet addr add 8.8.8.9/32 dev net0
    setsid ip netns exec internet ssh -n -i /src/me -b 8.8.8.9 -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@$SERVER 'sleep 120' >/dev/null 2>&1 &
    for _ in $(seq 20); do grep -qs '^REMOTE_HOST=8.8.8.9' /run/systemd/sessions/* -D skip && break; sleep 0.5; done
    check "somebody is logged in, and systemd has a pipe for it" sh -c 'find /run/systemd/sessions -type p | grep -q .'
    look; is "messages while somebody is logged in" "$(n)" 3
    check "it names their address" sh -c 'tail -1 /src/got | grep -q "root.* from 8.8.8.9"'
    look; is "messages while they stay" "$(n)" 3
    curl -s -m 10 -X POST -H "Authorization: Bearer $(cat /etc/unified-firewall/console-token)" \
        '127.0.0.1:8787/api/contain?ip=8.8.8.9' >"$REPORT"
    says "someone is logged in over SSH from it"
    pkill -f 'sleep 120'

    systemctl kill -s KILL demo; nft delete table inet ufw; sleep 1
    look; is "messages after a service died and the rules went" "$(n)" 4
    check "it names the service" sh -c 'tail -1 /src/got | grep -q "demo. has failed"'
    check "and the rules" sh -c 'tail -1 /src/got | grep -q "rules have been removed"'
    check_not "nothing was put back" nft list table inet ufw
    systemctl restart firewall-policy; systemctl reset-failed demo; systemctl start demo
    look; is "messages when all is well again" "$(n)" 5
    sed -i 's/^restore_rules = .*/restore_rules = yes/' /etc/unified-firewall/alerts.conf
    nft delete table inet ufw; look
    check "asked to, it puts the rules back" nft list table inet ufw
    is "443 from a visitor" "$(reach $VISITOR 443)" no

    check_not "the address is in no log" sh -c "journalctl --no-pager | grep -q $secret"
    is "lines in the log that only say it ran" "$(journalctl -u ufw-alerts --no-pager | grep -c 'Starting\|Finished\|Deactivated')" 0
    journalctl -u ufw-alerts --no-pager -o cat >"$REPORT"
    systemctl disable --now ufw-alerts.timer 2>/dev/null
    systemctl stop demo; rm /etc/systemd/system/demo.service; systemctl daemon-reload
    systemctl unset-environment CURL_CA_BUNDLE; cat /src/hosts > /etc/hosts
    # What the login has left behind.
    rm /root/.ssh/authorized_keys
    for f in $(ls -A /root | grep -vxF -f /src/root_before); do rm -r "/root/$f"; done
    cp /src/build/linux/alerts.conf /etc/unified-firewall/alerts.conf
    rm /etc/unified-firewall/alerts-webhook
}

# `firewall audit` with the real sshd, systemd and apt; the updates come from a
# folder that says it is Ubuntu's.
step_audit() {
    ls -A /root > /src/root_before; cp /etc/passwd /etc/group /etc/shadow /etc/gshadow /src/
    useradd -m -s /bin/bash -G sudo deploy; echo 'deploy:guess-me' | chpasswd
    useradd -r site
    printf '[Service]\nUser=site\nExecStart=/src/netprobe serve tcp 0.0.0.0 3000\n' > /etc/systemd/system/my-site.service
    systemctl daemon-reload; systemctl start my-site
    echo 'PermitRootLogin yes' > /etc/ssh/sshd_config.d/60-mine.conf; systemctl restart ssh
    mkdir -p /src/repo /src/p/DEBIAN; ( cd /src
      for v in 1 2; do printf 'Package: demo-lib\nVersion: %s\nArchitecture: all\nMaintainer: t\nDescription: t\n' $v > p/DEBIAN/control
        dpkg-deb -b p repo/demo_$v.deb; done; dpkg -i repo/demo_1.deb
      cd repo; { cat ../p/DEBIAN/control; echo "Filename: ./demo_2.deb"; echo "Size: $(stat -c %s demo_2.deb)"
        echo "SHA256: $(sha256sum demo_2.deb | cut -d' ' -f1)"; } > Packages
      { printf 'Origin: Ubuntu\nLabel: Ubuntu\nSuite: noble-security\nVersion: 24.04\nCodename: noble\nDate: %s\nSHA256:\n' "$(date -Ru)"
        echo " $(sha256sum Packages | cut -d' ' -f1) $(stat -c %s Packages) Packages"; } > Release ) >/dev/null 2>&1
    mkdir /src/apt; mv /etc/apt/sources.list.d/* /src/apt/
    audit() { firewall audit "$@" >"$REPORT" 2>&1; }
    fix() { grep -F -A9 -- "$1" "$REPORT" | grep -m1 '^ *\$ ' | sed 's/^ *\$ //; s/sudo //g'; }
    audit; is "it ends with" "$?" 2
    says "because the list of updates has never been fetched"
    echo 'deb [trusted=yes] file:/src/repo ./' > /etc/apt/sources.list.d/test.list
    sh -c "$(fix 'never been fetched')" >/dev/null 2>&1

    touch /src/stamp; sleep 1
    audit; is "it ends with" "$?" 2
    is "files it has written" "$(find / -xdev \( -path /proc -o -path /sys -o -path /run -o -path /var/log \
        -o -path /src/report -o -name ufw-daemon-status.json \) -prune -o -type f -newer /src/stamp -print)" ""
    says 'SSH lets people log in with a password'
    says '`netprobe` listens for connections from everywhere (port 3000/tcp), and only the firewall keeps strangers out.'
    says 'sudo systemctl cat my-site'
    says '1 security update is waiting: demo-lib.'
    says 'Docker: it does not run here'
    says 'ssh-copy-id deploy@THIS-SERVER'
    check_not "no command yet that would lock out" grep -q 'PasswordAuthentication no\|PermitRootLogin no' "$REPORT"
    install -d -m 700 -o deploy /home/deploy/.ssh; ssh-keygen -q -t ed25519 -N '' -f /src/dk
    install -m 600 -o deploy /src/dk.pub /home/deploy/.ssh/authorized_keys
    audit
    sh -c "$(fix 'log in with a password')"; is "the command against passwords ends with" "$?" 0
    sh -c "$(fix 'root can log in')"; is "the command against root ends with" "$?" 0
    sh -c "$(fix 'security update is waiting' | sed 's/dist-upgrade/-y dist-upgrade/')" >/dev/null 2>&1
    is "the command for updates ends with" "$?" 0
    audit
    check_not "none of the three is left" grep -q 'log in\|security update is' "$REPORT"
    try() { ssh -n -i /src/dk -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$@" 127.0.0.1 true 2>&1 | tail -1; }
    is "a login with the key" "$(try -o LogLevel=ERROR -l deploy)" ""
    case "$(try -l root)" in *'Permission denied (publickey)'*) ok "only a key is asked for" ;; *) bad "only a key is asked for: $(try -l root)" ;; esac

    systemctl stop my-site; rm /etc/systemd/system/my-site.service /etc/ssh/sshd_config.d/60-mine.conf /etc/ssh/sshd_config.d/000-*
    systemctl daemon-reload; systemctl restart ssh; dpkg -P demo-lib >/dev/null 2>&1
    rm /etc/apt/sources.list.d/test.list; mv /src/apt/* /etc/apt/sources.list.d/
    # A login starts a systemd of the user's own, which stays for some seconds.
    systemctl stop "user@$(id -u deploy).service"
    userdel -r deploy 2>/dev/null; userdel site
    for f in passwd group shadow gshadow; do cat /src/$f > /etc/$f; done
    for f in $(ls -A /root | grep -vxF -f /src/root_before); do rm -r "/root/$f"; done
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

# --- from an earlier version -------------------------------------------------------

ETC=/etc/unified-firewall
# What its owner has done with it: put the policy for such a server in force, with a
# rule of their own, and changed every file with settings.
owner_was_here() {
    policy=$ETC/policies/server/web_server_behind_proxy.yaml
    python3 - $policy <<'P'
import sys
p = sys.argv[1]; s = open(p).read()
mine = """  - id: git-over-ssh
    description: my own rule, in the file where there was no other place for it
    priority: 7
    layer: packet
    direction: outbound
    action: allow
    protocol: tcp
    destination:
      addresses: [140.82.112.0/20]
      ports: [22]
  - id: my-monitoring
    priority: 8
    layer: packet
    direction: inbound
    action: allow
    protocol: tcp
    source:
      addresses: [203.0.113.50]
    destination:
      ports: [5432]
"""
assert s.count("\nrules:\n") == 1
open(p, "w").write(s.replace("\nrules:\n", "\nrules:\n" + mine))
P
    echo '203.0.113.50   # my monitoring' >> $ETC/never-block.conf
    sed -i 's/^mode *=.*/mode = "block"/; s/^listen *=.*/listen = "127.0.0.1:9443"/' $ETC/waf.toml
    echo '# mine' >> $ETC/daemon.toml
    systemctl enable --now ufw-waf 2>/dev/null; systemctl restart ufw-waf ufw-daemon
    SSH_CONNECTION="$VISITOR 50000 $SERVER 22" firewall apply web_server_behind_proxy >"$REPORT" 2>&1
    is "apply" "$?" 0
    firewall confirm >/dev/null 2>&1
    ( cd $ETC; sha256sum never-block.conf waf.toml daemon.toml console-token policies/server/web_server_behind_proxy.yaml ) > /src/settings
    nft -s -t list table inet ufw > /src/rules_before
}
# A login that is open while all this happens.
hold_ssh() {
    rm -f /src/held; ip netns exec internet timeout 120 python3 - "$VISITOR" "$SERVER" >/src/held 2>&1 <<'P' &
import socket, sys, time, os
s = socket.create_connection((sys.argv[2], 22), 5, (sys.argv[1], 0)); s.recv(100)
open('/src/holding', 'w')
while not os.path.exists('/src/upgraded'): time.sleep(0.2)
# sshd answers our greeting with a list of its algorithms: this connection still works.
s.sendall(b'SSH-2.0-test\r\n'); print('alive' if len(s.recv(1000)) > 100 else 'dead', flush=True)
P
    for _ in $(seq 50); do [ -e /src/holding ] && break; sleep 0.1; done
}
as_before() {
    is "443 from the proxy" "$(reach $CLOUDFLARE 443)" yes
    is "443 from a visitor" "$(reach $VISITOR 443)" no
    is "5432 from a visitor" "$(reach $VISITOR 5432)" no
    is "5432 from the monitoring, by the owner's rule" "$(reach 203.0.113.50 5432)" yes
    is "ssh" "$(ssh_from $VISITOR)" SSH-
    check "the rules are those of before" sh -c 'nft -s -t list table inet ufw | diff /src/rules_before - >&2'
    check "the owner's settings" sh -c "cd $ETC && sha256sum -c /src/settings"
    for s in firewall-policy ufw-daemon ufw-nft ufw-waf; do is "$s" "$(systemctl is-active $s)" active; done
    is "failed units" "$(systemctl --failed --no-legend)" ""
    check "the WAF listens where its owner wants" sh -c 'ss -tln | grep -q 127.0.0.1:9443'
}
step_before_upgrade_source() {
    printf '#!/bin/sh\nexit 0\n' > /usr/bin/cargo; chmod +x /usr/bin/cargo   # built already
    files > /src/files_before; units > /src/units_before
    network; other_rules | cksum > /src/other_rules
    ( cd /old && ./install.sh </dev/null ) >"$REPORT" 2>&1; is "the earlier install.sh ends with" "$?" 0
    owner_was_here
    as_before
}
step_before_upgrade_deb() {
    dpkg -i /old/unified-firewall.deb >"$REPORT" 2>&1; is "dpkg -i of the earlier one ends with" "$?" 0
    rm $ETC/license.conf   # its owner runs it without a key
    owner_was_here
    as_before
}
upgraded() {
    touch /src/upgraded; for _ in $(seq 50); do [ -s /src/held ] && break; sleep 0.1; done
    is "the login that was open all the time is" "$(cat /src/held)" alive
    rm /src/upgraded /src/holding
    is "version" "$(ufw-nft --version)" "ufw-nft $(sh /src/build/linux/version.sh)"
    as_before
    is "new and off" "$(systemctl is-enabled ufw-alerts.timer ufw-cloudflare.timer | xargs)" "disabled disabled"
}
step_upgrade_source() {
    hold_ssh
    install_it; is "install.sh ends with" "$?" 0
    upgraded
}
step_upgrade_deb() {
    hold_ssh
    dpkg --force-confdef --force-confold -i unified-firewall.deb >"$REPORT" 2>&1; is "dpkg -i ends with" "$?" 0
    check_not "the key is not asked for again" ls $ETC/license.conf
    upgraded
}
step_after_upgrade() {
    network
    as_before
    # And the next time the owner applies it, with what is new.
    firewall apply web_server_behind_proxy --confirm-within 60 >"$REPORT" 2>&1; is "apply" "$?" 0
    firewall confirm >>"$REPORT" 2>&1
    is "443 from the proxy" "$(reach $CLOUDFLARE 443)" yes
    is "443 from a visitor" "$(reach $VISITOR 443)" no
    is "5432 from the monitoring" "$(reach 203.0.113.50 5432)" yes
    is "ssh" "$(ssh_from $VISITOR)" SSH-
}
# The network stays for the next one.
step_clean() {
    if dpkg -s unified-firewall >/dev/null 2>&1; then dpkg --purge unified-firewall >"$REPORT" 2>&1
    else ./install.sh --uninstall >"$REPORT" 2>&1; fi
    rm -rf $ETC /var/lib/unified-firewall /var/log/unified-firewall
    left_behind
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
    is "the timer for alerts is" "$(systemctl is-enabled ufw-alerts.timer)" disabled
    is "the token is for" "$(stat -c '%a %U' /etc/unified-firewall/console-token)" "600 root"
    dpkg --purge unified-firewall >"$REPORT" 2>&1; is "dpkg --purge ends with" "$?" 0
    left_behind
    is "files left" "$(files | diff /src/files_before -)" ""
}

echo "== $1"
"step_$1"
[ $BAD = 0 ] || { echo "--- what was printed last"; cat "$REPORT"; exit 1; }
