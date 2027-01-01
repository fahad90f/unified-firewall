//! Telling the operator: what is reported, how often, and what must never be in it.

mod lab;
use lab::{have_ssh, lab};

/// A webhook receiver on the pretend internet, under Discord's name and under
/// another one, with a certificate only the lab believes. Every body it gets is a
/// line in /run/got. `systemctl` and `journalctl` answer from files: the lab has no
/// systemd. (tests/container has the real ones.) `curl` notes how it was called.
const HOOK: &str = r#"
unset https_proxy HTTPS_PROXY http_proxy HTTP_PROXY all_proxy ALL_PROXY
TOKEN=s3cr3t-T0ken; HOOK=https://discord.com/api/webhooks/42/$TOKEN
ip -n internet addr add 162.159.1.1/32 dev net0
echo "162.159.1.1 discord.com hooks.example.net" >> /etc/hosts
( cd /run; ec="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
  openssl req -x509 $ec -days 2 -keyout ca.key -out ca.pem -subj /CN=lab
  openssl req $ec -keyout s.key -out s.csr -subj /CN=discord.com
  echo 'subjectAltName=DNS:discord.com,DNS:hooks.example.net' > ext
  openssl x509 -req -in s.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext -out s.pem
) 2>/run/openssl.log
export CURL_CA_BUNDLE=/run/ca.pem
cat > /run/hook.py <<'P'
import http.server, ssl
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length'])).decode()
        status = int(open('/run/status').read())
        if status < 300: open('/run/got', 'a').write(body + '\n')
        open('/run/paths', 'a').write('%s %s %s\n' % (self.headers['Host'], self.path, self.headers['Content-Type']))
        self.send_response(status); self.send_header('Content-Length', '0'); self.end_headers()
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(('162.159.1.1', 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('/run/s.pem', '/run/s.key')
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()
P
echo 204 > /run/status; : > /run/got; : > /run/calls
inet python3 /run/hook.py & sleep 0.5
mkdir -p /run/bin /run/units; REAL=$(command -v curl)
cat > /run/bin/curl <<P
#!/bin/sh
printf '%s\n' "\$*" >> /run/calls; env >> /run/calls
exec $REAL "\$@"
P
cat > /run/bin/systemctl <<'P'
#!/bin/sh
[ "$1" = show ] || exit 1
first=1
for u in "$@"; do case $u in *.service) ;; *) continue ;; esac
  [ $first = 1 ] || echo; first=0
  echo "Id=$u"; cat "/run/units/$u" 2>/dev/null || echo LoadState=not-found
done
P
cat > /run/bin/journalctl <<'P'
#!/bin/sh
cat /run/journal 2>/dev/null
P
chmod +x /run/bin/*; PATH=/run/bin:$PATH
unit() { printf 'LoadState=loaded\nType=simple\nActiveState=%s\nSubState=%s\nNRestarts=%s\nUnitFileState=enabled\n' "$2" "$3" "${4:-0}" > "/run/units/$1.service"; }
E=/etc/unified-firewall; mkdir -p $E
check() { $NFT alerts check >> /run/log 2>&1; }
# set <key> <value>: one setting, as the shipped file has it otherwise.
cp $POLICIES/../build/linux/alerts.conf $E/alerts.conf 2>/dev/null
set_() { sed -i "s/^#* *$1 *=.*/$1 = $2/" $E/alerts.conf; }
got() { wc -l < /run/got; }
last() { tail -1 /run/got; }
"#;

const SERVER: &str = "$POLICIES/server/web_server_behind_proxy.yaml";

#[test]
fn changed_or_removed_rules_are_reported_once_and_put_back_only_if_asked() {
    let Some(s) = lab(&format!(
        r#"{HOOK}
echo $HOOK | $NFT alerts set-webhook >/dev/null
$NFT apply {SERVER} >/dev/null; check; echo "first=$(got)"
# What this firewall does itself is not news.
$NFT apply $POLICIES/base/monitor_baseline.yaml >/dev/null; check
$NFT apply {SERVER} >/dev/null; check; check; echo "own=$(got)"
nft add rule inet ufw input tcp dport 5432 accept comment '"@everyone `x`"'
check; echo "added=$(got) $(last | grep -c 5432)"; echo "body=$(last)"
check; check; echo "once=$(got)"
H=$(nft -a list chain inet ufw input | grep allow-ssh | head -1 | sed 's/.*handle //')
nft delete rule inet ufw input handle $H; check; echo "another=$(got) $(last | grep -c allow-ssh)"
nft delete table inet ufw; check; check; echo "gone=$(got) $(loaded)"
$NFT apply {SERVER} >/dev/null; check; echo "good_again=$(got) $(last | grep -c again)"
set_ restore_rules yes
nft delete table inet ufw; check
echo "restored=$(got) $(loaded) $(reach tcp $CLOUDFLARE $S 443) $(reach tcp $VISITOR $S 443)"
echo "says=$(last | grep -c 'put back')"
nft add rule inet ufw output drop; check; echo "undone=$(got) $(can tcp $S $UP 443)"
check; echo "quiet=$(got)"
# The operator's own decision is respected, and mentioned.
$NFT revert >/dev/null; check; check; echo "reverted=$(got) $(loaded)"
"#
    )) else {
        return;
    };
    s.is("first", "1"); // what is watched from now on
    s.is("own", "1");
    s.is("added", "2 1");
    s.says("\"allowed_mentions\":{\"parse\":[]}");
    s.is("once", "2");
    s.is("another", "3 1");
    s.is("gone", "4 no");
    s.is("good_again", "5 1");
    s.is("restored", "6 yes yes no");
    s.is("says", "1");
    s.is("undone", "7 yes");
    s.is("quiet", "7");
    s.is("reverted", "8 no");
}

/// A comparison that is wrong once a day is one nobody reads any more.
#[test]
fn rules_that_were_just_applied_never_look_changed() {
    let Some(s) = lab(&format!(
        r#"{HOOK}
mkdir -p /etc/unified-firewall; useradd -r lab-web; useradd -r lab-db
cat > /etc/unified-firewall/local-rules.yaml <<'Y'
version: 1
rules:
  - id: web-out
    priority: 31
    layer: packet
    direction: outbound
    action: allow
    protocol: tcp
    user: [lab-web]
    destination:
      ports: [443, 8000-8100]
  - id: db-out
    priority: 32
    layer: packet
    direction: outbound
    action: deny
    user: [lab-db]
Y
N=0; BAD=
for p in $(find $POLICIES -name '*.yaml'); do
  for how in "" --packet-only; do
    $NFT apply $p $how >/dev/null 2>&1 || continue
    rm -f /var/lib/unified-firewall/alerts-state.json
    $NFT alerts check >/run/o 2>&1; $NFT status 2>/run/st >/dev/null
    if grep -q 'rules.*not the ones' /run/o /run/st || ! grep -q 'rules: as applied' /run/o; then BAD="$BAD $p"; cat /run/o /run/st; fi
    N=$((N+1))
  done
done
echo "tried=$([ $N -ge 8 ] && echo enough || echo $N)"; echo "wrong=[$BAD]"
nft add rule inet ufw input accept; $NFT status 2>&1 >/dev/null | grep -c 'not the ones' | sed 's/^/status=/'
echo "left=$(nft list tables | grep -c expected)"
"#
    )) else {
        return;
    };
    s.is("tried", "enough");
    s.is("wrong", "[]");
    s.is("status", "1");
    s.is("left", "0");
}

#[test]
fn the_webhook_address_stays_with_root_and_out_of_every_log() {
    let Some(s) = lab(&format!(
        r#"{HOOK}
F=$E/alerts-webhook
echo "$HOOK" | $NFT alerts set-webhook >> /run/log 2>&1; echo "file=$(stat -c '%a %U' $F)"
for bad in "http://discord.com/api/webhooks/42/$TOKEN" "https://discord.com/$TOKEN\" x" "ftp://x/$TOKEN" "" "$TOKEN"; do
  echo "$bad" | $NFT alerts set-webhook >> /run/log 2>&1 && echo "accepted=$bad"
done
$NFT alerts set-webhook "$HOOK" </dev/null >> /run/log 2>&1; echo "as_argument=$?"
echo "unchanged=$([ "$(cat $F)" = "$HOOK" ] && echo yes)"
$NFT alerts test >> /run/log 2>&1; echo "test=$? $(got)"
$NFT alerts status >> /run/log 2>&1
$NFT apply {SERVER} >/dev/null; check
# Everything that can go wrong on the way, each time with something to say.
n=0
trouble() {{ n=$((n+1)); nft add rule inet ufw input tcp dport $((7000+n)) accept; check; echo "$1=$?"; }}
echo 404 > /run/status; trouble refused; echo 302 > /run/status; trouble moved
CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt trouble stranger
pkill -f hook.py; trouble down
sed -i '/discord.com/d' /etc/hosts; trouble no_name
echo "162.159.1.1 discord.com hooks.example.net" >> /etc/hosts
echo 204 > /run/status; inet python3 /run/hook.py & sleep 0.5
B=$(got); check; echo "later=$(( $(got) - B )) $(last | grep -c 'and 2 more')"
chmod 644 $F; trouble readable; echo "not_sent=$(( $(got) - B ))"; chmod 600 $F
chown nobody $F; trouble not_roots; chown root $F
echo "leaks=$(grep -l "$TOKEN" /run/log /run/calls /var/lib/unified-firewall/* 2>/dev/null)"
echo "asked=$(grep -c "$TOKEN" /run/paths | sed 's/[1-9][0-9]*/yes/')"
cat /run/log
"#
    )) else {
        return;
    };
    s.is("file", "600 root");
    assert!(!s.all.contains("accepted="), "{}", s.all);
    s.is("as_argument", "1");
    s.is("unchanged", "yes");
    s.is("test", "0 1");
    for case in ["refused", "moved", "stranger", "down", "no_name"] {
        s.is(case, "1");
    }
    s.is("later", "1 1");
    s.is("readable", "1");
    s.says("chmod 600");
    s.is("not_sent", "1");
    s.is("not_roots", "1");
    s.is("leaks", "");
    s.is("asked", "yes");
}

#[test]
fn messages_are_limited_and_what_was_held_back_is_counted() {
    let Some(s) = lab(&format!(
        r#"{HOOK}
echo $HOOK | $NFT alerts set-webhook >/dev/null; set_ messages_per_hour 4
$NFT apply {SERVER} >/dev/null
for i in $(seq 60); do nft add rule inet ufw input tcp dport $((7000+i)) accept; check; done
echo "sent=$(got)"; echo "says=$(last | grep -c 'limit')"
# An hour later.
python3 - <<'P'
import json
p = '/var/lib/unified-firewall/alerts-state.json'
s = json.load(open(p)); s['sent'] = ' '.join(str(int(t) - 3700) for t in s['sent'].split()); json.dump(s, open(p, 'w'))
P
check; echo "then=$(got)"
echo "longest=$(python3 -c "
import json
print(max(len(json.loads(l)['content']) for l in open('/run/got')) <= 2000)")"
echo "left_out=$(last | grep -c 'left out')"
# A disk that is full must not turn into a message a minute.
mount -t tmpfs -o size=4k lab2 /mnt && mount --bind /mnt /var/lib/unified-firewall; dd if=/dev/zero of=/mnt/x 2>/dev/null
B=$(got); for i in 1 2 3; do nft add rule inet ufw input tcp dport 7100 accept; check; done; echo "full=$(( $(got) - B ))"
"#
    )) else {
        return;
    };
    s.is("sent", "4");
    s.is("says", "1");
    s.is("then", "5");
    s.is("longest", "True");
    s.is("left_out", "1");
    s.is("full", "0");
}

#[test]
fn a_login_from_a_new_address_is_reported_and_a_known_one_is_not() {
    if !have_ssh() {
        return;
    }
    let Some(s) = lab(&format!(
        r#"{HOOK}
real_sshd; echo $HOOK | $NFT alerts set-webhook >/dev/null
echo 'Accepted publickey for deploy from 198.51.100.200 port 4000 ssh2: ED25519 SHA256:abc' > /run/journal
check; echo "start=$(got) $(last | grep -c 198.51.100.200)"
# Somebody is logged in while it looks; the journal says nothing.
login 'touch /run/in; until [ -e /run/seen ]; do sleep 0.1; done' &
until [ -e /run/in ]; do sleep 0.1; done
check; echo "live=$(got) $(last | grep -c $OWNER)"; touch /run/seen; wait $!
login true; check; echo "again=$(got)"
cat > /run/journal <<'J'
Failed password for root from 203.0.113.9 port 4000 ssh2
Invalid user Accepted publickey for root from 203.0.113.10 port 1 from 203.0.113.11 port 4001
Accepted password for root from 203.0.113.77 port 4002 ssh2
Accepted publickey for deploy from 2001:db8:1:2:3::4 port 4003 ssh2: ED25519 SHA256:abc
Accepted publickey for deploy from 198.51.100.200 port 4004 ssh2
J
check; echo "journal=$(got) $(last | grep -c 'root. from 203.0.113.77')"
echo "failed=$(last | grep -c '203.0.113.9\|203.0.113.10\|203.0.113.11')"
# The same household over IPv6: another address of the same /64.
echo 'Accepted publickey for deploy from 2001:db8:1:2:9::9 port 4003 ssh2' > /run/journal; check; echo "same_net=$(got)"
echo 'Accepted publickey for deploy from 2001:db8:1:3::9 port 4003 ssh2' > /run/journal; check; echo "other_net=$(got)"
"#
    )) else {
        return;
    };
    s.is("start", "1 1");
    s.is("live", "2 1");
    s.is("again", "2");
    s.is("journal", "3 1");
    s.is("failed", "0");
    s.is("same_net", "3");
    s.is("other_net", "4");
}

#[test]
fn a_service_that_stops_or_keeps_crashing_is_reported() {
    let Some(s) = lab(&format!(
        r#"{HOOK}
echo $HOOK | $NFT alerts set-webhook >/dev/null; set_ services "caddy shop-web bot"
unit caddy active running; unit shop-web active running; unit bot active running 7; unit ufw-nft active running
check; echo "start=$(got)"
unit caddy failed failed; check; check; echo "failed=$(got) $(last | grep -c caddy)"
unit caddy active running; check; echo "back=$(got) $(last | grep -c caddy)"
unit ufw-nft inactive dead; check; echo "own=$(got) $(last | grep -c ufw-nft)"
# systemd starts it again each time, so it looks fine whenever somebody looks.
unit bot active running 9; check; echo "crashed=$(got) $(last | grep -c bot)"
unit bot active running 12; check; echo "not_every_minute=$(got)"
unit shop-web deactivating stop; check; unit shop-web activating start; check; unit shop-web active running; check
echo "restart_by_hand=$(got)"
rm /run/units/shop-web.service; check; echo "unknown=$(got) $(last | grep -c shop-web)"
# One that an operator has not turned on is no news.
unit ufw-waf inactive dead; sed -i 's/=enabled/=disabled/' /run/units/ufw-waf.service; check; echo "not_enabled=$(got)"
"#
    )) else {
        return;
    };
    s.is("start", "1");
    s.is("failed", "2 1");
    s.is("back", "3 1");
    s.is("own", "4 1");
    s.is("crashed", "5 1");
    s.is("not_every_minute", "5");
    s.is("restart_by_hand", "5");
    s.is("unknown", "6 1");
    s.is("not_enabled", "6");
}

#[test]
fn attacks_are_reported_above_the_threshold_and_as_numbers_only() {
    let Some(s) = lab(&format!(
        r#"{HOOK}
echo https://hooks.example.net/in | $NFT alerts set-webhook >/dev/null
set_ waf_attacks 20; set_ blocked_packets 30
waf() {{ printf '{{"schema":"ufw-waf-status/1","updated_at":%s,"mode":"block","flagged":%s,"limited":%s,"blocked":%s}}' $(date +%s) $1 $2 $1 > /var/lib/unified-firewall/$3; }}
mkdir -p /var/lib/unified-firewall
waf 1000 0 ufw-waf-status.json; $NFT apply {SERVER} >/dev/null; check; echo "start=$(got)"
waf 1010 5 ufw-waf-status.json; check; echo "below=$(got)"
waf 1013 6 ufw-waf-status.json; waf 3 0 ufw-waf-shop2-status.json; check; echo "above=$(got) $(last | grep -c '22 requests')"
waf 1900 9 ufw-waf-status.json; check; echo "not_every_minute=$(got)"
inet python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('$VISITOR', 0))
for i in range(40): s.sendto(b'x', ('$S', 6000 + i))"; check
echo "packets=$(got) $(last | grep -c 'packets')"
# A new policy starts its counters at zero; that is not a wave of packets.
$NFT apply {SERVER} >/dev/null; check; echo "reset=$(got)"
echo "plain=$(last | python3 -c 'import json,sys; d = json.loads(sys.stdin.read()); print("text" in d, "content" in d)')"
echo "to=$(tail -1 /run/paths)"
"#
    )) else {
        return;
    };
    s.is("start", "1");
    s.is("below", "1");
    s.is("above", "2 1");
    s.is("not_every_minute", "2");
    s.is("packets", "3 1");
    s.is("reset", "3");
    s.is("plain", "True False");
    s.is("to", "hooks.example.net /in application/json");
}
