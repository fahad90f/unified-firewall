//! Who can change the firewall through the web console, and whom nobody can block.
//!
//! The console runs as root and listens on loopback, where every program on the
//! server can reach it, and so can any web page open in a browser on it. These
//! tests are those programs and pages, against the real binary.

mod lab;
use lab::{have_ssh, lab};

/// `req METHOD PATH [Header:Value ...]` as an unprivileged user (or `AS=0`), from
/// the server itself (or `FROM=<address>` on the internet). Prints the status.
const CONSOLE: &str = r#"
mkdir -p /etc/unified-firewall /var/lib/unified-firewall
(umask 077; echo 0123456789abcdef0123456789abcdef0123456789abcdef > /etc/unified-firewall/console-token)
TOKEN="Authorization:Bearer $(cat /etc/unified-firewall/console-token)"
cat > /run/req.py <<'P'
import http.client,os,sys
src=os.environ.get("FROM"); at=os.environ.get("AT","127.0.0.1")
c=http.client.HTTPConnection(at,8787,timeout=20,source_address=(src,0) if src else None)
c.putrequest(sys.argv[1],sys.argv[2],skip_host=True)
h=dict(a.split(":",1) for a in sys.argv[3:]); h.setdefault("Host",at+":8787")
for k,v in h.items(): c.putheader(k,v)
c.endheaders(); r=c.getresponse(); body=r.read(100000).decode("latin1")
open("/run/body%d"%os.getuid(),"w").write(body) if os.getuid()==0 else None
print("%d%s"%(r.status, " ok" if '"ok":true' in body else ""))
P
req() { if [ -n "${FROM:-}" ]; then inet python3 /run/req.py "$@"; else
  setpriv --reuid "${AS:-65534}" --regid "${AS:-65534}" --clear-groups python3 /run/req.py "$@"; fi; }
console() { $NFT dashboard "${1:-127.0.0.1}:8787" > /run/console.log 2>&1 & sleep 0.6; }
blocked() { nft list set inet ufw_contain contained 2>/dev/null | grep -qF "$1" && echo yes || echo no; }
"#;

#[test]
fn an_unprivileged_program_can_look_but_not_touch() {
    let Some(s) = lab(&format!(
        r#"{CONSOLE}
console
echo "look=$(req GET /api/state)"
echo "block=$(req POST "/api/contain?ip=203.0.113.9&ttl=0")"
echo "release=$(req POST "/api/release?ip=203.0.113.9")"
echo "engine=$(req POST "/api/autoresponse?enabled=1")"
echo "playbook=$(req POST "/api/autoresponse/rule?id=port-scan&enabled=1")"
echo "traps=$(req POST "/api/honeypot/contain?enabled=1")"
echo "capture=$(req GET "/api/pcap?ip=203.0.113.9&n=1")"
echo "scan=$(req GET "/api/network?scan=1")"
echo "guess=$(req POST "/api/contain?ip=203.0.113.9" "Authorization:Bearer 0123")"
echo "none_blocked=$(blocked 203.0.113.9)"
echo "read_token=$(setpriv --reuid 65534 --regid 65534 --clear-groups cat /etc/unified-firewall/console-token 2>/dev/null | wc -c)"
echo "root_without_token=$(AS=0 req POST "/api/contain?ip=203.0.113.9")"
echo "with_token=$(req POST "/api/contain?ip=203.0.113.9" "$TOKEN")"
echo "now_blocked=$(blocked 203.0.113.9)"
chmod 644 /etc/unified-firewall/console-token
echo "leaked_token=$(req POST "/api/release?ip=203.0.113.9" "$TOKEN")"
"#
    )) else {
        return;
    };
    s.is("look", "200");
    for refused in [
        "block",
        "release",
        "engine",
        "playbook",
        "traps",
        "capture",
        "scan",
        "guess",
        "root_without_token",
        // A token that every user could read is not a credential.
        "leaked_token",
    ] {
        s.is(refused, "403");
    }
    s.is("none_blocked", "no");
    s.is("read_token", "0");
    s.is("with_token", "200 ok");
    s.is("now_blocked", "yes");
}

#[test]
fn a_web_page_cannot_use_the_console_behind_the_owners_back() {
    let Some(s) = lab(&format!(
        r#"{CONSOLE}
console
B="/api/contain?ip=203.0.113.9"
echo "other_origin=$(req POST "$B" "$TOKEN" Origin:https://evil.example)"
echo "null_origin=$(req POST "$B" "$TOKEN" Origin:null)"
echo "other_port=$(req POST "$B" "$TOKEN" Origin:http://127.0.0.1:3000)"
echo "rebound_name=$(req GET /api/state Host:evil.example:8787)"
echo "image_tag=$(req GET "/api/state" Sec-Fetch-Site:cross-site)"
echo "stream=$(req GET "/api/stream" Host:evil.example)"
echo "blocked=$(blocked 203.0.113.9)"
echo "a_link=$(req GET / Sec-Fetch-Site:cross-site Sec-Fetch-Mode:navigate)"
echo "own_page=$(req POST "$B" "$TOKEN" Origin:http://127.0.0.1:8787 Sec-Fetch-Site:same-origin)"
echo "tunnel=$(req GET /api/state Host:localhost:9999)"
echo '{{"allowed_hosts":["fw.example"]}}' > /etc/unified-firewall/console-auth.json
echo "own_name=$(req GET /api/state Host:fw.example)"
"#
    )) else {
        return;
    };
    for refused in [
        "other_origin",
        "null_origin",
        "other_port",
        "rebound_name",
        "image_tag",
        "stream",
    ] {
        s.is(refused, "403");
    }
    s.is("blocked", "no");
    s.is("a_link", "200");
    s.is("own_page", "200 ok");
    s.is("tunnel", "200");
    s.is("own_name", "200");
}

#[test]
fn nobody_can_block_the_proxy_the_owner_or_the_gateway() {
    if !have_ssh() {
        return;
    }
    let Some(s) = lab(&format!(
        r#"{CONSOLE}
real_sshd; login sleep 20 & sleep 1
ip route add default via 192.0.2.1 dev srv0 onlink metric 9999
console $S; export AT=$S
try() {{ echo "$1=$(req POST "/api/contain?ip=$2&ttl=0" "$TOKEN")"; }}
try proxy $CLOUDFLARE; try mapped ::ffff:$CLOUDFLARE; try proxy6 2606:4700::1
try owner $OWNER; try gateway 192.0.2.1; try visitor $VISITOR
AS=0 try why $CLOUDFLARE; echo "says=$(grep -c 'never-block' /run/body0)"
echo "site=$(reach tcp $CLOUDFLARE $S 80) owner_in=$(login echo yes)"
echo "visitor_in=$(reach tcp $VISITOR $S 80)"
# The honeypot, with automatic blocking switched on.
req POST "/api/release?ip=$VISITOR" "$TOKEN" >/dev/null
echo "armed=$(req POST "/api/honeypot/contain?enabled=1" "$TOKEN")"
FROM=$CLOUDFLARE req GET /.env >/dev/null; FROM=$VISITOR req GET /.env >/dev/null
echo "trap_proxy=$(blocked $CLOUDFLARE)"; echo "trap_visitor=$(blocked $VISITOR)"
"#
    )) else {
        return;
    };
    for refused in ["proxy", "mapped", "proxy6", "owner", "gateway"] {
        s.is(refused, "200");
    }
    s.is("visitor", "200 ok");
    s.is("says", "1");
    s.is("site", "yes owner_in=yes");
    s.is("visitor_in", "no");
    s.is("armed", "200 ok");
    s.is("trap_proxy", "no");
    s.is("trap_visitor", "yes");
}

#[test]
fn the_owner_is_recognised_inside_the_service_sandbox_too() {
    // The shipped unit takes away the right to look into sshd, so the console
    // falls back on systemd's own list of logins.
    let Some(s) = lab(&format!(
        r#"{CONSOLE}
mkdir -p /run/systemd/sessions
printf 'UID=1000\nREMOTE=1\nREMOTE_HOST=%s\nSERVICE=sshd\n' $OWNER > /run/systemd/sessions/7
printf 'UID=1000\nREMOTE=0\nSERVICE=login\n' > /run/systemd/sessions/8
setpriv --bounding-set=-all,+net_admin,+syslog --inh-caps=-all $NFT dashboard 8787 >/dev/null 2>&1 & sleep 0.6
echo "owner=$(req POST "/api/contain?ip=$OWNER" "$TOKEN")"
echo "visitor=$(req POST "/api/contain?ip=$VISITOR" "$TOKEN")"
"#
    )) else {
        return;
    };
    s.is("owner", "200");
    s.is("visitor", "200 ok");
}

#[test]
fn automatic_blocking_spares_the_proxy_and_stops_the_attacker() {
    if !lab::kernel_log_is_readable() {
        return;
    }
    let Some(s) = lab(&format!(
        r#"{CONSOLE}
ip -n internet addr add 104.16.7.7/32 dev net0; ip -n internet addr add 45.77.7.7/32 dev net0
$NFT apply $POLICIES/base/monitor_baseline.yaml >/dev/null
console
req POST "/api/autoresponse?enabled=1" "$TOKEN" >/dev/null
for id in $(AS=0 req GET /api/autoresponse >/dev/null; grep -o '"id":"[^"]*"' /run/body0 | cut -d'"' -f4); do
  req POST "/api/autoresponse/rule?id=$id&enabled=1&min_severity=info&min_count=1&min_ports=0&known_bad_only=0" "$TOKEN" >/dev/null; done
for a in 104.16.7.7 45.77.7.7; do inet python3 -c "
import socket
for p in list(range(5900,5911))*3:
    s=socket.socket(); s.settimeout(0.01); s.bind(('$a',0))
    try: s.connect(('$S',p))
    except OSError: pass
    s.close()"; done
for i in $(seq 30); do [ "$(blocked 45.77.7.7)" = yes ] && break; sleep 0.5; done
echo "attacker=$(blocked 45.77.7.7)"; echo "proxy=$(blocked 104.16.7.7)"
"#
    )) else {
        return;
    };
    s.is("attacker", "yes");
    s.is("proxy", "no");
}

#[test]
fn someone_guessing_passwords_is_not_the_owner() {
    if !have_ssh() {
        return;
    }
    // On a public server somebody is always connected to sshd without being
    // logged in. That must neither stop a policy nor earn them an allow rule.
    let Some(s) = lab(r#"
real_sshd
inet python3 -c "
import socket,time
s=socket.create_connection(('$S',22),source_address=('$VISITOR',0)); s.recv(99); s.send(b'SSH-2.0-guess\r\n'); time.sleep(5)" & sleep 0.6
$NFT apply $POLICIES/base/default_deny.yaml; echo "exit=$?"; echo "loaded=$(loaded)"
"#)
    else {
        return;
    };
    s.is("exit", "0");
    s.is("loaded", "yes");
}
