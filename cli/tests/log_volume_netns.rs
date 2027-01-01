//! What the firewall writes to the kernel log, measured with real packets.
//!
//! Three promises: ordinary traffic costs at most one line per connection and
//! never one per packet; no amount of blocked traffic can fill the disk; and neither of
//! those hides an attack from the detectors that read the log, or makes a
//! counter inexact.

mod lab;
use lab::lab;

/// The kernel log is one small ring buffer for the whole machine. The test that
/// reads it back must not share it with the one that writes as much as it may.
static KERNEL_LOG: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// `count_logs`: put a counter in front of every `log`, because a namespace's
/// kernel log lines are normally discarded. `lines deny|alert`: how many packets
/// got that far. `hits <rule>`: the rule's own counter, as `status` shows it.
const MEASURE: &str = r#"
count_logs() {
  nft -s list table inet ufw | sed 's/ log prefix/ counter log prefix/' > /run/r
  nft delete table inet ufw; nft -f /run/r || echo "reload=failed"
}
lines() { nft list table inet ufw | sed -n "s/.*counter packets \([0-9]*\) bytes [0-9]* log prefix \"ufw#$1#.*/\1/p" \
  | awk '{n+=$1} END{print n+0}'; }
hits() { nft list table inet ufw | grep "comment \"$1\"" | sed -n 's/.*counter packets \([0-9]*\) .*/\1/p' \
  | awk '{n+=$1} END{print n+0}'; }
"#;

#[test]
fn serving_costs_no_lines_and_a_new_connection_out_costs_one() {
    let Some(s) = lab(&format!(
        r#"{MEASURE}
$NFT apply $POLICIES/base/monitor_baseline.yaml >/dev/null; count_logs
nft 'table inet truth {{ chain o {{ type filter hook output priority -5; meta l4proto tcp oifname "srv0" counter; }}; }}'
python3 -c "
import socket
l=socket.create_server(('$S',8000))
while True:
    c,_=l.accept(); c.sendall(b'x'*int(c.recv(20))); c.close()" & sleep 0.4
fetch() {{ inet python3 -c "
import socket
s=socket.create_connection(('$S',8000),source_address=('$CLOUDFLARE',0)); s.send(b'$1'); n=0
while True:
    d=s.recv(1<<20)
    if not d: break
    n+=len(d)
print('got_$1=%d'%n)"; }}
fetch 20000; sleep 0.2; echo "page_lines=$(lines alert)"
fetch 10000000; sleep 0.3; echo "both_lines=$(lines alert)"
inet python3 -c "
import socket
c,_=socket.create_server(('9.9.9.9',8000)).accept()
while c.recv(1<<20): pass" & sleep 0.4
python3 -c "
import socket
s=socket.create_connection(('9.9.9.9',8000)); s.sendall(b'x'*10000000); s.close()"
sleep 0.3; echo "upload_lines=$(lines alert)"
sent=$(nft list table inet truth | sed -n 's/.*packets \([0-9]*\).*/\1/p')
echo "exact=$([ "$(hits audit-external-egress)" = "$sent" ] && echo yes || echo "no: $(hits audit-external-egress) of $sent")"
echo "many_packets=$([ "$sent" -gt 100 ] && echo yes || echo $sent)"
"#
    )) else {
        return;
    };
    s.is("got_10000000", "10000000");
    s.is("many_packets", "yes");
    // The rule asks what leaves this host. Answers to visitors are packets of a
    // connection the visitor opened: counted, and not worth a line.
    s.is("page_lines", "0");
    s.is("both_lines", "0");
    s.is("upload_lines", "1");
    s.is("exact", "yes");
}

/// A default-allow policy with one logged deny over a port range.
const DENY_RANGE: &str = r#"
cat > /run/p.yaml <<'P'
version: 1
metadata:
  name: deny-range
defaults:
  action: allow
  log: true
rules:
  - id: no-range
    layer: packet
    direction: inbound
    action: deny
    protocol: udp
    destination:
      ports: [9000-9100]
P
ip -n internet addr add 198.18.0.1/16 dev lo
send() { inet python3 -c "
import socket
for a in range($1):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('198.18.$3.%d'%(a+1),0))
    for i in range($2): s.sendto(b'x',('$S',9000+i%101))"; }
"#;

#[test]
fn a_flood_of_denials_is_logged_in_part_and_counted_in_full() {
    let _turn = KERNEL_LOG.lock().unwrap_or_else(|e| e.into_inner());
    let Some(s) = lab(&format!(
        r#"{MEASURE}{DENY_RANGE}
$NFT apply /run/p.yaml >/dev/null; count_logs
T0=$(date +%s); at_most() {{ [ "$1" -le "$2" ] && echo yes || echo "no: $1 > $2"; }}
send 1 20000 1; L=$(lines deny); echo "one_source_bounded=$(at_most $L 150)"
send 1 12 2;    echo "someone_else_is_still_seen=$(( $(lines deny) - L ))"
send 250 100 3; E=$(( $(date +%s) - T0 + 1 ))
echo "everyone_bounded=$(at_most $(lines deny) $((520 + 2 * E)))"
echo "counted=$(hits no-range)"
"#
    )) else {
        return;
    };
    s.is("one_source_bounded", "yes");
    s.is("someone_else_is_still_seen", "12");
    s.is("everyone_bounded", "yes");
    s.is("counted", "45012");
}

#[test]
fn the_detectors_see_through_the_noise_in_the_real_kernel_log() {
    if !lab::kernel_log_is_readable() {
        return;
    }
    let _turn = KERNEL_LOG.lock().unwrap_or_else(|e| e.into_inner());
    // Four things at once: a port scan, repeated tries on one port, a program
    // calling home on a timer, and enough ordinary traffic to drown all three.
    // The addresses are this run's own: the kernel log is shared, and keeps what an
    // earlier run left there.
    let Some(s) = lab(r#"
N=$(( $(date +%s) / 5 % 254 + 1 ))
for a in 100.70.$N.1 100.70.$N.2 100.70.$N.3 100.70.$N.4; do ip -n internet addr add $a/32 dev net0; done
sed 's/3389, 5900-5910/3389, 5900-5999/' $POLICIES/base/monitor_baseline.yaml > /run/p.yaml
$NFT apply /run/p.yaml >/dev/null
cat > /run/syn.py <<'P'
import socket,sys
src,dst,times=sys.argv[1],sys.argv[2],int(sys.argv[3])
for p in [int(x) for x in sys.argv[4:]]*times:
    s=socket.socket(); s.settimeout(0.01); s.bind((src,0))
    try: s.connect((dst,p))
    except OSError: pass
    s.close()
P
inet "$NETPROBE" serve tcp 100.70.$N.4 443 &
( for i in 1 2 3 4 5 6 7 8; do python3 /run/syn.py $S 100.70.$N.3 1 443; sleep 1.2; done ) & C=$!
python3 -c "
import socket,time
t=time.time(); n=0
while time.time()-t < 9:
    s=socket.create_connection(('100.70.$N.4',443)); s.send(b'x'*20000); s.close(); n+=1; time.sleep(0.004)
print('busy=' + ('yes' if n > 500 else str(n)))" & B=$!
sleep 1
inet python3 /run/syn.py 100.70.$N.1 $S 1 $(seq 5900 5940)
inet python3 /run/syn.py 100.70.$N.2 $S 30 3389
wait $C $B
$NFT dashboard 8787 >/dev/null 2>&1 & sleep 1
python3 -c "
import urllib.request,json
st=json.load(urllib.request.urlopen('http://127.0.0.1:8787/api/state'))
kinds=lambda ip: sorted(a['kind'] for a in st['attacks'] if a['src']==ip)
print('scan='+str('port-scan' in kinds('100.70.$N.1')))
print('brute='+str('rdp-vnc-probe' in kinds('100.70.$N.2') and 'brute-force' in kinds('100.70.$N.2')))
b=[x for x in st['beacons'] if x['dst']=='100.70.$N.3']
print('beacon='+str(bool(b) and b[0]['samples'] == 8))
print(kinds('100.70.$N.1'), kinds('100.70.$N.2'), b, len(st['events']))"
"#)
    else {
        return;
    };
    s.is("busy", "yes");
    s.is("scan", "True");
    s.is("brute", "True");
    s.is("beacon", "True");
}

const SERVER: &str = "$POLICIES/server/web_server_behind_proxy.yaml";

/// `syn <source> <destination> <times> <port…>`: one connection attempt each.
const SYN: &str = r#"
cat > /run/syn.py <<'P'
import socket,sys
src,dst,times=sys.argv[1],sys.argv[2],int(sys.argv[3])
for p in [int(x) for x in sys.argv[4:]]*times:
    s=socket.socket(socket.AF_INET6 if ':' in src else socket.AF_INET); s.setblocking(False); s.setsockopt(1,2,1); s.bind((src,0))
    try: s.connect((dst,p))
    except OSError: pass
    s.close()
P
"#;

/// The detector that reads the log finds a scan of ports that no rule names, and
/// does not take a service that answers late for a scanner.
#[test]
fn a_port_scan_of_a_closed_server_is_detected() {
    if !lab::kernel_log_is_readable() {
        return;
    }
    let _turn = KERNEL_LOG.lock().unwrap_or_else(|e| e.into_inner());
    let Some(s) = lab(&format!(
        r#"{SYN}
N=$(( $(date +%s) / 5 % 254 + 1 ))
for a in 1 2 3; do ip -n internet addr add 100.71.$N.$a/32 dev net0; done
$NFT apply {SERVER} >/dev/null
inet python3 /run/syn.py 100.71.$N.1 $S 1 $(seq 8000 8040)
# Answers to connections that this host has forgotten: TCP from port 443, and a
# name server that took too long.
inet python3 - 100.71.$N.2 100.71.$N.3 $S <<'P'
import socket,struct,sys
def sum16(b):
    b+=b'\0'*(len(b)%2); n=sum(struct.unpack('!%dH'%(len(b)//2),b)); n=(n>>16)+(n&0xffff); return ~(n+(n>>16))&0xffff
tcp,dns,dst=sys.argv[1:]
raw=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_TCP); raw.bind((tcp,0))
for port in range(40000,40040):
    h=struct.pack('!HHIIBBHHH',443,port,1,1,5<<4,0x11,1024,0,0)
    ph=socket.inet_aton(tcp)+socket.inet_aton(dst)+struct.pack('!BBH',0,6,len(h))
    raw.sendto(h[:16]+struct.pack('!H',sum16(ph+h))+h[18:],(dst,0))
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind((dns,53))
for port in range(40000,40040): u.sendto(b'x',(dst,port))
P
$NFT dashboard 8787 >/dev/null 2>&1 & sleep 1
python3 -c "
import urllib.request,json
st=json.load(urllib.request.urlopen('http://127.0.0.1:8787/api/state'))
kinds=lambda ip: sorted(a['kind'] for a in st['attacks'] if a['src']==ip)
print('scan='+str(kinds('100.71.$N.1')))
print('late=%s %s'%(kinds('100.71.$N.2'),kinds('100.71.$N.3')))
r=[r for c in st['chains'] for r in c['rules'] if r['name']=='blocked-by-default'] if 'chains' in st else []
print(list(st)[:12], r[:1])"
echo "counted=$(nft list chain inet ufw input | grep 'comment \"blocked-by-default\"' | sed -n 's/.*packets \([0-9]*\) .*/\1/p' | awk '{{n+=$1}} END{{print n}}')"
"#
    )) else {
        return;
    };
    s.is("scan", "['port-scan']");
    s.is("late", "[] []");
    s.is("counted", "121");
}

#[test]
fn a_port_scan_over_ipv6_is_detected() {
    if !lab::kernel_log_is_readable() {
        return;
    }
    let _turn = KERNEL_LOG.lock().unwrap_or_else(|e| e.into_inner());
    let Some(s) = lab::lab6(&format!(
        r#"{SYN}
WHO=2001:db8:71:$(printf %x $(( $(date +%s) / 5 % 60000 + 1 )))::1
ip -n internet addr add $WHO/128 dev net0 nodad
$NFT apply {SERVER} >/dev/null
inet python3 /run/syn.py $WHO $S 1 $(seq 8000 8040)
$NFT dashboard 8787 >/dev/null 2>&1 & sleep ${{T:-1}}
python3 -c "
import urllib.request,json,ipaddress
st=json.load(urllib.request.urlopen('http://127.0.0.1:8787/api/state'))
# The kernel writes every zero of an IPv6 address.
who=ipaddress.ip_address('$WHO').exploded
print('scan='+str(sorted(a['kind'] for a in st['attacks'] if a['src']==who)))"
"#
    )) else {
        return;
    };
    s.is("scan", "['port-scan']");
}

over_both_families! {
/// What no rule names is dropped last, and used to be dropped without a trace:
/// 6,000 connections to a closed port wrote 0 lines and had no counter.
fn what_no_rule_names_is_counted_in_full_and_logged_in_part(lab) {
    let _turn = KERNEL_LOG.lock().unwrap_or_else(|e| e.into_inner());
    let Some(s) = lab(&format!(
        r#"{MEASURE}{SYN}
$NFT apply {SERVER} >/dev/null; count_logs
nft 'table inet truth {{ chain i {{ type filter hook input priority -5; tcp dport 4444 counter; }}; chain o {{ type filter hook output priority -5; tcp dport 4445 counter; }}; }}'
inet python3 /run/syn.py $VISITOR $S 6000 4444; IN=$(lines deny)
python3 /run/syn.py $S $UP 500 4445; OUT=$(( $(lines deny) - IN ))
truth() {{ nft list chain inet truth $1 | sed -n 's/.*packets \([0-9]*\).*/\1/p'; }}
echo "sent=$(( $(truth i) >= 6000 )) $(( $(truth o) >= 500 ))"
echo "counted=$([ "$(hits blocked-by-default)" = $(( $(truth i) + $(truth o) )) ] && echo yes || echo "$(hits blocked-by-default) of $(truth i)+$(truth o)")"
echo "logged=$([ $IN -ge 100 ] && [ $IN -le 150 ] && echo yes || echo $IN) $([ $OUT -ge 100 ] && [ $OUT -le 150 ] && echo yes || echo $OUT)"
# A policy that says `log: false` is counted all the same.
sed 's/^  log: true/  log: false/' {SERVER} > /run/quiet.yaml
$NFT apply /run/quiet.yaml >/dev/null; count_logs
inet python3 /run/syn.py $VISITOR $S 50 4444
echo "quiet=$(lines deny) $(( $(hits blocked-by-default) >= 50 ))"
# A policy that lets through what it does not name has no such rule.
$NFT render $POLICIES/base/monitor_baseline.yaml | grep -c blocked-by-default | sed 's/^/open=/'
"#
    )) else {
        return;
    };
    s.is("sent", "1 1");
    s.is("counted", "yes");
    s.is("logged", "yes yes");
    s.is("quiet", "0 1");
    s.is("open", "0");
}
}
