//! Cloudflare's address ranges: fetched, checked, and put into force as a whole or
//! not at all.
//!
//! The list decides who may open a connection to the web server. A stale one
//! shuts visitors out, an empty one shuts everybody out, and one that is too wide
//! opens the way around the proxy.

mod lab;
use lab::lab;

const SERVER: &str = "$POLICIES/server/web_server_behind_proxy.yaml";

/// Cloudflare's API on the pretend internet, with a certificate from an authority
/// that only the lab believes. `answer <python>` sets what it says: `v4` and `v6`
/// are today's lists and can be changed, `raw` replaces the whole body.
const API: &str = r#"
unset https_proxy HTTPS_PROXY http_proxy HTTP_PROXY all_proxy ALL_PROXY
API=104.16.132.229; NEW=185.193.0.9; GONE=131.0.72.9
for a in $API $NEW $GONE; do ip -n internet addr add $a/32 dev net0; done
echo "$API api.cloudflare.com" >> /etc/hosts
( cd /run; ec="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
  openssl req -x509 $ec -days 2 -keyout ca.key -out ca.pem -subj /CN=lab
  openssl req $ec -keyout api.key -out api.csr -subj /CN=api.cloudflare.com
  echo 'subjectAltName=DNS:api.cloudflare.com' > ext
  openssl x509 -req -in api.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext -out api.pem
) 2>/run/openssl.log
export CURL_CA_BUNDLE=/run/ca.pem
cat > /run/api.py <<'P'
import http.server, ssl, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        status = int(open('/run/status').read())
        body = open('/run/body', 'rb').read()
        self.send_response(status)
        if status == 302: self.send_header('Location', 'http://api.cloudflare.com/')
        self.send_header('Content-Length', str(len(body))); self.end_headers()
        self.wfile.write(body)
        open('/run/asked', 'a').write(self.path + ' ' + self.headers['User-Agent'] + '\n')
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer((sys.argv[1], 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('/run/api.pem', '/run/api.key')
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()
P
cat > /run/answer.py <<'P'
import json, sys
all = [l.strip() for l in open(sys.argv[1]) if l[0] != '#']
v4 = [r for r in all if ':' not in r]; v6 = [r for r in all if ':' in r]
ok, status, raw = True, 200, None
exec(sys.argv[2])
open('/run/body', 'w').write(raw if raw is not None else json.dumps(
    {"result": {"ipv4_cidrs": v4, "ipv6_cidrs": v6, "etag": "x"}, "success": ok, "errors": [], "messages": []}))
open('/run/status', 'w').write(str(status))
P
answer() { python3 /run/answer.py $POLICIES/../shared/src/cloudflare-ips.conf "$1"; }
answer pass; inet python3 /run/api.py $API & sleep 0.5
LIST=/var/lib/unified-firewall/cloudflare-ips.conf
# The loaded rules without their counters, and the list: what must not change.
now() { { nft -s list table inet ufw 2>&1; cat $LIST 2>&1; } | sha256sum; }
update() { $NFT cloudflare update "$@" > /run/out 2>&1; echo "$?"; }
"#;

/// The one list this is about: nobody else has a copy.
#[test]
fn policy_waf_and_never_block_name_the_list_and_have_no_copy() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for file in [
        "policies/server/web_server_behind_proxy.yaml",
        "build/linux/waf.toml",
        "build/linux/never-block.conf",
    ] {
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        let used: Vec<&str> = text
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect();
        let used = used.join("\n");
        assert!(used.contains("cloudflare-ips"), "{file} does not use it");
        for range in ["173.245.48.0", "104.16.0.0", "2606:4700"] {
            assert!(!text.contains(range), "{file} has a copy of {range}");
        }
    }
}

#[test]
fn a_new_range_gets_in_a_dropped_one_does_not_and_nothing_else_changes() {
    let Some(s) = lab(&format!(
        r#"{API}
cp {SERVER} /run/p.yaml
$NFT apply /run/p.yaml >/dev/null; echo "apply=$?"
echo "before=$(reach tcp $CLOUDFLARE $S 443) $(reach tcp $NEW $S 443) $(reach tcp $GONE $S 443)"
echo "same=$(update) $([ -e $LIST ] && echo kept)"
# A visitor who is connected while the list changes, and an operator who is in the
# middle of editing the policy.
inet python3 -c "
import socket, time
s = socket.create_connection(('$S', 443), 5, ('$CLOUDFLARE', 0))
for i in range(30): s.sendall(b'x'); assert s.recv(1) == b'x'; time.sleep(0.1)
print('connection=stays')" & C=$!
sed -i 's/ports: \[web\]/ports: [5432]/; s/ports: web/ports: [5432]/' /run/p.yaml
printf '\n  - id: half-finished\n    priority: 1\n    direction: inbound\n    action: allow\n' >> /run/p.yaml
count() {{ nft list table inet ufw | grep -c comment; }}
RULES=$(count)
answer 'v4.remove("131.0.72.0/22"); v4.append("185.193.0.0/20")'
echo "update=$(update)"; cat /run/out
echo "after=$(reach tcp $CLOUDFLARE $S 443) $(reach tcp $NEW $S 443) $(reach tcp $GONE $S 443)"
echo "others=$(reach tcp $VISITOR $S 443) $(reach tcp $CLOUDFLARE $S 5432) $([ $RULES = $(count) ] && echo same)"
wait $C
echo "listed=$(grep -c 185.193.0.0/20 $LIST) $(grep -c 131.0.72.0/22 $LIST) $(stat -c %a $LIST)"
N=$(now); echo "again=$(update) $([ "$N" = "$(now)" ] && echo same)"
# What the next boot restores.
nft delete table inet ufw; $NFT boot-apply >/dev/null 2>&1
echo "boot=$(reach tcp $NEW $S 443) $(reach tcp $GONE $S 443)"
echo "asked=$(sort -u /run/asked)"
"#
    )) else {
        return;
    };
    s.is("apply", "0");
    s.is("before", "yes no yes");
    s.is("same", "0 kept");
    s.is("connection", "stays");
    s.is("update", "0");
    s.says("185.193.0.0/20");
    s.is("after", "yes yes no");
    s.is("others", "no no same");
    s.is("listed", "1 0 644");
    s.is("again", "0 same");
    s.is("boot", "yes no");
    s.is("asked", "/client/v4/ips unified-firewall");
}

#[test]
fn on_any_doubt_the_last_good_list_stays() {
    let Some(s) = lab(&format!(
        r#"{API}
$NFT apply {SERVER} >/dev/null; update >/dev/null; N=$(now)
doubt() {{ answer "$2"; R=$(update); echo "$1=$R $([ "$N" = "$(now)" ] && echo kept || echo CHANGED) $(grep -c 'nothing was changed' /run/out)"; }}
doubt empty 'v4 = v6 = []'
doubt one_family_empty 'v6 = []'
doubt everybody 'v4.append("0.0.0.0/0")'
doubt everybody6 'v6.append("::/0")'
doubt too_wide 'v4.append("104.0.0.0/8")'
doubt private 'v4.append("10.0.0.0/16")'
doubt half_missing 'v4 = v4[:8]'
doubt much_more 'v4 += ["%d.0.0.0/12" % i for i in range(20, 24)]'
doubt not_an_address 'v4.append("1.2.3.4; flush ruleset")'
doubt not_successful 'ok = False'
doubt error_page 'status = 503'
doubt a_web_page 'raw = "<html>hello</html>"'
doubt cut_off 'raw = json.dumps({{"success": True, "result": {{"ipv4_cidrs": v4, "ipv6_cidrs": v6}}}})[:-3]'
doubt huge 'raw = " " * 3000000 + "{{}}"'
doubt elsewhere 'status = 302'
answer pass
# A certificate nobody vouches for.
R=$(CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt; export CURL_CA_BUNDLE; update); echo "stranger=$R $([ "$N" = "$(now)" ] && echo kept)"
pkill -f api.py; R=$(update); echo "unreachable=$R $([ "$N" = "$(now)" ] && echo kept)"
echo "site=$(reach tcp $CLOUDFLARE $S 443) $(reach tcp $VISITOR $S 443)"
"#
    )) else {
        return;
    };
    for case in [
        "empty",
        "one_family_empty",
        "everybody",
        "everybody6",
        "too_wide",
        "private",
        "half_missing",
        "much_more",
        "not_an_address",
        "not_successful",
        "error_page",
        "a_web_page",
        "cut_off",
        "huge",
        "elsewhere",
    ] {
        s.is(case, "1 kept 1");
    }
    s.is("stranger", "1 kept");
    s.is("unreachable", "1 kept");
    s.is("site", "yes no");
}

/// A large change can be real. Then a person looks at it and says so; an
/// impossible list is refused all the same.
#[test]
fn a_large_change_can_be_accepted_by_hand_and_an_impossible_one_cannot() {
    let Some(s) = lab(&format!(
        r#"{API}
$NFT apply {SERVER} >/dev/null
answer 'v4 = v4[:8]'; echo "asks=$(update)"; cat /run/out
echo "accepted=$(update --accept-change) $(grep -c : $LIST) $(reach tcp $CLOUDFLARE $S 443) $(reach tcp $GONE $S 443)"
N=$(now); answer 'v4.append("0.0.0.0/0")'
echo "impossible=$(update --accept-change) $([ "$N" = "$(now)" ] && echo kept)"
"#
    )) else {
        return;
    };
    s.is("asks", "1");
    s.says("--accept-change");
    s.is("accepted", "0 7 yes no");
    s.is("impossible", "1 kept");
}

/// The timer may change the list and nothing else, so it stays away from rules
/// that it cannot rebuild exactly.
#[test]
fn rules_that_are_not_what_was_applied_are_left_alone() {
    let Some(s) = lab(&format!(
        r#"{API}
answer 'v4.append("185.193.0.0/20")'
STATE=/var/lib/unified-firewall/ufw-nft-state.json
rules_same() {{ [ "$R" = "$(nft -s -t list ruleset | sha256sum)" ] && echo same || echo CHANGED; }}
take() {{ R=$(nft -s -t list ruleset | sha256sum); rm -f $LIST; }}
# No policy is loaded: the list is there for the next one.
take; echo "no_rules=$(update) $(rules_same) $(grep -c 185.193 $LIST)"
rm $LIST
# On trial: what is in force is not decided yet.
$NFT apply {SERVER} --confirm-within 50 >/dev/null
take; echo "on_trial=$(update) $(rules_same) $([ -e $LIST ] && echo written || echo none)"
$NFT confirm >/dev/null 2>&1
# Somebody removed a rule by hand.
H=$(nft -a list chain inet ufw input | grep allow-ssh | head -1 | sed 's/.*handle //')
nft delete rule inet ufw input handle $H
take; echo "changed=$(update) $(rules_same) $([ -e $LIST ] && echo written || echo none)"; cat /run/out
# Applied by a version that did not keep what this needs.
$NFT apply {SERVER} >/dev/null; $NFT confirm >/dev/null 2>&1
python3 - $STATE <<'P'
import json, sys
s = json.load(open(sys.argv[1])); del s['sources']; json.dump(s, open(sys.argv[1], 'w'), separators=(',', ':'))
P
take; echo "older=$(update) $(rules_same) $(grep -c 185.193 $LIST)"; cat /run/out
$NFT apply {SERVER} >/dev/null; echo "then=$(reach tcp $NEW $S 443)"
# A policy that has no use for the list.
$NFT apply $POLICIES/base/monitor_baseline.yaml >/dev/null
take; echo "unrelated=$(update) $(rules_same)"
"#
    )) else {
        return;
    };
    s.is("no_rules", "0 same 1");
    s.is("on_trial", "1 same none");
    s.is("changed", "1 same none");
    s.is("older", "0 same 1");
    s.says("apply the policy again");
    s.is("then", "yes");
    s.is("unrelated", "0 same");
}

/// `status` names every place that still has a copy of its own, which an update
/// cannot reach.
#[test]
fn status_says_how_old_the_list_is_and_who_has_a_copy_of_their_own() {
    let Some(s) = lab(&format!(
        r#"{API}
E=/etc/unified-firewall; mkdir -p $E
cp $POLICIES/../build/linux/waf.toml $POLICIES/../build/linux/never-block.conf $E/
$NFT apply {SERVER} > /run/apply; cat /run/apply
$NFT cloudflare status > /run/st; echo "status=$?"
echo "named=$(grep -c 'follows the list' /run/st)"; cat /run/st
sed -i 's/"cloudflare-ips"/"173.245.48.0\/20", "104.16.0.0\/13"/' $E/waf.toml
$NFT cloudflare status | grep waf.toml | sed 's/^ */waf: /'
echo damaged > $LIST; $NFT cloudflare status | head -3
"#
    )) else {
        return;
    };
    s.is("status", "0");
    s.is("named", "3");
    s.says("as of 2027-01-01");
    s.says("waf: /etc/unified-firewall/waf.toml  has a copy of its own");
    s.says("is not used");
}
