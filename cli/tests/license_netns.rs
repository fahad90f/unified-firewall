//! What a licence may and may not do to a running firewall.
//!
//! A lapsed licence stops *changes*. It never takes protection away: the rules
//! that were loaded stay, and come back at the next boot. The server here is a
//! small program inside the lab that gives whatever answer a test wants.

mod lab;
use lab::{lab, Seen};

const LICENSED: &str = r#"
mkdir -p /etc/unified-firewall /run/server
echo 'endpoint=http://127.0.0.1:9000/v1
timeout_secs=3' > /etc/unified-firewall/license.conf
cat > /run/server/s.py <<'PY'
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        code, body = open("/run/server/answer").read().split(" ", 1)
        self.send_response(int(code)); self.end_headers(); self.wfile.write(body.encode())
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 9000), H).serve_forever()
PY
server_up() { python3 /run/server/s.py & SERVER=$!; sleep 0.4; }
answer() { echo "$*" > /run/server/answer; }
answer_valid() { now=$(date +%s); answer 200 '{"ok":true,"status":"active","plan":"pro","token":"t","expires_at_unix":'$((now+9999))',"recheck_by_unix":'$((now+${1:-5000}))'}'; }
answer_lapsed() { answer 403 '{"ok":false,"status":"'$1'","reason":"'$1'"}'; }
BLOCKS_WEB=/run/other.yaml
cat > $BLOCKS_WEB <<'Y'
version: 1
metadata:
  name: other
defaults:
  action: allow
rules:
  - id: no-web
    layer: packet
    direction: inbound
    action: deny
    protocol: tcp
    destination:
      ports: [443]
Y
no_telnet() { [ "$(reach tcp $CLOUDFLARE $S 23)" = no ] && echo yes || echo no; }
serve tcp $S 23
server_up; answer_valid
$NFT license activate UFW-AAAA-BBBB-CCCC-DDDD-EEEE; echo "activated=$?"
$NFT apply $POLICIES/base/monitor_baseline.yaml; echo "applied=$?"
echo "protected_before=$(no_telnet)"
"#;

fn licensed(script: &str) -> Option<Seen> {
    let s = lab(&format!("{LICENSED}\n{script}"))?;
    s.is("activated", "0");
    s.is("applied", "0");
    s.is("protected_before", "yes");
    Some(s)
}

#[test]
fn a_lapsed_licence_keeps_the_rules_and_refuses_only_changes() {
    let lapse = |status: &str| {
        let Some(s) = licensed(&format!(
            r#"
answer_lapsed {status}
$NFT license check; echo "check=$?"
echo "after_lapse=$(no_telnet)"
# A reboot: the kernel forgets every rule, then the boot service runs.
nft delete table inet ufw; $NFT boot-apply monitor_baseline; echo "boot=$?"
echo "after_boot=$(no_telnet)"
$NFT apply $BLOCKS_WEB; echo "change=$?"
echo "still=$(no_telnet)"; echo "web=$(reach tcp $CLOUDFLARE $S 443)"
$NFT apply $POLICIES/base/monitor_baseline.yaml; echo "same_again=$?"
$NFT status 2>&1 | grep -c 'licence for this machine' | sed 's/^/told=/'
answer_valid; $NFT license check; echo "renewed=$?"
$NFT apply $BLOCKS_WEB; echo "change_after_renewal=$?"
echo "web_after=$(reach tcp $CLOUDFLARE $S 443)"
"#
        )) else {
            return;
        };
        s.is("check", "1");
        s.is("after_lapse", "yes");
        s.is("boot", "0");
        s.is("after_boot", "yes");
        s.is("change", "1");
        s.is("still", "yes");
        s.is("web", "yes");
        s.is("same_again", "0");
        s.is("told", "1");
        s.is("renewed", "0");
        s.is("change_after_renewal", "0");
        s.is("web_after", "no");
        s.says("stay in force");
        s.says(match status {
            "expired" => "has expired",
            "suspended" => "is suspended by the vendor",
            _ => "is blocked by the vendor",
        });
    };
    std::thread::scope(|t| {
        for status in ["expired", "suspended", "blocked"] {
            t.spawn(move || lapse(status));
        }
    });
}

#[test]
fn a_server_that_cannot_answer_is_not_a_lapse() {
    let Some(s) = licensed(
        r#"
try() { $NFT license check; echo "$1=$?/$(no_telnet)/$($NFT license status | grep -c 'status:   active')"; }
answer 500 '{"error":"lookup_failed"}';            try error
answer 503 '{"error":"signing_not_configured"}';   try unconfigured
answer 404 '{"code":"NOT_FOUND","message":"no such function"}'; try gone
answer 200 '<html>please log in to the wifi</html>'; try portal
kill $SERVER; sleep 0.2;                           try down
# Down for longer than the three days a cached answer is good for.
sed -i 's/"recheck_by_unix":[0-9]*/"recheck_by_unix":1000/' /var/lib/unified-firewall/license.json
$NFT license check; echo "overdue=$?/$(no_telnet)"
nft delete table inet ufw; $NFT boot-apply monitor_baseline; echo "boot=$?/$(no_telnet)"
$NFT apply $BLOCKS_WEB; echo "change=$?/$(reach tcp $CLOUDFLARE $S 443)"
"#,
    ) else {
        return;
    };
    for k in ["error", "unconfigured", "gone", "portal", "down"] {
        s.is(k, "0/yes/1");
    }
    s.is("overdue", "1/yes");
    s.is("boot", "0/yes");
    s.is("change", "1/yes");
    s.says("could not be confirmed");
}

#[test]
fn turning_the_firewall_off_with_a_lapsed_licence_says_it_cannot_be_turned_on_again() {
    let Some(s) = licensed(
        r#"
answer_lapsed expired; $NFT license check
$NFT revert; echo "revert=$?"; echo "protected=$(no_telnet)"
"#,
    ) else {
        return;
    };
    // Turning it off is always possible: it is the way out of a lockout.
    s.is("revert", "0");
    s.is("protected", "no");
    s.says("cannot be loaded again until");
}

#[test]
fn the_console_shows_a_lapse() {
    let Some(s) = licensed(
        r#"
$NFT dashboard 127.0.0.1:8787 >/dev/null 2>&1 & sleep 0.7
seen() { curl -s 127.0.0.1:8787/api/$1; }
echo "quiet=$(seen state | grep -c 'licence for this machine')"
answer_lapsed expired; $NFT license check
echo "shown=$(seen state | grep -c 'licence for this machine has expired')"
seen features | tr '{' '\n' | grep '"licensing"' | grep -o '"status":"[a-z]*"' | sed 's/^/feature=/'
"#,
    ) else {
        return;
    };
    s.is("quiet", "0");
    s.is("shown", "1");
    s.is("feature", "\"status\":\"off\"");
}
