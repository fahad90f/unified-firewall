//! What a policy stops on the way out, said before it does, and the rules of
//! this one host, which live in a file of their own.
//!
//! The case behind it: a server that fetches its code from git over SSH, and a
//! policy that lets out nothing but the web. The first deploy after `apply`
//! failed, and nothing had said so.

mod lab;
use lab::lab;

const PROXY: &str = "$POLICIES/server/web_server_behind_proxy.yaml";

/// A git server on the internet, a program of `daemon` that is connected to it,
/// and one that is connected to an HTTPS server.
const GIT: &str = r#"
inet "$NETPROBE" serve tcp 9.9.9.9 22 &
inet "$NETPROBE" serve tcp 1.1.1.1 2222 &
sleep 0.2
hold() { # hold <user> <address> <port>
  python3 -c '
import os, pwd, socket, sys, time
os.setuid(pwd.getpwnam(sys.argv[1]).pw_uid)
s = socket.create_connection((sys.argv[2], int(sys.argv[3])), 5)
time.sleep(30)' "$@" &
  sleep 0.4
}
LOCAL=/etc/unified-firewall/local-rules.yaml
mkdir -p /etc/unified-firewall; rm -f $LOCAL
"#;

#[test]
fn open_connections_that_a_policy_would_stop_are_listed() {
    let Some(s) = lab(&format!(
        r#"{GIT}
hold daemon 9.9.9.9 22; hold daemon 9.9.9.9 443
$NFT check {PROXY} > /run/out; cat /run/out
echo "listed=$(grep -c '9.9.9.9 port 22/tcp' /run/out)"
echo "allowed_one_listed=$(grep -c '9.9.9.9 port 443/tcp' /run/out)"
$NFT check $POLICIES/base/monitor_baseline.yaml | grep -c 'would stop' | sed 's/^/open_policy=/'
$NFT apply {PROXY} > /run/out; echo "apply_says=$(grep -c '9.9.9.9 port 22/tcp' /run/out)"
echo "real=$(can tcp $S 9.9.9.9 22) $(can tcp $S 9.9.9.9 443)"
"#
    )) else {
        return;
    };
    s.is("listed", "1");
    s.is("allowed_one_listed", "0");
    s.is("open_policy", "0");
    s.is("apply_says", "1");
    s.is("real", "no yes");
    // Who it is, so that the operator knows whether it matters.
    let line = s.all.lines().find(|l| l.contains("9.9.9.9 port 22/tcp"));
    let line = line.unwrap();
    assert!(
        line.contains("python3") && line.contains("daemon"),
        "{line}"
    );
    s.says("/etc/unified-firewall/local-rules.yaml");
}

#[test]
fn git_remotes_over_ssh_are_found_where_the_operator_says() {
    let Some(s) = lab(&format!(
        r#"{GIT}
repo() {{ mkdir -p "$1/.git"; printf '[core]\n\tbare = false\n[remote "origin"]\n\turl = %s\n' "$2" > "$1/.git/config"; }}
repo /run/srv/site git@9.9.9.9:me/site.git
repo /run/srv/apps/bot ssh://git@1.1.1.1:2222/me/bot.git
repo /run/srv/apps/shop https://9.9.9.9/me/shop.git
repo /run/srv/apps/shop/node_modules/x git@198.51.100.7:not/ours.git
$NFT check {PROXY} --git-in /run/srv > /run/out; echo "exit=$?"; cat /run/out
echo "others=$(grep -cE 'shop|not/ours' /run/out)"
$NFT check {PROXY} | grep -c -- '--git-in' | sed 's/^/hint=/'
$NFT check {PROXY} --git-in /run/nowhere; echo "missing_folder=$?"
printf 'version: 1\nrules:\n  - id: git\n    layer: packet\n    direction: outbound\n    action: allow\n    protocol: tcp\n    destination:\n      ports: [22]\n' > $LOCAL
$NFT check {PROXY} --git-in /run/srv > /run/out
echo "after_rule=$(grep -c 'git@9.9.9.9:me/site.git' /run/out) $(grep -c 'me/bot.git' /run/out)"
"#
    )) else {
        return;
    };
    s.is("exit", "0");
    s.says("/run/srv/site");
    s.says("git@9.9.9.9:me/site.git");
    s.says("/run/srv/apps/bot");
    s.is("others", "0");
    s.is("hint", "1");
    s.is("missing_folder", "1");
    s.is("after_rule", "0 1");
}

#[test]
fn rules_of_this_host_live_in_a_file_of_their_own() {
    let Some(s) = lab(&format!(
        r#"{GIT}
$NFT apply {PROXY} --confirm-within 60 >/dev/null; $NFT confirm >/dev/null
echo "without=$(can tcp $S 9.9.9.9 22)"
cat > $LOCAL <<'Y'
version: 1
port_groups:
  ssh: [2200]        # instead of the policy's 22
  shh: [2201]        # a misspelt one is mentioned
rules:
  - id: allow-git-over-ssh
    description: "Deploys fetch the code from here"
    priority: 230
    layer: packet
    direction: outbound
    action: allow
    protocol: tcp
    destination:
      ports: [22]
Y
serve tcp $S 2200; sleep 0.2
$NFT apply {PROXY} --confirm-within 60; echo "exit=$?"; $NFT confirm >/dev/null
echo "with=$(can tcp $S 9.9.9.9 22)"
echo "ssh_port=$(reach tcp $OWNER $S 2200) $(reach tcp $OWNER $S 22)"
echo "web=$(reach tcp $CLOUDFLARE $S 443) $(reach tcp $VISITOR $S 443)"
# The policy file is replaced by an upgrade, and the host starts again.
nft delete table inet ufw; $NFT boot-apply $POLICIES/base/monitor_baseline.yaml >/dev/null
echo "after_boot=$(can tcp $S 9.9.9.9 22) $(reach tcp $OWNER $S 2200)"
"#
    )) else {
        return;
    };
    s.is("without", "no");
    s.is("exit", "0");
    s.is("with", "yes");
    s.is("ssh_port", "yes no");
    s.is("web", "yes no");
    s.is("after_boot", "yes yes");
    s.says("with your own rules from /etc/unified-firewall/local-rules.yaml");
    s.says("note: in `/etc/unified-firewall/local-rules.yaml`: port group `shh`");
}

#[test]
fn a_mistake_in_that_file_stops_apply_and_not_the_next_boot() {
    let Some(s) = lab(&format!(
        r#"{GIT}
printf 'version: 1\n' > $LOCAL
$NFT apply {PROXY} --confirm-within 60 >/dev/null; $NFT confirm >/dev/null; A=$(rules)
printf 'version: 1\nrules:\n  - id: x\n    layer: packet\n    action: alow\n' > $LOCAL
$NFT apply {PROXY}; echo "exit=$?"; echo "unchanged=$([ "$A" = "$(rules)" ] && echo yes)"
printf 'version: 1\nrules:\n  - id x\n' > $LOCAL
$NFT check {PROXY}; echo "broken=$?"
nft delete table inet ufw; $NFT boot-apply $POLICIES/base/monitor_baseline.yaml >/dev/null
echo "boot=$([ "$A" = "$(rules)" ] && echo yes) $(reach tcp $VISITOR $S 5432)"
# The same on a host that has no record of what was loaded.
nft delete table inet ufw; rm /var/lib/unified-firewall/ufw-nft-state.json
$NFT boot-apply {PROXY} >/dev/null
echo "first_boot=$(reach tcp $CLOUDFLARE $S 443) $(reach tcp $VISITOR $S 5432)"
"#
    )) else {
        return;
    };
    s.is("exit", "1");
    s.is("unchanged", "yes");
    s.is("broken", "1");
    s.is("boot", "yes no");
    s.is("first_boot", "yes no");
    s.says("loading without your own rules");
    s.says("in `/etc/unified-firewall/local-rules.yaml`");
    s.says("alow");
}

#[test]
fn the_shipped_file_changes_nothing_until_it_is_edited() {
    let Some(s) = lab(&format!(
        r#"{GIT}
SHIPPED=$POLICIES/../build/linux/local-rules.yaml
for p in base/default_deny base/monitor_baseline server/web_server_behind_proxy hardening/airgapped; do
  rm -f $LOCAL; $NFT render $POLICIES/$p.yaml --packet-only > /run/a; [ -s /run/a ] || echo "empty=$p"
  cp $SHIPPED $LOCAL; $NFT render $POLICIES/$p.yaml --packet-only > /run/b
  cmp /run/a /run/b && echo "same_$(basename $p)=yes"
done
# The example in it, with its comment signs taken away, is a rule that works.
sed -n '/BEGIN git/,/END git/p' $SHIPPED | grep -v 'git --' | sed 's/^# //' > /run/example
(echo 'version: 1'; echo 'rules:'; cat /run/example) > $LOCAL
$NFT apply {PROXY} --confirm-within 60 >/dev/null; echo "example=$? $(can tcp $S 9.9.9.9 22)"
"#
    )) else {
        return;
    };
    assert!(!s.values.contains_key("empty"), "{}", s.all);
    for p in [
        "default_deny",
        "monitor_baseline",
        "web_server_behind_proxy",
        "airgapped",
    ] {
        s.is(&format!("same_{p}"), "yes");
    }
    s.is("example", "0 yes");
}

/// The server sends no pings, and the example in local-rules.yaml lets root do it.
#[test]
fn the_documented_rule_for_ping_works() {
    let Some(s) = lab(r#"
cat > /run/ping.py <<'P'
import os, socket, sys
# The kind of socket that needs no privilege.
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP); s.settimeout(1)
try: s.sendto(b'\x08\0\0\0\0\0\0\1stolen data', (sys.argv[1], 0)); s.recv(100); print('yes')
except OSError: print('no')
P
echo "0 2147483647" > /proc/sys/net/ipv4/ping_group_range
anybody() { setpriv --reuid=7001 --regid=7001 --clear-groups python3 /run/ping.py $UP; }
echo "before=$(python3 /run/ping.py $UP) $(anybody)"
LOCAL=/etc/unified-firewall/local-rules.yaml; mkdir -p /etc/unified-firewall; rm -f $LOCAL
$NFT apply $POLICIES/server/web_server_behind_proxy.yaml >/dev/null
echo "shipped=$(python3 /run/ping.py $UP) $(anybody)"
{ echo 'version: 1'; echo 'rules:'
  sed -n '/BEGIN ping/,/END ping/p' $POLICIES/../build/linux/local-rules.yaml | grep -v 'ping --' | sed 's/^# \{0,1\}//'; } > $LOCAL
$NFT apply $POLICIES/server/web_server_behind_proxy.yaml > /run/out 2>&1; echo "apply=$?"; cat /run/out
echo "example=$(python3 /run/ping.py $UP) $(anybody)"
"#)
    else {
        return;
    };
    s.is("before", "yes yes");
    s.is("shipped", "no no");
    s.is("apply", "0");
    s.is("example", "yes no");
}
