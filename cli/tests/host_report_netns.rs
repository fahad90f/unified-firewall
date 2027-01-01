//! `check` and `apply` say what a policy changes on this host before it does.
//!
//! What is printed is compared with what actually gets through, on the pretend
//! server of `tests/netns/lab.sh`. `tests/container/install.sh` does the same
//! next to a real ufw and a real fail2ban.

mod lab;
use lab::{lab, Seen};

/// The words in the row for `port`, without the program's name: "now | after".
#[track_caller]
fn row(s: &Seen, port: &str) -> String {
    let line = s.all.lines().find(|l| l.trim_start().starts_with(port));
    let line = line.unwrap_or_else(|| panic!("no row for {port}:\n{}", s.all));
    let cells: Vec<&str> = line
        .split("  ")
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .collect();
    cells[2..].join(" | ")
}

const PROXY: &str = "$POLICIES/server/web_server_behind_proxy.yaml";

#[test]
fn the_report_agrees_with_what_gets_through() {
    let Some(s) = lab(&format!(
        r#"
$NFT check {PROXY}; echo "exit=$?"; echo "loaded=$(loaded)"
$NFT apply {PROXY} --confirm-within 60 >/dev/null
for p in 22 443 5432; do
  echo "real_$p=$(reach tcp $VISITOR $S $p) $(reach tcp $CLOUDFLARE $S $p)"
done
"#
    )) else {
        return;
    };
    s.is("exit", "0");
    s.is("loaded", "no");
    s.is("real_22", "yes yes");
    s.is("real_443", "no yes");
    s.is("real_5432", "no no");
    assert_eq!(
        row(&s, "22/tcp"),
        "anyone | anyone, at most 10 new connections a minute per address"
    );
    let web = row(&s, "443/tcp");
    assert!(
        web.starts_with("anyone | only 104.16.0.0/13, ") && web.ends_with(" more networks"),
        "{web}"
    );
    assert_eq!(row(&s, "5432/tcp"), "anyone | nobody");
    s.says("Outgoing connections now: anywhere. Afterwards: only to ports 53 80 123 443.");
    // 5432 is also served on 127.0.0.1. That one is nobody's business.
    assert_eq!(s.all.matches("5432/tcp").count(), 1, "{}", s.all);
}

#[test]
fn the_report_starts_from_the_rules_that_are_loaded() {
    let Some(s) = lab(&format!(
        r#"
$NFT apply {PROXY} --confirm-within 60 >/dev/null; $NFT confirm >/dev/null
$NFT check $POLICIES/base/monitor_baseline.yaml
"#
    )) else {
        return;
    };
    assert_eq!(row(&s, "5432/tcp"), "nobody | anyone");
    assert!(row(&s, "443/tcp").starts_with("only "), "{}", s.all);
    // That policy has a limit for SSH, and then allows what exceeds it.
    assert_eq!(
        row(&s, "22/tcp"),
        "anyone, at most 10 new connections a minute per address | anyone"
    );
}

#[test]
fn other_firewalls_are_named_counted_and_left_alone() {
    // ufw's own files, and the rules it would make of them.
    let Some(s) = lab(&format!(
        r#"
mkdir -p /etc/ufw /etc/default /run/fail2ban; : > /run/fail2ban/fail2ban.sock
echo 'ENABLED=yes' > /etc/ufw/ufw.conf
echo 'DEFAULT_INPUT_POLICY="DROP"' > /etc/default/ufw
cat > /etc/ufw/user.rules <<'U'
*filter
### tuple ### limit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow tcp 80,8080:8090 0.0.0.0/0 any 0.0.0.0/0 Some%20App - in comment=c3a9
### tuple ### deny any 5432 0.0.0.0/0 any 203.0.113.0/24 in
### tuple ### allow tcp 5432 0.0.0.0/0 any 10.20.0.0/16 in_srv0
### tuple ### route:allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 in
COMMIT
U
nft -f - <<'N'
table ip filter {{
  chain ufw-user-input {{
    tcp dport {{ 22, 80, 8080-8090 }} accept
    ip saddr 203.0.113.0/24 tcp dport 5432 drop
    iifname "srv0" ip saddr 10.20.0.0/16 tcp dport 5432 accept
  }}
  chain INPUT {{ type filter hook input priority 0; policy drop;
    iifname "lo" accept
    ct state established accept
    jump ufw-user-input
  }}
}}
table inet shop {{
  chain pre {{
    type nat hook prerouting priority -100;
    tcp dport 5433 dnat ip to 172.17.0.2:5432
  }}
}}
table inet f2b-table {{
  set banned {{ type ipv4_addr; }}
}}
N
others() {{ nft list table ip filter; nft list table inet shop; nft list table inet f2b-table; }}
others > /run/before
$NFT check {PROXY}
echo "real_now=$(reach tcp $VISITOR $S 80) $(reach tcp $VISITOR $S 443) $(reach tcp 10.20.0.5 $S 5432) $(reach tcp $VISITOR $S 5432)"
$NFT apply {PROXY} --confirm-within 60 >/dev/null
echo "real_after=$(reach tcp $CLOUDFLARE $S 80) $(reach tcp $CLOUDFLARE $S 443) $(reach tcp 10.20.0.5 $S 5432)"
$NFT confirm >/dev/null; $NFT revert >/dev/null
others | cmp - /run/before && echo "untouched=yes"
"#
    )) else {
        return;
    };
    s.is("real_now", "yes no yes no");
    s.is("real_after", "yes no no");
    s.is("untouched", "yes");
    assert!(row(&s, "80/tcp").starts_with("anyone | only "), "{}", s.all);
    assert_eq!(row(&s, "443/tcp"), "nobody (ufw) | nobody (ufw)");
    assert_eq!(row(&s, "5432/tcp"), "only 10.20.0.0/16 | nobody");
    s.says("sudo ufw allow 443/tcp");
    s.says("fail2ban");
    s.says("inet shop");
    s.says("cannot open a port that another firewall drops");
    s.says("forwarded to another machine or container");
}

#[test]
fn nobody_is_advised_to_open_a_database() {
    let Some(s) = lab(r#"
mkdir -p /etc/ufw /etc/default
echo 'ENABLED=yes' > /etc/ufw/ufw.conf; : > /etc/ufw/user.rules
echo 'DEFAULT_INPUT_POLICY="DROP"' > /etc/default/ufw
nft add table inet ufw_failsafe
$NFT check $POLICIES/base/monitor_baseline.yaml
"#)
    else {
        return;
    };
    assert_eq!(row(&s, "5432/tcp"), "nobody (ufw) | nobody (ufw)");
    assert!(!s.all.contains("ufw allow"), "{}", s.all);
    s.says("the daemon's emergency barrier is up");
}

#[test]
fn apply_prints_the_report_before_it_loads_anything() {
    let Some(s) = lab(&format!(
        r#"
$NFT apply {PROXY} --confirm-within 60
"#
    )) else {
        return;
    };
    let at = |needle: &str| s.all.find(needle).unwrap_or_else(|| panic!("{}", s.all));
    assert!(at("5432/tcp") < at("checks passed; loading"), "{}", s.all);
}
