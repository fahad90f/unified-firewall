//! `ufw-nft` on a pretend VPS: real rules, real packets, disposable namespaces.
//!
//! Everything here answers the question a server owner actually has — *after
//! this command, does my site still work and can I still log in?* — by sending
//! traffic, not by reading rules. The lab (`tests/netns/lab.sh`) gives each test
//! its own server, its own internet and its own /etc and /var/lib, so nothing
//! can reach the machine running the tests.
//!
//! Needs root, `nft`, `ip`, `unshare`, `cc` and `python3`. Without them each test says it
//! was skipped; `UFW_NETNS_REQUIRE=1` (set in CI) turns that into a failure.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Build the probe helper once per test run; `Err` says what is missing.
fn netprobe() -> &'static Result<PathBuf, String> {
    static PROBE: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    PROBE.get_or_init(|| {
        let uid = Command::new("id").arg("-u").output();
        if !matches!(uid, Ok(o) if o.stdout == b"0\n") {
            return Err("not root".into());
        }
        for tool in ["nft", "ip", "unshare", "cc", "python3"] {
            let found = Command::new("sh")
                .args(["-c", &format!("command -v {tool}")])
                .output()
                .is_ok_and(|o| o.status.success());
            if !found {
                return Err(format!("`{tool}` not found"));
            }
        }
        let bin = std::env::temp_dir().join(format!("ufw-lab-netprobe-{}", std::process::id()));
        let built = Command::new("cc")
            .arg("-O2")
            .arg("-o")
            .arg(&bin)
            .arg(repo().join("tests/netns/netprobe.c"))
            .status();
        match built {
            Ok(s) if s.success() => Ok(bin),
            _ => Err("could not compile netprobe.c".into()),
        }
    })
}

/// What a lab script printed: `key=value` lines, plus everything verbatim.
struct Seen {
    values: BTreeMap<String, String>,
    all: String,
}

impl Seen {
    #[track_caller]
    fn is(&self, key: &str, want: &str) {
        let got = self.values.get(key).map(String::as_str);
        assert_eq!(got, Some(want), "`{key}`\n--- lab output ---\n{}", self.all);
    }
    #[track_caller]
    fn says(&self, needle: &str) {
        assert!(
            self.all.contains(needle),
            "expected {needle:?} in:\n{}",
            self.all
        );
    }
}

/// Run `script` on the pretend server. `None` means the lab cannot run here.
#[track_caller]
fn lab(script: &str) -> Option<Seen> {
    let probe = match netprobe() {
        Ok(p) => p,
        Err(why) => {
            if std::env::var("UFW_NETNS_REQUIRE").as_deref() == Ok("1") {
                panic!("UFW_NETNS_REQUIRE=1 but the lab cannot run: {why}");
            }
            eprintln!("skipping (UFW_NETNS_REQUIRE unset): {why}");
            return None;
        }
    };
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let file = std::env::temp_dir().join(format!(
        "ufw-lab-{}-{}.sh",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&file, format!("{PRELUDE}\n{script}")).unwrap();
    let out = Command::new(repo().join("tests/netns/lab.sh"))
        .arg(probe)
        .arg(&file)
        .env("NFT", env!("CARGO_BIN_EXE_ufw-nft"))
        .env("POLICIES", repo().join("policies"))
        .env_remove("SSH_CONNECTION")
        .output()
        .expect("running the lab");
    let _ = std::fs::remove_file(&file);
    let all = format!(
        "{}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_ne!(
        out.status.code(),
        Some(70),
        "the lab itself failed to start:\n{all}"
    );
    let values = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Some(Seen { values, all })
}

/// Services on the pretend server and on the internet, and short names for the
/// questions the tests ask.
const PRELUDE: &str = r#"
S=192.0.2.10; CLOUDFLARE=173.245.48.10; VISITOR=203.0.113.50; OWNER=198.51.100.7
for p in 22 80 443 5432; do serve tcp $S $p; done
serve tcp 127.0.0.1 5432
inet "$NETPROBE" serve udp 1.1.1.1 53 &
inet "$NETPROBE" serve udp 9.9.9.9 123 &
inet "$NETPROBE" serve tcp 9.9.9.9 443 &
sleep 0.3
# A real sshd on the pretend server, and `login <cmd>` to run a command over it.
real_sshd() {
  pkill -f 'serve tcp 192.0.2.10 22'; sleep 0.2
  mkdir -p /run/sshd /run/k; chmod 700 /run/k
  ssh-keygen -q -t ed25519 -N '' -f /run/k/host; ssh-keygen -q -t ed25519 -N '' -f /run/k/me
  cp /run/k/me.pub /run/k/authorized; chmod 600 /run/k/authorized
  "$(command -v sshd)" -h /run/k/host -p 22 -o ListenAddress=$S -o PidFile=/run/sshd.pid \
    -o AuthorizedKeysFile=/run/k/authorized -o StrictModes=no -o PermitRootLogin=yes -E /run/sshd.log
  sleep 0.3
}
login() { inet timeout "${T:-10}" ssh -n -i /run/k/me -b $OWNER -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@$S "$@"; }
rules() { nft list table inet ufw 2>/dev/null | grep -c counter || true; }
loaded() { if nft list table inet ufw >/dev/null 2>&1; then echo yes; else echo no; fi; }
"#;

#[test]
fn the_lab_itself_lets_everything_through_without_a_firewall() {
    // The positive control: if this fails, no "blocked" below means anything.
    let Some(s) = lab(r#"
echo "web=$(reach tcp $CLOUDFLARE $S 443)"; echo "direct=$(reach tcp $VISITOR $S 443)"
echo "ssh=$(reach tcp $OWNER $S 22)";       echo "postgres=$(reach tcp $VISITOR $S 5432)"
echo "dns=$(can udp $S 1.1.1.1 53)";        echo "https=$(can tcp $S 9.9.9.9 443)"
"#)
    else {
        return;
    };
    for k in ["web", "direct", "ssh", "postgres", "dns", "https"] {
        s.is(k, "yes");
    }
}

#[test]
fn a_policy_nftables_cannot_express_is_refused_and_the_rules_are_named() {
    // web_server.yaml opens its ports with `allow-inspect` and gates egress on
    // program identity. Neither exists in nftables, so loading it used to block
    // the site, SSH and all outbound traffic while reporting success.
    let Some(s) = lab(r#"
$NFT apply $POLICIES/server/web_server.yaml; echo "exit=$?"
echo "loaded=$(loaded)"; echo "web=$(reach tcp $VISITOR $S 443)"
"#)
    else {
        return;
    };
    s.is("exit", "1");
    s.is("loaded", "no");
    s.is("web", "yes");
    for rule in [
        "allow-web-inbound",
        "resolver-dns",
        "time-sync",
        "web-app-to-database",
        "web-app-to-cache",
        "package-updates",
        "web-attack-ips",
    ] {
        s.says(rule);
    }
    s.says("--packet-only");
}

#[test]
fn packet_only_mode_loads_what_it_can_and_says_what_is_lost() {
    let Some(s) = lab(r#"
$NFT apply $POLICIES/server/web_server.yaml --packet-only; echo "exit=$?"
echo "web=$(reach tcp $VISITOR $S 443)"; echo "mgmt_ssh=$(reach tcp 10.20.0.5 $S 22)"
echo "postgres=$(reach tcp $VISITOR $S 5432)"; echo "https=$(can tcp $S 9.9.9.9 443)"
"#)
    else {
        return;
    };
    s.is("exit", "0");
    s.is("web", "yes");
    // The rate-limited SSH rule must carry a whole session, not one packet.
    s.is("mgmt_ssh", "yes");
    s.is("postgres", "no");
    // "Only program X may" never silently becomes "anyone may".
    s.is("https", "no");
    s.says("allow-web-inbound");
    s.says("without payload inspection");
    s.says("package-updates");
    s.says("BLOCKED");
}

#[test]
fn replies_to_allowed_connections_come_back() {
    // default_deny says `stateful: true` and allows DNS to 1.1.1.1. The query
    // left and the answer was dropped.
    let Some(s) = lab(r#"
$NFT apply $POLICIES/base/default_deny.yaml; echo "exit=$?"
echo "dns=$(can udp $S 1.1.1.1 53)"; echo "ntp_not_listed=$(can udp $S 9.9.9.9 123)"
echo "postgres=$(reach tcp $VISITOR $S 5432)"
# A packet that merely claims to be an answer is not one.
echo "forged_reply=$(reach tcp 1.1.1.1 $S 5432 53)"
"#)
    else {
        return;
    };
    s.is("exit", "0");
    s.is("dns", "yes");
    s.is("ntp_not_listed", "no");
    s.is("postgres", "no");
    s.is("forged_reply", "no");
}

#[test]
fn applying_a_policy_replaces_the_previous_one() {
    // `nft -f` on an existing table appends. The old policy's rules stayed first
    // and kept deciding, so a second `apply` changed nothing but the rule count.
    let Some(s) = lab(r#"
$NFT apply $POLICIES/base/monitor_baseline.yaml >/dev/null; A=$(rules)
$NFT apply $POLICIES/base/monitor_baseline.yaml >/dev/null; B=$(rules)
echo "same=$([ "$A" -gt 0 ] && [ "$A" = "$B" ] && echo yes || echo "$A->$B")"
$NFT apply $POLICIES/base/default_deny.yaml >/dev/null
echo "old_rules_left=$(nft list table inet ufw | grep -c allow-everything-else || true)"
echo "old_audit_left=$(nft list table inet ufw | grep -c audit-external-egress || true)"
"#)
    else {
        return;
    };
    s.is("same", "yes");
    s.is("old_rules_left", "0");
    s.is("old_audit_left", "0");
}

#[test]
fn keeping_a_trial_really_keeps_it() {
    // The old watchdog deleted the table when its timer ended even if the
    // operator had run `apply` to keep it: a firewall that vanished on its own.
    let Some(s) = lab(r#"
$NFT trial $POLICIES/base/default_deny.yaml 2 >/dev/null
$NFT apply $POLICIES/base/default_deny.yaml >/dev/null; sleep 3
echo "after_apply=$(loaded)"
$NFT revert >/dev/null
$NFT trial $POLICIES/base/default_deny.yaml 2 >/dev/null
$NFT confirm; echo "confirm_exit=$?"; sleep 3
echo "after_confirm=$(loaded)"
$NFT confirm; echo "nothing_pending=$?"
"#)
    else {
        return;
    };
    s.is("after_apply", "yes");
    s.is("confirm_exit", "0");
    s.is("after_confirm", "yes");
    s.is("nothing_pending", "1");
}

#[test]
fn an_expired_trial_restores_the_policy_that_was_there_before() {
    // Reverting a trial used to delete the table, so trying a stricter policy
    // for a minute ended with no firewall at all — and nothing to restore at boot.
    let Some(s) = lab(r#"
$NFT apply $POLICIES/base/monitor_baseline.yaml >/dev/null; A=$(rules)
$NFT trial $POLICIES/base/default_deny.yaml 1 >/dev/null
echo "during=$(nft list table inet ufw | grep -c 'policy drop' || true)"
sleep 2.5
echo "restored=$([ "$(rules)" = "$A" ] && echo yes || echo "$(rules) of $A")"
echo "drop_left=$(nft list table inet ufw | grep -c 'policy drop' || true)"
nft delete table inet ufw; $NFT boot-apply $POLICIES/base/default_allow.yaml
"#)
    else {
        return;
    };
    s.is("during", "2");
    s.is("restored", "yes");
    s.is("drop_left", "0");
    s.says("monitor_baseline.yaml");
}

#[test]
fn a_reboot_during_a_trial_brings_back_the_confirmed_policy() {
    let Some(s) = lab(r#"
$NFT apply $POLICIES/base/monitor_baseline.yaml >/dev/null
$NFT trial $POLICIES/base/default_deny.yaml 600 >/dev/null
nft delete table inet ufw                       # what a reboot does to the rules
$NFT boot-apply $POLICIES/base/default_allow.yaml
echo "drop=$(nft list table inet ufw | grep -c 'policy drop' || true)"
"#)
    else {
        return;
    };
    s.is("drop", "0");
    s.says("monitor_baseline.yaml");
}

#[test]
fn a_policy_that_would_cut_the_current_ssh_client_is_refused() {
    let Some(s) = lab(r#"
export SSH_CONNECTION="$OWNER 50022 $S 22"
$NFT apply $POLICIES/base/default_deny.yaml; echo "apply=$?"; echo "loaded=$(loaded)"
$NFT trial $POLICIES/base/default_deny.yaml 60; echo "trial=$?"; echo "loaded2=$(loaded)"
# Allowed only from the management network, and the owner is not on it.
$NFT apply $POLICIES/server/web_server.yaml --packet-only; echo "po=$?"; echo "loaded3=$(loaded)"
"#)
    else {
        return;
    };
    s.is("apply", "1");
    s.is("loaded", "no");
    s.is("trial", "1");
    s.is("loaded2", "no");
    s.is("po", "1");
    s.is("loaded3", "no");
    s.says("198.51.100.7");
    s.says("port 22");
}

#[test]
fn sudo_hiding_the_ssh_variables_does_not_hide_the_session() {
    // sudo's default env_reset removes SSH_CONNECTION, which is how nearly every
    // real invocation runs. The parent shell still has it.
    let Some(s) = lab(r#"
SSH_CONNECTION="$OWNER 50022 $S 22" sh -c "env -i PATH=\"\$PATH\" $NFT apply $POLICIES/base/default_deny.yaml; echo exit=\$?"
echo "loaded=$(loaded)"
"#)
    else {
        return;
    };
    s.is("exit", "1");
    s.is("loaded", "no");
}

/// Whether the lab can run a real SSH login. CI installs both programs.
#[track_caller]
fn have_ssh() -> bool {
    let found = Command::new("sh")
        .args(["-c", "command -v sshd && command -v ssh"])
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(
        found || std::env::var("UFW_NETNS_REQUIRE").as_deref() != Ok("1"),
        "UFW_NETNS_REQUIRE=1 but ssh and sshd are not installed"
    );
    found
}

#[test]
fn an_established_ssh_login_is_protected_even_without_any_variable() {
    if !have_ssh() {
        return;
    }
    // tmux, screen and `at` jobs have no SSH parent at all. A live connection to
    // sshd is evidence enough that someone is administering the box remotely.
    let Some(s) = lab(r#"
real_sshd; login sleep 3 & sleep 1
$NFT apply $POLICIES/base/default_deny.yaml; echo "exit=$?"; echo "loaded=$(loaded)"
"#)
    else {
        return;
    };
    s.is("exit", "1");
    s.is("loaded", "no");
    s.says("198.51.100.7");
}

#[test]
fn a_connection_where_only_the_server_speaks_carries_on() {
    // A download, server-sent events, or SSH while a command prints. Without
    // tracking beforehand the kernel takes the server's next packet for a new
    // outbound connection and drops it, until the client happens to speak.
    let Some(s) = lab(r#"
serve_ticks() { python3 -c "
import socket,time
l=socket.create_server(('$S',8443)); c,_=l.accept()
for i in range(60): c.send(b'x'); time.sleep(0.1)"; }
sed 's/web: \[80, 443\]/web: [80, 443, 8443]/' $POLICIES/server/web_server_behind_proxy.yaml > /run/p.yaml
serve_ticks & sleep 0.4
inet python3 -c "
import socket,time
s=socket.create_connection(('$S',8443),source_address=('$CLOUDFLARE',0)); s.settimeout(2.5); t=time.time()
try:
    while s.recv(1): last=time.time()-t
except OSError: pass
print('ticks_after=' + ('yes' if last > 4 else 'stopped at %.1fs' % last), flush=True)" &
C=$!; sleep 1; $NFT apply /run/p.yaml >/dev/null; wait $C
echo "left_behind=$(nft list tables | grep -vc 'inet ufw$')"
"#)
    else {
        return;
    };
    s.is("ticks_after", "yes");
    s.is("left_behind", "0");
}

#[test]
fn the_ssh_session_that_applies_the_policy_survives_it() {
    if !have_ssh() {
        return;
    }
    // Nothing tracked connections before, so the kernel meets this session in the
    // middle. The client is silent (`-n`): if the server's own output were
    // dropped, the operator would sit in front of a frozen terminal and never
    // read that they have two minutes to confirm.
    let Some(s) = lab(r#"
real_sshd
T=6 login "$NFT apply $POLICIES/server/web_server_behind_proxy.yaml; echo over_ssh=\$?; sleep 1; echo later=yes"
echo "second_login=$(T=6 login echo yes)"
echo "confirm=$(T=6 login "$NFT confirm" >/dev/null && echo yes || echo no)"
"#)
    else {
        return;
    };
    s.is("over_ssh", "0");
    s.is("later", "yes");
    s.is("second_login", "yes");
    s.is("confirm", "yes");
    s.says("ON TRIAL");
}

#[test]
fn over_ssh_a_default_drop_policy_waits_for_confirmation() {
    let Some(s) = lab(r#"
export SSH_CONNECTION="$OWNER 50022 $S 22"
P=$POLICIES/server/web_server_behind_proxy.yaml
$NFT apply $P --confirm-within 2; echo "exit=$?"
echo "on_trial=$(loaded)"; sleep 3.2; echo "unconfirmed=$(loaded)"
$NFT apply $P --confirm-within 2 >/dev/null; $NFT confirm; sleep 3.2; echo "confirmed=$(loaded)"
"#)
    else {
        return;
    };
    s.is("exit", "0");
    s.is("on_trial", "yes");
    s.is("unconfirmed", "no");
    s.is("confirmed", "yes");
    s.says("ufw-nft confirm");
}

#[test]
fn the_behind_proxy_policy_protects_a_real_web_server() {
    let Some(s) = lab(r#"
export SSH_CONNECTION="$OWNER 50022 $S 22"
$NFT apply $POLICIES/server/web_server_behind_proxy.yaml; echo "exit=$?"
$NFT confirm >/dev/null
echo "proxy_https=$(reach tcp $CLOUDFLARE $S 443)"; echo "proxy_http=$(reach tcp $CLOUDFLARE $S 80)"
echo "direct_https=$(reach tcp $VISITOR $S 443)";   echo "direct_http=$(reach tcp $VISITOR $S 80)"
echo "ssh=$(reach tcp $OWNER $S 22)"
echo "dns=$(can udp $S 1.1.1.1 53)"; echo "ntp=$(can udp $S 9.9.9.9 123)"; echo "https=$(can tcp $S 9.9.9.9 443)"
echo "local_db=$(can tcp 127.0.0.1 127.0.0.1 5432)"; echo "local_db_public_ip=$(can tcp $S $S 5432)"
echo "db_direct=$(reach tcp $VISITOR $S 5432)";     echo "db_from_proxy=$(reach tcp $CLOUDFLARE $S 5432)"
# Ports a stateless ruleset would have to trust as "replies".
for sp in 53 80 123 443; do echo "db_from_port_$sp=$(reach tcp $VISITOR $S 5432 $sp)"; done
"#)
    else {
        return;
    };
    s.is("exit", "0");
    for k in [
        "proxy_https",
        "proxy_http",
        "ssh",
        "dns",
        "ntp",
        "https",
        "local_db",
        "local_db_public_ip",
    ] {
        s.is(k, "yes");
    }
    for k in [
        "direct_https",
        "direct_http",
        "db_direct",
        "db_from_proxy",
        "db_from_port_53",
        "db_from_port_80",
        "db_from_port_123",
        "db_from_port_443",
    ] {
        s.is(k, "no");
    }
}

#[test]
fn an_ssh_flood_from_one_address_does_not_lock_out_another() {
    // A single shared limit is a lockout anyone on the internet can trigger:
    // spend the budget and the owner cannot connect. The limit is per source.
    let Some(s) = lab(r#"
$NFT apply $POLICIES/server/web_server_behind_proxy.yaml >/dev/null
n=0; for i in $(seq 1 25); do
  timeout 0.3 ip netns exec internet "$NETPROBE" talk tcp $VISITOR $S 22 && n=$((n+1)); done
echo "flood_capped=$([ $n -lt 25 ] && [ $n -gt 0 ] && echo yes || echo "$n of 25 got in")"
echo "owner=$(reach tcp $OWNER $S 22)"
"#)
    else {
        return;
    };
    s.is("flood_capped", "yes");
    s.is("owner", "yes");
}
