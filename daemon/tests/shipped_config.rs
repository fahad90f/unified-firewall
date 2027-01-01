//! The daemon configurations our installers write, read by the daemon's parser.

use ufw_daemon::config::Config;

#[path = "../../cli/tests/lab/mod.rs"]
mod lab;

/// The text of the first here-document in `script` that contains `[daemon]`.
fn daemon_toml(script: &str) -> String {
    let path = format!("{}/../{script}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let Some((_, end)) = line.split_once("<<") else {
            continue;
        };
        let end = end.trim_matches(['-', '\'', '"', ' ']).to_string();
        let doc: Vec<&str> = lines.by_ref().take_while(|l| *l != end).collect();
        if doc.contains(&"[daemon]") {
            return doc.join("\n");
        }
    }
    panic!("{script} writes no daemon configuration");
}

#[test]
fn no_installer_ships_a_fleet_key_everyone_knows() {
    for script in [
        "install.sh",
        "build/linux/build-deb.sh",
        "build/linux/package.sh",
    ] {
        let config =
            Config::parse(&daemon_toml(script)).unwrap_or_else(|e| panic!("{script}: {e:?}"));
        assert_eq!(config.api.fleet_secret, None, "{script}");
        assert_eq!(config.api.fleet_key(), None, "{script}");
    }
}

#[test]
fn the_key_older_installers_wrote_does_not_turn_the_fleet_on() {
    let old = "[api]\nfleet_secret = \"CHANGE-ME-before-fleet-use-0000000000000000\"\n";
    let config = Config::parse(old).unwrap();
    assert!(
        config.api.fleet_secret.is_some(),
        "still there to warn about"
    );
    assert_eq!(config.api.fleet_key(), None);

    let own = "[api]\nfleet_secret = \"0123456789abcdef0123456789abcdef\"\n";
    assert!(Config::parse(own).unwrap().api.fleet_key().is_some());
}

/// A WAF that nothing is sent through protects nothing, and one whose status is
/// "running" suggests the opposite.
#[test]
fn no_installer_starts_the_waf_by_itself() {
    for script in ["install.sh", "build/linux/build-deb.sh"] {
        let path = format!("{}/../{script}", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path).unwrap();
        for line in text.lines().map(str::trim) {
            let services = line.starts_with("for s in ") && line.contains("ufw-waf");
            let starts = services && line.contains("firewall-policy ufw-daemon");
            assert!(!starts, "{script}: {line}");
            let direct = line.contains("enable --now ufw-waf") && !line.starts_with(['#', 'e']);
            // The one exception: a web server that already sends requests to it.
            if direct {
                let before = &text[..text.find(line).unwrap()];
                assert!(
                    before.rfind("grep -rqs ':8443'") > before.rfind("\nif "),
                    "{script}: {line}"
                );
            }
        }
    }
}

/// Start the daemon with the configuration `script` installs, on a server
/// without the kernel module, and see who can still reach the web server.
fn with_shipped_daemon(script: &str, mode: &str, before: &str) -> Option<lab::Seen> {
    let config = daemon_toml(script)
        .replace("mode = \"monitor\"", &format!("mode = \"{mode}\""))
        .replace("$DAEMON_POLICY", "/run/p")
        .replace("$SIG_DST", "/run/sig");
    lab::lab(&format!(
        r#"
mkdir -p /run/p /run/sig; cp $POLICIES/base/monitor_baseline.yaml /run/p/
cat > /run/daemon.toml <<'TOML'
{config}
TOML
sed -i 's|/etc/unified-firewall/policies/daemon|/run/p|; s|/etc/unified-firewall/sig-rules|/run/sig|' /run/daemon.toml
{before}
"$UFWD" --config /run/daemon.toml >/run/ufwd.log 2>&1 &
# It answers questions once it has settled how to go on without the module.
for _ in $(seq 100); do ss -ltn | grep -q 127.0.0.1:9600 && break; sleep 0.1; done
echo "running=$(if kill -0 $!; then echo yes; else echo no; fi)"
echo "barrier=$(if nft list table inet ufw_failsafe >/dev/null 2>&1; then echo yes; else echo no; fi)"
echo "site=$(reach tcp $CLOUDFLARE $S 443)"
echo "ssh=$(reach tcp $OWNER $S 22)"
echo "out=$(can tcp $S 9.9.9.9 443)"
tail -5 /run/ufwd.log
"#
    ))
}

/// A policy that `ufw-nft` loaded, as far as the daemon can tell.
const A_POLICY: &str = "nft 'add table inet ufw'";

#[test]
fn watching_never_cuts_the_server_off() {
    let mut cases = Vec::new();
    for script in ["install.sh", "build/linux/build-deb.sh"] {
        for before in ["", A_POLICY] {
            cases.push((script, before));
        }
    }
    std::thread::scope(|t| {
        for (script, before) in cases {
            t.spawn(move || {
                let Some(s) = with_shipped_daemon(script, "monitor", before) else {
                    return;
                };
                s.is("running", "yes");
                s.is("barrier", "no");
                s.is("site", "yes");
                s.is("out", "yes");
            });
        }
    });
}

#[test]
fn a_daemon_told_to_enforce_leaves_a_loaded_policy_alone() {
    let Some(s) = with_shipped_daemon("install.sh", "enforce", A_POLICY) else {
        return;
    };
    s.is("running", "yes");
    s.is("barrier", "no");
    s.is("site", "yes");
    s.is("out", "yes");
}

/// The barrier itself stays: told to enforce, and nothing there that does.
#[test]
fn a_daemon_told_to_enforce_closes_a_server_without_any_rules() {
    let Some(s) = with_shipped_daemon("install.sh", "enforce", "") else {
        return;
    };
    s.is("running", "yes");
    s.is("barrier", "yes");
    s.is("site", "no");
    s.is("ssh", "yes");
}

/// Earlier versions put the barrier up while only watching. Starting the new
/// one is enough to get the server back.
#[test]
fn a_barrier_that_is_no_longer_called_for_is_taken_down() {
    let old = "nft 'table inet ufw_failsafe { chain input { type filter hook input priority -300; policy drop; }; }'";
    let Some(s) = with_shipped_daemon("install.sh", "monitor", old) else {
        return;
    };
    s.is("barrier", "no");
    s.is("site", "yes");
}
