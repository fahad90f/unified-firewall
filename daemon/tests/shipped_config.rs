//! The daemon configurations our installers write, read by the daemon's parser.

use ufw_daemon::config::Config;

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
