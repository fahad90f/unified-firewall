//! Learning mode: write down which user connects where, and propose rules.
//!
//! The record is a set in a table of its own, `inet ufw_learn`, filled by the
//! kernel for every new connection that leaves this host. That table accepts
//! everything and has no rule that could do otherwise, so learning can not stop
//! a connection, and it sees what the loaded policy then blocks as well.
//!
//! Nothing here loads or writes a rule. `propose` prints a file, and the operator
//! decides what becomes of it: what an application did this week includes what an
//! intruder did this week.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use crate::outgoing::{self, Account};
use crate::{is_missing_table, nft_pipe, nft_run, with_root_hint, LOCAL_RULES};

/// Before every other table's rules, so that an attempt counts even if the policy
/// stops it. Loopback is left out: nothing there leaves the host. When a set is
/// full, the kernel stops adding and the connection goes on.
const TABLE: &str = "\
add table inet ufw_learn
delete table inet ufw_learn
table inet ufw_learn {
    set seen_v4 {
        type uid . ipv4_addr . inet_proto . inet_service
        size 32768
        flags dynamic
    }
    set seen_v6 {
        type uid . ipv6_addr . inet_proto . inet_service
        size 32768
        flags dynamic
    }
    chain output {
        type filter hook output priority -10; policy accept;
        oifname \"lo\" accept
        ct state new meta l4proto { tcp, udp } add @seen_v4 { meta skuid . ip daddr . meta l4proto . th dport }
        ct state new meta l4proto { tcp, udp } add @seen_v6 { meta skuid . ip6 daddr . meta l4proto . th dport }
    }
}
";

/// Its time stamp says since when. Gone after a restart, as the record is.
const STARTED: &str = "/run/unified-firewall-learning";

const USAGE: &str =
    "usage: ufw-nft learn start      record which user connects where (blocks nothing)
       ufw-nft learn show       what was seen so far
       ufw-nft learn propose    print rules made from it, for you to review
       ufw-nft learn stop       stop, and forget what was seen";

pub fn cmd_learn(args: &[String]) -> Result<(), String> {
    match args {
        [a] if a == "start" => start(),
        [a] if a == "show" => {
            print!("{}", show(&seen()?, &outgoing::accounts()));
            Ok(())
        }
        [a] if a == "propose" => propose(),
        [a] if a == "stop" => stop(),
        _ => Err(USAGE.into()),
    }
}

fn start() -> Result<(), String> {
    if nft_run(&["list", "table", "inet", "ufw_learn"])?
        .status
        .success()
    {
        println!("Already learning, since {}.", since());
        return Ok(());
    }
    nft_pipe(TABLE, false)?;
    let _ = std::fs::write(STARTED, "");
    println!(
        "Learning. Every new connection that leaves this server is noted with its user.\n\
         Nothing is blocked, and no rule changes.\n\n  \
         Let it run while everything happens that normally happens here: a deploy, a\n  \
         certificate renewal, package updates, a backup. A restart ends it and forgets\n  \
         what was seen.\n\n  \
         so far:            sudo firewall learn show\n  \
         rules to review:   sudo firewall learn propose\n  \
         stop:              sudo firewall learn stop"
    );
    Ok(())
}

fn stop() -> Result<(), String> {
    let out = nft_run(&["delete", "table", "inet", "ufw_learn"])?;
    let err = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && !is_missing_table(&err) {
        return Err(with_root_hint(err.trim()));
    }
    let _ = std::fs::remove_file(STARTED);
    println!("Not learning any more. What was seen is forgotten; the loaded policy is unchanged.");
    Ok(())
}

fn since() -> String {
    let ago = std::fs::metadata(STARTED)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .map(|d: Duration| d.as_secs());
    match ago {
        None => "an unknown time".into(),
        Some(s) if s < 7200 => format!("{} minutes ago", s / 60),
        Some(s) if s < 172_800 => format!("{} hours ago", s / 3600),
        Some(s) => format!("{} days ago", s / 86_400),
    }
}

/// For one user and protocol: each port, and the addresses behind it.
type Seen = BTreeMap<u32, BTreeMap<&'static str, BTreeMap<u16, BTreeSet<IpAddr>>>>;

fn seen() -> Result<Seen, String> {
    let mut out = Seen::new();
    for set in ["seen_v4", "seen_v6"] {
        let got = nft_run(&["list", "set", "inet", "ufw_learn", set])?;
        if !got.status.success() {
            let err = String::from_utf8_lossy(&got.stderr);
            return Err(if is_missing_table(&err) {
                "not learning. Start it with: sudo firewall learn start".into()
            } else {
                with_root_hint(err.trim())
            });
        }
        read_set(&String::from_utf8_lossy(&got.stdout), &mut out);
    }
    Ok(out)
}

/// The elements of a set as `nft list set` prints them:
/// `elements = { 998 . 192.0.2.1 . tcp . 443, … }`.
fn read_set(text: &str, out: &mut Seen) {
    let Some((_, elements)) = text.split_once("elements = {") else {
        return;
    };
    let elements = elements.split('}').next().unwrap_or("");
    for e in elements.split(',') {
        let f: Vec<&str> = e.split(" . ").map(str::trim).collect();
        let [uid, addr, proto, port] = f[..] else {
            continue;
        };
        let proto = match proto {
            "tcp" | "6" => "tcp",
            "udp" | "17" => "udp",
            _ => continue,
        };
        if let (Ok(uid), Ok(addr), Ok(port)) = (uid.parse(), addr.parse(), port.parse()) {
            out.entry(uid)
                .or_default()
                .entry(proto)
                .or_default()
                .entry(port)
                .or_default()
                .insert(addr);
        }
    }
}

fn name_of(uid: u32, accounts: &BTreeMap<u32, Account>) -> String {
    accounts
        .get(&uid)
        .map_or_else(|| uid.to_string(), |a| a.name.clone())
}

/// Up to three addresses, and how many more.
fn places(addrs: &BTreeSet<IpAddr>) -> String {
    let some: Vec<String> = addrs.iter().take(3).map(IpAddr::to_string).collect();
    match addrs.len().saturating_sub(3) {
        0 => some.join(", "),
        n => format!("{} and {n} more", some.join(", ")),
    }
}

fn show(seen: &Seen, accounts: &BTreeMap<u32, Account>) -> String {
    let mut out = format!(
        "Connections that left this server, noted since {}:\n",
        since()
    );
    if seen.is_empty() {
        out.push_str("\n  none yet\n");
    }
    for (uid, protos) in seen {
        out.push('\n');
        for (proto, ports) in protos {
            for (port, addrs) in ports {
                out.push_str(&format!(
                    "  {:<16} {:<10} {}\n",
                    name_of(*uid, accounts),
                    format!("{port}/{proto}"),
                    places(addrs)
                ));
            }
        }
    }
    out
}

fn propose() -> Result<(), String> {
    let seen = seen()?;
    let accounts = outgoing::accounts();
    print!(
        "{}",
        proposal(&seen, &accounts, &outgoing::running_users(), &since())
    );
    eprintln!(
        "\nNothing was loaded or saved. Read the rules, add the ones you want to\n\
         {LOCAL_RULES}, and look at the result before you load it:\n  \
         sudo firewall check web_server_behind_proxy"
    );
    Ok(())
}

/// More ports than this are not what one application needs, but a range that it
/// picks from, and a list of them would be wrong tomorrow.
const MANY_PORTS: usize = 15;

/// The proposal as a policy file: for every user that was seen, what it did and
/// nothing else; for those that run programs and were not seen, nothing.
fn proposal(
    seen: &Seen,
    accounts: &BTreeMap<u32, Account>,
    running: &BTreeSet<u32>,
    since: &str,
) -> String {
    let mut out = format!(
        "# Proposed by `firewall learn`, from the connections noted since {since}.\n\
         # It knows only what happened in that time. Read every rule: what should not be\n\
         # here, and what happens once a month and is missing?\n\
         version: 1\n\nrules:\n"
    );
    let rule = |id: &str, action: &str, priority: u32, users: &str| {
        format!(
            "  - id: {id}\n    priority: {priority}\n    layer: packet\n    direction: outbound\n    \
             action: {action}\n    user: [{users}]\n"
        )
    };
    let mut rules = 0;
    for (uid, protos) in seen.iter().filter(|(uid, _)| **uid != 0) {
        let name = name_of(*uid, accounts);
        out.push_str(&format!("\n  # --- {name} ---\n"));
        match accounts.get(uid) {
            None => out.push_str(
                "  # This number has no name here. If systemd hands it out at start\n  \
                 # (DynamicUser=), it can be another one next time.\n",
            ),
            Some(a) if a.can_log_in() => out.push_str(
                "  # Somebody can log in as this user. The rules then apply to them as well.\n",
            ),
            _ => {}
        }
        let id: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        for (proto, ports) in protos {
            if ports.len() > MANY_PORTS {
                out.push_str(&format!(
                    "  # {} different {proto} ports, which is more than a list can say. As it is,\n  \
                     # the last rule for {name} stops them: allow what it needs here, or leave\n  \
                     # both rules out.\n",
                    ports.len()
                ));
                continue;
            }
            for (port, addrs) in ports {
                out.push_str(&format!("  # {port}/{proto}: {}\n", places(addrs)));
            }
            let list: Vec<String> = ports.keys().map(u16::to_string).collect();
            out.push_str(&rule(&format!("{id}-{proto}"), "allow", 100, &name));
            out.push_str(&format!(
                "    protocol: {proto}\n    destination:\n      ports: [{}]\n",
                list.join(", ")
            ));
            rules += 1;
        }
        out.push_str(&rule(&format!("{id}-nothing-else"), "deny", 110, &name));
        rules += 1;
    }

    let quiet: Vec<&Account> = running
        .iter()
        .filter(|uid| **uid != 0 && !seen.contains_key(uid))
        .filter_map(|uid| accounts.get(uid))
        .collect();
    let (ask, deny): (Vec<&Account>, Vec<&Account>) =
        quiet.into_iter().partition(|a| a.talks_rarely());
    let names = |l: &[&Account]| {
        let n: Vec<&str> = l.iter().map(|a| a.name.as_str()).collect();
        n.join(", ")
    };
    if !deny.is_empty() {
        out.push_str(
            "\n  # These run programs here, and none of them connected to another machine.\n",
        );
        out.push_str(&rule("no-outbound-at-all", "deny", 110, &names(&deny)));
        rules += 1;
    }
    if !ask.is_empty() {
        out.push_str(&format!(
            "\n  # Not connected either, and left out, because they may do so rarely (time,\n  \
             # address renewal, updates) or because somebody logs in as them:\n  #   {}\n",
            names(&ask)
        ));
    }
    if let Some(protos) = seen.get(&0) {
        out.push_str(
            "\n  # root connected as well. There is no rule for it: a program that runs as root\n  \
             # can remove any rule.\n",
        );
        for (proto, ports) in protos {
            for (port, addrs) in ports.iter().take(MANY_PORTS) {
                out.push_str(&format!("  #   {port}/{proto}: {}\n", places(addrs)));
            }
        }
    }
    if rules == 0 {
        // An empty list is not a policy.
        out = out.replace("\nrules:\n", "\n# no rules to propose yet\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(name: &str, uid: u32, shell: &str) -> (u32, Account) {
        let a = Account {
            name: name.into(),
            gid: 0,
            home: "/".into(),
            uid,
            shell: shell.into(),
        };
        (uid, a)
    }

    fn sample() -> (Seen, BTreeMap<u32, Account>) {
        let mut seen = Seen::new();
        read_set(
            "table inet ufw_learn {\n\tset seen_v4 {\n\t\ttype uid . ipv4_addr . inet_proto . inet_service\n\t\t\
             size 32768\n\t\tflags dynamic\n\t\telements = { 0 . 192.0.2.1 . tcp . 443, 998 . 192.0.2.1 . tcp . 443,\n\t\t\t     \
             998 . 192.0.2.2 . tcp . 443, 998 . 192.0.2.3 . udp . 53,\n\t\t\t     1000 . 192.0.2.9 . tcp . 22 }\n\t}\n}\n",
            &mut seen,
        );
        read_set(
            "elements = { 998 . 2001:db8::1 . tcp . 443, 64000 . 2001:db8::1 . tcp . 443 }",
            &mut seen,
        );
        let accounts = BTreeMap::from([
            account("root", 0, "/bin/bash"),
            account("web", 998, "/usr/sbin/nologin"),
            account("owner", 1000, "/bin/bash"),
            account("postgres", 114, "/bin/bash"),
            account("systemd-timesync", 101, "/usr/sbin/nologin"),
        ]);
        (seen, accounts)
    }

    #[test]
    fn the_kernels_record_is_read_back() {
        let (seen, accounts) = sample();
        assert_eq!(seen[&998]["tcp"][&443].len(), 3);
        assert_eq!(seen[&998]["udp"][&53].len(), 1);
        assert!(seen[&0]["tcp"].contains_key(&443));
        let text = show(&seen, &accounts);
        assert!(text.contains("web              443/tcp"), "{text}");
        let mut none = Seen::new();
        read_set("table inet ufw_learn {\n\tset seen_v4 {\n\t}\n}", &mut none);
        assert!(none.is_empty());
    }

    #[test]
    fn a_proposal_is_a_policy_that_does_what_it_says() {
        use ufw_policy_lang::{compile_str, CompileOptions};
        let (seen, accounts) = sample();
        let text = proposal(&seen, &accounts, &BTreeSet::from([0, 101, 114, 998]), "x");
        let c = compile_str(
            "local",
            &text,
            &CompileOptions::single_platform(ufw_shared::Platform::Linux),
        );
        let p = c
            .policy
            .as_ref()
            .unwrap_or_else(|| panic!("{}\n{text}", c.render()));
        let names: Vec<&str> = p.rules.iter().map(|r| r.name.as_str()).collect();
        for want in [
            "web-tcp",
            "web-udp",
            "web-nothing-else",
            "owner-tcp",
            "no-outbound-at-all",
        ] {
            assert!(names.contains(&want), "{want} missing in {names:?}");
        }
        // The database gets nothing. Time keeping and root are mentioned only.
        let none = p
            .rules
            .iter()
            .find(|r| r.name == "no-outbound-at-all")
            .unwrap();
        assert_eq!(none.users, ["postgres"]);
        assert!(!p
            .rules
            .iter()
            .any(|r| r.users.contains(&"root".to_string())));
        assert!(text.contains("#   systemd-timesync"), "{text}");
        assert!(text.contains("This number has no name here"), "{text}");
    }

    #[test]
    fn nothing_seen_is_still_a_file_that_compiles() {
        use ufw_policy_lang::{compile_str, CompileOptions};
        let text = proposal(&Seen::new(), &BTreeMap::new(), &BTreeSet::new(), "x");
        let c = compile_str(
            "local",
            &text,
            &CompileOptions::single_platform(ufw_shared::Platform::Linux),
        );
        assert!(c.policy.is_some(), "{}", c.render());
    }
}
