//! Who is logged in over SSH right now, and would a policy cut them off?
//!
//! The most expensive mistake a remote firewall can make is locking out the
//! person applying it. Before a policy is loaded, every live SSH login found
//! here is put through the rules that are about to be loaded; one that would
//! not survive stops the load.
//!
//! Finding the logins takes three sources, because each has a blind spot:
//!
//! * `SSH_CONNECTION` in this process — absent under `sudo`, whose default
//!   `env_reset` removes it;
//! * the same variable in the parent processes — absent under tmux or screen,
//!   whose server is nobody's child;
//! * connections held by an sshd that has let someone in — needs root to read,
//!   which loading rules needs anyway.
//!
//! "Has let someone in" matters. On a public server there is nearly always a
//! stranger connected to sshd and guessing passwords. Counted as a login, they
//! would stop every policy that does its job, and be offered an allow rule.

use std::collections::BTreeSet;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ufw_policy_lang::compiler::linux::{NftMode, NftModel};
use ufw_shared::policy_types::{CompiledPolicy, Decision, Direction, FlowContext, Protocol};

/// One login: who is connected, and to which address and port of this host.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Session {
    pub client: IpAddr,
    pub client_port: u16,
    pub server: IpAddr,
    pub server_port: u16,
}

/// Every SSH login visible from here, without duplicates.
pub fn sessions() -> Vec<Session> {
    let mut found = BTreeSet::new();
    if let Some(s) = std::env::var("SSH_CONNECTION")
        .ok()
        .as_deref()
        .and_then(parse_ssh_connection)
    {
        found.insert(s);
    }
    found.extend(from_ancestors());
    found.extend(from_sshd_sockets());
    found.into_iter().collect()
}

/// `SSH_CONNECTION` is "client-ip client-port server-ip server-port".
fn parse_ssh_connection(value: &str) -> Option<Session> {
    let mut f = value.split_whitespace();
    let ip = |s: &str| s.split('%').next()?.parse::<IpAddr>().ok().map(unmap);
    Some(Session {
        client: ip(f.next()?)?,
        client_port: f.next()?.parse().ok()?,
        server: ip(f.next()?)?,
        server_port: f.next()?.parse().ok()?,
    })
}

/// sshd listening on `::` reports IPv4 clients as `::ffff:a.b.c.d`.
fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

fn from_ancestors() -> Vec<Session> {
    let mut out = Vec::new();
    let mut pid = std::process::id();
    // Bounded: a process tree is shallow, and /proc can change underfoot.
    for _ in 0..64 {
        let Some(parent) = parent_of(pid) else { break };
        if parent <= 1 {
            break;
        }
        pid = parent;
        let Ok(env) = std::fs::read(format!("/proc/{pid}/environ")) else {
            continue;
        };
        out.extend(
            env.split(|b| *b == 0)
                .filter_map(|kv| std::str::from_utf8(kv).ok())
                .filter_map(|kv| kv.strip_prefix("SSH_CONNECTION="))
                .filter_map(parse_ssh_connection),
        );
    }
    out
}

fn parent_of(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name is in parentheses and may contain spaces; the fields
    // after the last ')' are state, then ppid.
    stat[stat.rfind(')')? + 1..]
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// The addresses people are logged in from. Unlike [`sessions`] this also works
/// in the console's sandbox, which may not look into sshd: systemd keeps a file
/// for every login, with the address in it.
pub fn clients() -> BTreeSet<IpAddr> {
    let mut out: BTreeSet<IpAddr> = sessions().into_iter().map(|s| s.client).collect();
    out.extend(from_session_files(Path::new("/run/systemd/sessions")));
    out
}

/// Only ordinary files, and only the start of each. Next to the file of a login is
/// a pipe, `<id>.ref`, which sshd holds open until the login ends. Reading that one
/// waits as long: the alerts were silent for as long as anybody was logged in.
fn from_session_files(dir: &Path) -> BTreeSet<IpAddr> {
    const MOST: u64 = 64 * 1024;
    let files = std::fs::read_dir(dir).into_iter().flatten().flatten();
    files
        // `file_type` does not follow links.
        .filter(|f| f.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|f| {
            let mut text = Vec::new();
            let file = std::fs::File::open(f.path()).ok()?;
            file.take(MOST).read_to_end(&mut text).ok()?;
            let text = String::from_utf8_lossy(&text);
            let host = text.lines().find_map(|l| l.strip_prefix("REMOTE_HOST="))?;
            host.trim_matches('"').split('%').next()?.parse().ok()
        })
        .map(unmap)
        .collect()
}

/// Whether a process title says that sshd has authenticated someone. It reads
/// `sshd: alice@pts/0` or `sshd-session: alice@notty` from then on, and
/// `sshd: [accepted]` or `sshd: alice [priv]` before. dropbear says nothing, so
/// every connection it holds counts.
fn is_a_login(comm: &str, title: &str) -> bool {
    comm.starts_with("dropbear")
        || (comm.starts_with("sshd")
            && title
                .split_once(": ")
                .is_some_and(|(_, who)| who.contains('@') && !who.contains("[preauth]")))
}

fn from_sshd_sockets() -> Vec<Session> {
    let inodes = sshd_socket_inodes();
    if inodes.is_empty() {
        return Vec::new();
    }
    let table: String = ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .collect();
    logins_in(&table, &inodes)
}

fn sshd_socket_inodes() -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return out;
    };
    for p in procs.flatten() {
        let dir = p.path();
        // OpenSSH 9.8 split the per-login process out as `sshd-session`.
        let read = |f| std::fs::read(dir.join(f)).unwrap_or_default();
        let (comm, title) = (read("comm"), read("cmdline"));
        if !is_a_login(
            &String::from_utf8_lossy(&comm),
            &String::from_utf8_lossy(&title),
        ) {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(dir.join("fd")) else {
            continue;
        };
        out.extend(fds.flatten().filter_map(|fd| {
            std::fs::read_link(fd.path())
                .ok()?
                .to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')?
                .parse::<u64>()
                .ok()
        }));
    }
    out
}

/// Established connections in a `/proc/net/tcp`-format `table` that belong to
/// `inodes` and arrived at a port this host listens on. The listening test keeps
/// out connections sshd opened itself while forwarding a port.
fn logins_in(table: &str, inodes: &BTreeSet<u64>) -> Vec<Session> {
    const ESTABLISHED: &str = "01";
    const LISTEN: &str = "0A";
    let rows: Vec<Vec<&str>> = table
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|f| f.len() > 9)
        .collect();
    let listening: BTreeSet<u16> = rows
        .iter()
        .filter(|f| f[3] == LISTEN)
        .filter_map(|f| Some(parse_endpoint(f[1])?.1))
        .collect();
    rows.iter()
        .filter(|f| f[3] == ESTABLISHED)
        .filter(|f| f[9].parse().is_ok_and(|inode| inodes.contains(&inode)))
        .filter_map(|f| {
            let (server, server_port) = parse_endpoint(f[1])?;
            let (client, client_port) = parse_endpoint(f[2])?;
            listening.contains(&server_port).then_some(Session {
                client,
                client_port,
                server,
                server_port,
            })
        })
        .collect()
}

/// `0100007F:0016` — each 32-bit word of the address in host byte order.
pub fn parse_endpoint(s: &str) -> Option<(IpAddr, u16)> {
    let (addr, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |i: usize| {
        u32::from_str_radix(addr.get(i * 8..i * 8 + 8)?, 16)
            .ok()
            .map(u32::to_ne_bytes)
    };
    let ip = match addr.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
            }
            unmap(IpAddr::V6(Ipv6Addr::from(b)))
        }
        _ => return None,
    };
    Some((ip, port))
}

/// Refuse if any of `sessions` could not log in again under the ruleset `mode`
/// produces. Judged as a *new* connection: an existing one may survive on
/// connection tracking alone and still be the last one its owner ever gets.
pub fn check(policy: &CompiledPolicy, mode: NftMode, sessions: &[Session]) -> Result<(), String> {
    let model = NftModel::new(policy, mode);
    let mut cut = String::new();
    let mut first = None;
    let mut seen = BTreeSet::new();
    for s in sessions {
        if !seen.insert((s.client, s.server, s.server_port)) {
            continue;
        }
        let mut ctx = FlowContext::new(
            &policy.network_profile,
            Direction::Inbound,
            Protocol::Tcp,
            (s.client, s.client_port),
            (s.server, s.server_port),
        );
        // A policy may allow SSH only on a VPN interface.
        let interface = interface_towards(s.client);
        ctx.interface = interface.as_deref();
        let d = model.decide(&ctx);
        if d.carries_a_session {
            continue;
        }
        let by = match (&d.rule, d.first_packet) {
            (Some(rule), Decision::Allow) => {
                format!("rule `{rule}` lets it connect but the replies are dropped")
            }
            (Some(rule), Decision::Deny) => format!("blocked by rule `{rule}`"),
            (None, _) => "no rule allows it, so the default deny applies".to_string(),
        };
        first.get_or_insert(s);
        cut.push_str(&format!(
            "\n  {} -> this server, port {}: {by}",
            s.client, s.server_port
        ));
    }
    let Some(first) = first else { return Ok(()) };
    Err(format!(
        "not applied: this policy would lock out a current SSH login.{cut}\n\n  \
         Allow it in the policy first, for example:\n{}  Nothing was changed.",
        allow_rule(first.client, first.server_port)
    ))
}

/// The rule that would let `client` in, as policy text to paste.
fn allow_rule(client: IpAddr, port: u16) -> String {
    let bits = if client.is_ipv4() { 32 } else { 128 };
    [
        "- id: allow-my-ssh".to_string(),
        "  priority: 1".into(),
        "  layer: packet".into(),
        "  direction: inbound".into(),
        "  action: allow".into(),
        "  protocol: tcp".into(),
        "  source:".into(),
        format!("    addresses: [{client}/{bits}]"),
        "  destination:".into(),
        format!("    ports: [{port}]"),
    ]
    .iter()
    .map(|l| format!("  {l}\n"))
    .collect()
}

/// The interface packets to and from `peer` use, as the kernel routes them.
/// `None` when it cannot be asked, and then a rule limited to an interface does
/// not count as allowing the login.
fn interface_towards(peer: IpAddr) -> Option<String> {
    Some(route_towards(peer)?.0)
}

/// How packets to `peer` would leave: the interface, and the address of this
/// host they would carry. Asks the kernel's routing table; sends nothing.
pub fn route_towards(peer: IpAddr) -> Option<(String, IpAddr)> {
    let out = std::process::Command::new("ip")
        .args(["-o", "route", "get", &peer.to_string()])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let after = |key: &str| {
        let mut words = text.split_whitespace();
        words.find(|w| *w == key)?;
        words.next()
    };
    Some((after("dev")?.to_string(), after("src")?.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(rules: &str) -> CompiledPolicy {
        let text = format!(
            "version: 1\nmetadata:\n  name: t\ndefaults:\n  action: deny\nrules:\n{rules}  \
             - id: other\n    priority: 50\n    layer: packet\n    action: allow\n    \
             protocol: udp\n"
        );
        let c = ufw_policy_lang::compile_str("t", &text, &Default::default());
        assert!(c.is_ok(), "{}\n{text}", c.render());
        c.policy.unwrap()
    }

    #[test]
    fn following_the_advice_in_the_refusal_is_enough() {
        let me = parse_ssh_connection("198.51.100.7 50022 192.0.2.10 2222").unwrap();
        let logins = [me];
        let refusal = check(&policy(""), NftMode::Exact, &logins).unwrap_err();
        assert!(refusal.contains("198.51.100.7") && refusal.contains("port 2222"));
        let advice: String = refusal
            .lines()
            .skip_while(|l| !l.contains("- id: allow-my-ssh"))
            .take_while(|l| !l.contains("Nothing was changed"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(check(&policy(&advice), NftMode::Exact, &logins), Ok(()));
    }

    #[test]
    fn being_let_in_is_not_enough_if_the_replies_are_dropped() {
        let me = [parse_ssh_connection("198.51.100.7 50022 192.0.2.10 22").unwrap()];
        let one_way = "  - id: ssh\n    layer: packet\n    direction: inbound\n    \
                       action: allow\n    protocol: tcp\n    stateful: false\n";
        let refusal = check(&policy(one_way), NftMode::Exact, &me).unwrap_err();
        assert!(refusal.contains("the replies are dropped"), "{refusal}");
    }

    #[test]
    fn only_an_authenticated_connection_is_a_login() {
        for (comm, title) in [
            ("sshd", "sshd: root@pts/0"),
            ("sshd", "sshd: deploy@notty"),
            ("sshd-session", "sshd-session: alice@pts/1"),
            ("dropbear", "/usr/sbin/dropbear -F"),
        ] {
            assert!(is_a_login(comm, title), "{title}");
        }
        for (comm, title) in [
            (
                "sshd",
                "sshd: /usr/sbin/sshd -D [listener] 1 of 10-100 startups",
            ),
            ("sshd", "sshd: [accepted]"),
            ("sshd", "sshd: root [priv]"),
            ("sshd", "sshd: root [net]"),
            ("sshd", "sshd: evil@name [preauth]"),
            ("sshd-session", "sshd-session: unknown [priv]"),
            ("nginx", "nginx: a@b"),
        ] {
            assert!(!is_a_login(comm, title), "{title}");
        }
    }

    #[test]
    fn ssh_connection_parses_and_unmaps_ipv4() {
        let s = parse_ssh_connection("::ffff:198.51.100.7 50022 ::ffff:192.0.2.10 22").unwrap();
        assert_eq!(s.client, "198.51.100.7".parse::<IpAddr>().unwrap());
        assert_eq!(s.server_port, 22);
        let v6 = parse_ssh_connection("fe80::1%eth0 50022 fe80::2%eth0 2222").unwrap();
        assert_eq!(v6.client, "fe80::1".parse::<IpAddr>().unwrap());
        assert!(parse_ssh_connection("").is_none());
        assert!(parse_ssh_connection("not an address 22").is_none());
    }

    /// As on a server while two people are logged in: a file and a pipe for each, and
    /// the writing end of the pipes stays open until they leave.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_login_that_is_still_open_does_not_stop_the_search() {
        let dir = std::env::temp_dir().join(format!("ufw-sessions-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut held = Vec::new();
        for (id, host) in [("7", "198.51.100.7"), ("c1", "fe80::1%eth0")] {
            let text = format!("UID=0\nREMOTE=1\nREMOTE_HOST={host}\nTYPE=tty\n");
            std::fs::write(dir.join(id), text).unwrap();
            let pipe = dir.join(format!("{id}.ref"));
            let made = std::process::Command::new("mkfifo").arg(&pipe).status();
            assert!(made.unwrap().success());
            // For both directions, or opening it would already wait for a reader.
            let both = std::fs::File::options().read(true).write(true).open(pipe);
            held.push(both.unwrap());
        }
        std::os::unix::fs::symlink(dir.join("7.ref"), dir.join("link")).unwrap();

        let (found, answer) = std::sync::mpsc::channel();
        let sessions = dir.clone();
        std::thread::spawn(move || found.send(from_session_files(&sessions)));
        let got = answer.recv_timeout(std::time::Duration::from_secs(5));
        drop(held);
        std::fs::remove_dir_all(&dir).unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let both = BTreeSet::from([ip("198.51.100.7"), ip("fe80::1")]);
        assert_eq!(got.expect("it waits for the pipe"), both);
    }

    // Captured layout: a listener on :22, a login held by inode 777, an outbound
    // connection the same sshd opened for a port forward (local port not
    // listening), and an unrelated web client.
    const TABLE: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 700 1
   1: 0A0200C0:0016 076433C6:C366 01 00000000:00000000 00:00000000 00000000     0        0 777 1
   2: 0A0200C0:9C40 32710_0CB:0050 01 00000000:00000000 00:00000000 00000000     0        0 778 1
   3: 0A0200C0:9C40 327100CB:0050 01 00000000:00000000 00:00000000 00000000     0        0 778 1
   4: 0A0200C0:01BB 327100CB:9999 01 00000000:00000000 00:00000000 00000000     0        0 900 1";

    #[cfg(target_endian = "little")]
    #[test]
    fn only_logins_to_a_listening_sshd_port_are_found() {
        let got = logins_in(TABLE, &BTreeSet::from([700, 777, 778]));
        assert_eq!(
            got,
            vec![parse_ssh_connection("198.51.100.7 50022 192.0.2.10 22").unwrap()]
        );
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn a_mapped_ipv6_row_reads_as_ipv4() {
        let (ip, port) = parse_endpoint("0000000000000000FFFF0000076433C6:0016").unwrap();
        assert_eq!((ip.to_string().as_str(), port), ("198.51.100.7", 22));
        assert!(parse_endpoint("xyz:0016").is_none());
        assert!(parse_endpoint("0A0200C0").is_none());
    }
}
