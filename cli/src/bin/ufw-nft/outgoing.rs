//! What this host sends out now, and what a policy would stop of it.
//!
//! Two looks, because each has a blind spot. Connections that are open at this
//! moment show what runs all the time: a bot, a database on another host. A
//! deploy runs for seconds a day and is missed by that, so the git repositories
//! in the folders the operator names are read, too.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::dashboard::{bounded::run_bounded, services};
use crate::ssh_guard::parse_endpoint;

/// Connections of one program to one place.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Outgoing {
    /// "tcp" or "udp".
    pub proto: &'static str,
    pub to: IpAddr,
    pub port: u16,
    pub from: IpAddr,
    /// The program, if this process may look.
    pub program: String,
    pub uid: u32,
    pub user: String,
}

/// Every connection that started here and leads to another machine.
pub fn connections() -> BTreeSet<Outgoing> {
    let owners = services::socket_owners();
    let users = accounts();
    let mut out = BTreeSet::new();
    for (proto, tables) in [
        ("tcp", ["/proc/net/tcp", "/proc/net/tcp6"]),
        ("udp", ["/proc/net/udp", "/proc/net/udp6"]),
    ] {
        let text: String = tables
            .iter()
            .filter_map(|p| std::fs::read_to_string(p).ok())
            .collect();
        for c in started_here(&text, proto) {
            out.insert(Outgoing {
                proto,
                to: c.to,
                port: c.port,
                from: c.from,
                program: owners
                    .get(&c.inode)
                    .map_or_else(|| "a program".into(), |(_, name)| name.clone()),
                uid: c.uid,
                user: users
                    .get(&c.uid)
                    .map_or_else(|| c.uid.to_string(), |a| a.name.clone()),
            });
        }
    }
    out
}

struct Row {
    from: IpAddr,
    to: IpAddr,
    port: u16,
    uid: u32,
    inode: u64,
}

/// The rows of a `/proc/net/tcp`-format table whose own port nobody listens on.
/// Closed ones are left out: the kernel keeps them for a minute, but no longer
/// knows whose they were.
fn started_here(table: &str, proto: &str) -> Vec<Row> {
    const LISTEN: &str = "0A";
    const ESTABLISHED: &str = "01";
    const SYN_SENT: &str = "02";
    let rows: Vec<Vec<&str>> = table
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|f| f.len() > 9)
        .collect();
    let listening: BTreeSet<u16> = rows
        .iter()
        .filter(|f| match proto {
            "tcp" => f[3] == LISTEN,
            _ => parse_endpoint(f[2]).is_some_and(|(_, port)| port == 0),
        })
        .filter_map(|f| Some(parse_endpoint(f[1])?.1))
        .collect();
    rows.iter()
        .filter(|f| f[3] == ESTABLISHED || f[3] == SYN_SENT)
        .filter_map(|f| {
            let (from, own_port) = parse_endpoint(f[1])?;
            let (to, port) = parse_endpoint(f[2])?;
            (!listening.contains(&own_port) && !to.is_loopback() && port != 0).then_some(Row {
                from,
                to,
                port,
                uid: f[7].parse().ok()?,
                inode: f[9].parse().ok()?,
            })
        })
        .collect()
}

/// One line of /etc/passwd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

impl Account {
    /// A person's account, as far as its entry tells.
    pub fn can_log_in(&self) -> bool {
        self.uid >= 1000 && !self.shell.ends_with("nologin") && !self.shell.ends_with("false")
    }

    /// No connection seen says little about this one: it keeps the time, renews the
    /// address or fetches updates now and then, or somebody logs in as it.
    pub fn talks_rarely(&self) -> bool {
        let n = self.name.as_str();
        n.starts_with("systemd-")
            || n.starts_with('_')
            || ["ntp", "ntpsec", "chrony", "dhcpcd", "ubuntu"].contains(&n)
            || self.can_log_in()
    }
}

/// The local accounts, by number.
pub fn accounts() -> BTreeMap<u32, Account> {
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let uid = f.get(2)?.parse().ok()?;
            Some((
                uid,
                Account {
                    name: f[0].to_string(),
                    uid,
                    gid: f.get(3)?.parse().ok()?,
                    home: f.get(5).unwrap_or(&"/").to_string(),
                    shell: f.get(6).unwrap_or(&"").trim().to_string(),
                },
            ))
        })
        .collect()
}

/// The number of a user of this host, wherever it keeps them.
pub fn user_id(name: &str) -> Option<u32> {
    if let Some(a) = accounts().values().find(|a| a.name == name) {
        return Some(a.uid);
    }
    let mut ask = Command::new("getent");
    ask.args(["passwd", name]);
    let out = run_bounded(ask, Duration::from_secs(3)).ok()?;
    let line = String::from_utf8_lossy(&out.stdout);
    line.split(':').nth(2)?.parse().ok()
}

/// Everybody who runs a program here.
pub fn running_users() -> BTreeSet<u32> {
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().parse::<u32>().is_ok())
        .filter_map(|e| Some(e.metadata().ok()?.uid()))
        .collect()
}

// --- git --------------------------------------------------------------------

/// A git repository on this host that talks to its server over SSH.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GitRemote {
    pub folder: PathBuf,
    pub url: String,
    pub host: String,
    pub port: u16,
    /// Whose folder it is, by number.
    pub owner: u32,
}

/// The SSH remotes of every repository in `folders`, a few levels down.
pub fn git_over_ssh(folders: &[PathBuf]) -> Result<BTreeSet<GitRemote>, String> {
    let mut out = BTreeSet::new();
    // A web server's folder can hold millions of files; the repositories are near
    // the top of it.
    let mut left = 50_000;
    for f in folders {
        if !f.is_dir() {
            return Err(format!("--git-in {}: no such folder", f.display()));
        }
        walk(f, 5, &mut left, &mut out);
    }
    if left == 0 {
        eprintln!("note: --git-in stopped after 50,000 entries; name the folder more exactly");
    }
    Ok(out)
}

fn walk(dir: &Path, depth: u32, left: &mut u32, out: &mut BTreeSet<GitRemote>) {
    // A checkout, or a bare repository.
    for config in [dir.join(".git/config"), dir.join("config")] {
        let bare = !config.parent().is_some_and(|p| p.ends_with(".git"));
        if bare && !(dir.join("HEAD").is_file() && dir.join("objects").is_dir()) {
            continue;
        }
        let text = std::fs::read(&config).unwrap_or_default();
        let owner = std::fs::metadata(dir).map_or(0, |m| m.uid());
        out.extend(
            ssh_remotes(&String::from_utf8_lossy(&text)).map(|(url, host, port)| GitRemote {
                folder: dir.to_path_buf(),
                url,
                host,
                port,
                owner,
            }),
        );
    }
    let Some(depth) = depth.checked_sub(1) else {
        return;
    };
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if *left == 0 {
            return;
        }
        *left -= 1;
        let name = e.file_name();
        // `file_type` does not follow links, so there are no loops.
        if e.file_type().is_ok_and(|t| t.is_dir()) && name != "node_modules" && name != ".git" {
            walk(&e.path(), depth, left, out);
        }
    }
}

/// `(url, host, port)` of every SSH address in a git `config` file.
fn ssh_remotes(config: &str) -> impl Iterator<Item = (String, String, u16)> + '_ {
    let mut in_remote = false;
    config.lines().filter_map(move |line| {
        let line = line.trim();
        if line.starts_with('[') {
            in_remote = line.starts_with("[remote ");
            return None;
        }
        let (key, url) = line.split_once('=')?;
        if !in_remote || !matches!(key.trim(), "url" | "pushurl") {
            return None;
        }
        let url = url.trim().trim_matches('"');
        let (host, port) = ssh_address(url)?;
        Some((url.to_string(), host, port))
    })
}

/// `ssh://git@host:2222/path` and the short form `git@host:path`.
fn ssh_address(url: &str) -> Option<(String, u16)> {
    let after_user = |s: &str| s.rsplit_once('@').map_or(s, |(_, h)| h).to_string();
    for scheme in ["ssh://", "git+ssh://", "ssh+git://"] {
        let Some(rest) = url.strip_prefix(scheme) else {
            continue;
        };
        let place = after_user(rest.split('/').next()?);
        if let Some(v6) = place.strip_prefix('[') {
            let (host, port) = v6.split_once(']')?;
            let port = port
                .strip_prefix(':')
                .map_or(Some(22), |p| p.parse().ok())?;
            return Some((host.to_string(), port));
        }
        return Some(match place.split_once(':') {
            Some((host, port)) => (host.to_string(), port.parse().ok()?),
            None => (place, 22),
        });
    }
    let (place, path) = url.split_once(':')?;
    // `https://…` has the colon elsewhere, `/srv/a:b` is a folder.
    (!path.starts_with("//") && !place.contains('/')).then(|| (after_user(place), 22))
}

/// The addresses of `host`, or none: no name service, or a name that only
/// somebody's `~/.ssh/config` knows.
pub fn addresses_of(host: &str) -> Vec<IpAddr> {
    if let Ok(ip) = host.parse() {
        return vec![ip];
    }
    if host.starts_with('-') {
        return Vec::new();
    }
    let mut cmd = Command::new("getent");
    cmd.args(["ahosts", host]);
    let Ok(out) = run_bounded(cmd, Duration::from_secs(3)) else {
        return Vec::new();
    };
    let found: BTreeSet<IpAddr> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().next()?.parse().ok())
        .collect();
    found.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_addresses_are_read_the_way_git_reads_them() {
        for (url, want) in [
            ("git@github.com:me/site.git", Some(("github.com", 22))),
            ("github-site:me/site.git", Some(("github-site", 22))),
            (
                "ssh://git@ssh.github.com:443/me/site.git",
                Some(("ssh.github.com", 443)),
            ),
            ("ssh://host/me/site.git", Some(("host", 22))),
            (
                "ssh://git@[2001:db8::1]:2222/x",
                Some(("2001:db8::1", 2222)),
            ),
            ("https://github.com/me/site.git", None),
            ("https://token@github.com:443/me/site.git", None),
            ("/srv/git/site.git", None),
            ("/srv/git:old/site.git", None),
            ("../other", None),
        ] {
            let want = want.map(|(h, p)| (h.to_string(), p));
            assert_eq!(ssh_address(url), want, "{url}");
        }
    }

    #[test]
    fn only_remotes_count_not_other_settings() {
        let config = "[core]\n\turl = git@no.example:x\n[remote \"origin\"]\n\
                      \turl = git@a.example:x\n\tpushurl = ssh://b.example:2/x\n\
                      \tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\
                      \tremote = origin\n";
        let hosts: Vec<_> = ssh_remotes(config).map(|(_, h, p)| (h, p)).collect();
        assert_eq!(
            hosts,
            [("a.example".to_string(), 22), ("b.example".to_string(), 2)]
        );
    }

    #[test]
    fn a_visitor_of_a_service_here_is_not_an_outgoing_connection() {
        // Listening on 443; a visitor on it; a connection to 9.9.9.9:22; one to
        // this machine itself; a closed one.
        let table = "\
  0: 0A0200C0:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 1 1 0
  1: 0A0200C0:01BB 320071CB:C350 01 00000000:00000000 00:00000000 00000000 33 0 2 1 0
  2: 0A0200C0:C351 09090909:0016 01 00000000:00000000 00:00000000 00000000 1000 0 3 1 0
  3: 0100007F:C352 0100007F:1538 01 00000000:00000000 00:00000000 00000000 1000 0 4 1 0
  4: 0A0200C0:C353 09090909:0016 06 00000000:00000000 00:00000000 00000000 0 0 0 1 0
";
        let found = started_here(table, "tcp");
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].port, found[0].uid, found[0].inode), (22, 1000, 3));
        assert_eq!(found[0].to, "9.9.9.9".parse::<IpAddr>().unwrap());
    }
}
