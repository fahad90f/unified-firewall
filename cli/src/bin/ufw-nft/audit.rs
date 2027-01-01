//! `ufw-nft audit`: what makes this server easy to break into, or hard to get
//! back, and what no firewall can change.
//!
//! It reads files, `/proc`, and what sshd, docker and apt say about themselves. It
//! writes nothing, and asks them only in ways in which they write nothing either.
//! Every finding is one plain sentence and the command that puts it right. A check
//! that could not be made is said to be just that, and not "in order".

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use crate::dashboard::{bounded::run_bounded, is_root};
use crate::host_report::{self, Offered, Reach};
use crate::outgoing::{self, Account};

const DAY: u64 = 86_400;
const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";
const DROP_INS: &str = "/etc/ssh/sshd_config.d";
const APT_LISTS: &str = "/var/lib/apt/lists";

#[derive(Debug, PartialEq, Eq)]
struct Finding {
    sentence: String,
    command: String,
    note: String,
}

/// What one look at something gives: findings, and a few words if it is in order.
type Look = Result<(Vec<Finding>, String), String>;

fn finding(sentence: impl Into<String>, command: impl Into<String>, note: &str) -> Finding {
    Finding {
        sentence: sentence.into(),
        command: command.into(),
        note: note.into(),
    }
}

/// `Ok(false)` if there is something to do.
pub fn cmd_audit(args: &[String]) -> Result<bool, String> {
    const USAGE: &str = "usage: ufw-nft audit [--backups <folder>]...";
    let mut folders = Vec::new();
    let mut rest = args.iter();
    while let Some(a) = rest.next() {
        match a.as_str() {
            "--backups" => folders.push(PathBuf::from(rest.next().ok_or(USAGE)?)),
            other => return Err(format!("unknown option `{other}`\n{USAGE}")),
        }
    }
    if !is_root() {
        return Err("much of this only root can read: sudo ufw-nft audit".into());
    }

    let offered = host_report::offered();
    let mut looks = vec![("SSH", ssh(&offered))];
    let ssh_ports = sshd_settings(&[], None).map_or(vec![22], |s| s.ports());
    looks.push(("Listening programs", Ok(listeners(&offered, &ssh_ports))));
    looks.push(("Docker", docker()));
    looks.push(("Security updates", updates()));
    for f in &folders {
        looks.push(("Backups", Ok(backups(f))));
    }

    println!("What a firewall cannot fix on this server. This only looks; it changes nothing.\n");
    let (mut n, mut good, mut unknown) = (0, Vec::new(), Vec::new());
    for (what, look) in looks {
        match look {
            Ok((found, fine)) => {
                if found.is_empty() {
                    good.push(format!("  {what}: {fine}"));
                }
                for f in found {
                    n += 1;
                    println!("{n}. {}\n     $ {}", f.sentence, f.command);
                    for line in f.note.lines() {
                        println!("       {line}");
                    }
                    println!();
                }
            }
            Err(e) => unknown.push(format!("  {what}: not checked: {}", shown(&e, 200))),
        }
    }
    if !unknown.is_empty() {
        println!("Could not be looked at:\n{}\n", unknown.join("\n"));
    }
    if !good.is_empty() {
        println!("In order:\n{}\n", good.join("\n"));
    }
    if n == 0 && unknown.is_empty() {
        print!("Nothing found. ");
    }
    println!(
        "These few things are all it looks at. That something is not listed does not mean that it \
         is secure."
    );
    Ok(n == 0)
}

// --- SSH ---------------------------------------------------------------------------

/// What `sshd -T` prints: every setting that is in force, by its name in lower case.
struct Sshd(BTreeMap<String, Vec<String>>);

impl Sshd {
    fn get(&self, key: &str) -> &str {
        self.0.get(key).map_or("", |v| v[0].as_str())
    }

    fn all<'a>(&'a self, key: &str) -> impl Iterator<Item = &'a str> {
        let lines = self.0.get(key).into_iter().flatten();
        lines.flat_map(|l| l.split_whitespace())
    }

    fn ports(&self) -> Vec<u16> {
        self.all("port").filter_map(|p| p.parse().ok()).collect()
    }

    /// Whether something that can be guessed is enough to get in.
    fn takes_a_password(&self) -> bool {
        let on = |method: &str| match method.split(':').next() {
            Some("password") => self.get("passwordauthentication") == "yes",
            Some("keyboard-interactive") => {
                self.get("kbdinteractiveauthentication") == "yes" && self.get("usepam") == "yes"
            }
            _ => false,
        };
        let ways: Vec<&str> = self.all("authenticationmethods").collect();
        if ways.is_empty() || ways == ["any"] {
            return on("password") || on("keyboard-interactive");
        }
        ways.iter().any(|way| way.split(',').all(on))
    }

    fn lets_in(&self, who: &str, groups: &BTreeSet<String>) -> bool {
        // A pattern counts as a match: better one question too many.
        let names = |key, mine: &dyn Fn(&str) -> bool| {
            let mut any = false;
            let hit = self.all(key).any(|p| {
                any = true;
                let p = p.split('@').next().unwrap_or(p);
                p.contains(['*', '?']) || mine(p)
            });
            (any, hit)
        };
        let user = |p: &str| p == who;
        let group = |p: &str| groups.contains(p);
        !self.all("denyusers").any(user)
            && !self.all("denygroups").any(group)
            && !matches!(names("allowusers", &user), (true, false))
            && !matches!(names("allowgroups", &group), (true, false))
    }
}

/// Ask sshd for its settings, as they are for `user` coming from the internet.
/// `extra`: what would be if these were set as well.
fn sshd_settings(extra: &[&str], user: Option<&str>) -> Result<Sshd, String> {
    let mut ask = Command::new("sshd");
    ask.arg("-T");
    for e in extra {
        ask.args(["-o", e]);
    }
    if let Some(u) = user {
        ask.arg("-C").arg(format!(
            "user={u},host=visitor,addr={},laddr=0.0.0.0,lport=22",
            host_report::STRANGERS_V4[0]
        ));
    }
    let out = run_bounded(ask, Duration::from_secs(10)).map_err(|e| format!("sshd: {e}"))?;
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr);
        return Err(why.lines().next().unwrap_or("sshd -T failed").to_string());
    }
    let mut settings: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for l in String::from_utf8_lossy(&out.stdout).lines() {
        let (key, value) = l.split_once(' ').unwrap_or((l, ""));
        let values = settings.entry(key.to_ascii_lowercase()).or_default();
        values.push(value.to_string());
    }
    Ok(Sshd(settings))
}

/// Somebody who can have a shell here.
struct Person {
    account: Account,
    sshd: Sshd,
    /// Can become root, or is.
    admin: bool,
    has_key: bool,
    has_password: bool,
}

impl Person {
    fn name(&self) -> &str {
        &self.account.name
    }
    fn is_root(&self) -> bool {
        self.account.uid == 0
    }
    /// What `PermitRootLogin` leaves to this person.
    fn password_is_enough(&self) -> bool {
        self.sshd.takes_a_password()
            && (!self.is_root() || self.sshd.get("permitrootlogin") == "yes")
    }
    fn can_enter_with_a_key(&self) -> bool {
        self.has_key
            && self.sshd.get("pubkeyauthentication") != "no"
            && (!self.is_root() || self.sshd.get("permitrootlogin") != "no")
    }
}

fn people() -> Result<Vec<Person>, String> {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let (groups, shadow) = (read("/etc/group"), read("/etc/shadow"));
    let sudoers = {
        let files = std::fs::read_dir("/etc/sudoers.d").into_iter().flatten();
        let mut all = read("/etc/sudoers");
        for f in files.flatten() {
            all.push('\n');
            all.push_str(&std::fs::read_to_string(f.path()).unwrap_or_default());
        }
        all
    };
    let mut out = Vec::new();
    let accounts = outgoing::accounts().into_values();
    for account in accounts.filter(|a| a.uid == 0 || a.can_log_in()).take(100) {
        let name = account.name.as_str();
        let member_of: BTreeSet<String> = groups
            .lines()
            .map(|l| l.split(':').collect::<Vec<_>>())
            .filter(|f| {
                f.len() > 3
                    && (f[2].parse() == Ok(account.gid) || f[3].split(',').any(|m| m == name))
            })
            .map(|f| f[0].to_string())
            .collect();
        let sshd = sshd_settings(&[], Some(name))?;
        if !sshd.lets_in(name, &member_of) {
            continue;
        }
        let in_sudoers = sudoers.lines().any(|l| {
            let mut words = l.split_whitespace();
            words.next() == Some(name) && words.any(|w| w.contains("ALL"))
        });
        let hash = (shadow.lines().map(|l| l.split(':').collect::<Vec<_>>()))
            .find(|f| f[0] == name)
            .and_then(|f| f.get(1).map(|h| h.to_string()));
        out.push(Person {
            admin: account.uid == 0
                || in_sudoers
                || ["sudo", "wheel", "admin"]
                    .iter()
                    .any(|g| member_of.contains(*g)),
            has_key: has_key(&account, &sshd),
            has_password: !hash.is_some_and(|h| h.starts_with(['!', '*'])),
            sshd,
            account,
        });
    }
    Ok(out)
}

fn has_key(who: &Account, sshd: &Sshd) -> bool {
    // Keys that come from elsewhere: whoever set that up knows who has one.
    let elsewhere = |k| !matches!(sshd.get(k), "" | "none");
    elsewhere("authorizedkeyscommand")
        || elsewhere("trustedusercakeys")
        || sshd.all("authorizedkeysfile").any(|f| {
            let f = f.replace("%h", &who.home).replace("%u", &who.name);
            let text = std::fs::read_to_string(Path::new(&who.home).join(f)).unwrap_or_default();
            let mut lines = text.lines().map(str::trim);
            lines.any(|l| !l.is_empty() && !l.starts_with('#'))
        })
}

fn ssh(offered: &[Offered]) -> Look {
    let installed = ["/usr/sbin/sshd", "/usr/local/sbin/sshd", "/sbin/sshd"];
    if !installed.iter().any(|p| Path::new(p).exists()) {
        return Ok((vec![], "there is no SSH server here".into()));
    }
    // Where systemd listens in its place, sshd runs only once somebody has connected.
    let some_sshd = |o: &Offered| {
        o.programs
            .iter()
            .any(|p| p.starts_with("sshd") || p == "systemd")
    };
    let sshd = match sshd_settings(&[], None) {
        Err(_) if !offered.iter().any(|o| some_sshd(o) || o.port == 22) => {
            return Ok((vec![], "the SSH server does not run".into()));
        }
        other => other?,
    };
    let ports = sshd.ports();
    let runs = |o: &Offered| {
        !o.udp && (ports.contains(&o.port) || o.programs.iter().any(|p| p.starts_with("sshd")))
    };
    if !offered.iter().any(runs) {
        return Ok((vec![], "the SSH server does not run".into()));
    }
    let people = people()?;
    let found = [passwords(&sshd, &people), root_login(&people)];
    Ok((
        found.into_iter().flatten().collect(),
        "no login with a password, none as root".into(),
    ))
}

fn passwords(sshd: &Sshd, people: &[Person]) -> Option<Finding> {
    let open: Vec<&Person> = people.iter().filter(|p| p.password_is_enough()).collect();
    if open.is_empty() && !sshd.takes_a_password() {
        return None;
    }
    let guessable: Vec<&Person> = open.iter().copied().filter(|p| p.has_password).collect();
    let others = || people.iter().filter(|p| !p.is_root());
    let sentence = if guessable.is_empty() {
        "SSH accepts passwords, and although nobody here has one now, the first one that is set \
         can be guessed."
            .to_string()
    } else if others().count() > 0 && others().all(Person::password_is_enough) {
        "SSH lets people log in with a password, which can be guessed.".into()
    } else {
        let names: Vec<String> = guessable
            .iter()
            .map(|p| format!("`{}`", p.name()))
            .collect();
        let names = names.join(", ");
        format!("SSH lets {names} log in with a password, which can be guessed.")
    };

    // Who would still get in, and could put things right?
    if !people.iter().any(|p| p.admin && p.can_enter_with_a_key()) {
        let can_enter = |p: &&Person| !p.is_root() || p.sshd.get("permitrootlogin") == "yes";
        let who = people.iter().filter(can_enter).max_by_key(|p| p.admin);
        return Some(copy_a_key(sentence, who));
    }
    let mut set = vec!["PasswordAuthentication no"];
    let keyboard = |s: &Sshd| s.get("kbdinteractiveauthentication") == "yes";
    if keyboard(sshd) || open.iter().any(|p| keyboard(&p.sshd)) {
        set.push("KbdInteractiveAuthentication no");
    }
    let good = |s: &Sshd| !s.takes_a_password();
    let (command, note) = change_sshd(&set, "000-no-passwords.conf", &open, &good);
    Some(finding(sentence, command, &note))
}

fn root_login(people: &[Person]) -> Option<Finding> {
    let root = people.iter().find(|p| p.is_root())?;
    if matches!(
        root.sshd.get("permitrootlogin"),
        "no" | "forced-commands-only"
    ) {
        return None;
    }
    let sentence = if root.password_is_enough() && root.has_password {
        "root can log in over SSH with a password, so one right guess gives away the whole server."
    } else {
        "root can log in over SSH, so one stolen key gives away the whole server."
    };
    let mut admins = people.iter().filter(|p| p.admin && !p.is_root()).peekable();
    if admins.peek().is_none() {
        return Some(finding(
            sentence,
            "u=NAME; sudo adduser $u && sudo usermod -aG sudo $u && sudo install -d -m 700 -o $u \
             -g $u /home/$u/.ssh && sudo install -m 600 -o $u -g $u /root/.ssh/authorized_keys \
             /home/$u/.ssh/",
            "First a user of your own who can become root, because otherwise you could not get in\n\
             any more. This one gets the keys that root has. When you can log in as them, run the\n\
             audit again: then it has the command that keeps root out.",
        ));
    }
    if !admins.clone().any(Person::can_enter_with_a_key) {
        return Some(copy_a_key(sentence.into(), admins.next()));
    }
    let good = |s: &Sshd| s.get("permitrootlogin") == "no";
    let (command, note) = change_sshd(
        &["PermitRootLogin no"],
        "000-no-root-login.conf",
        &[root],
        &good,
    );
    Some(finding(sentence, command, &note))
}

fn copy_a_key(sentence: String, who: Option<&Person>) -> Finding {
    let who = who.map_or("root", Person::name);
    finding(
        sentence,
        format!("ssh-copy-id {who}@THIS-SERVER"),
        "First this, on your own computer, because without a key you could not get in any more.\n\
         When you can log in without the password, run the audit again: then it has the command\n\
         that turns this off.",
    )
}

/// The command that gives sshd the settings `set`, so that they hold for `people`.
fn change_sshd(
    set: &[&str],
    file: &str,
    people: &[&Person],
    good: &dyn Fn(&Sshd) -> bool,
) -> (String, String) {
    let text = std::fs::read_to_string(SSHD_CONFIG).unwrap_or_default();
    // sshd takes the first value that it finds. Is a file of its own read first?
    let first = (text.lines().map(str::trim))
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or_default();
    let mut words = first.split_whitespace();
    let drop_in = words
        .next()
        .is_some_and(|w| w.eq_ignore_ascii_case("include"))
        && words.any(|w| w.trim_start_matches("/etc/ssh/") == "sshd_config.d/*.conf");
    // Except that a `Match` for somebody goes before what is there for everybody.
    let enough =
        (people.iter()).all(|p| sshd_settings(set, Some(p.name())).is_ok_and(|s| good(&s)));

    let unit = ["/usr/lib/systemd/system", "/lib/systemd/system"]
        .iter()
        .any(|d| Path::new(d).join("ssh.service").exists());
    let unit = if unit { "ssh" } else { "sshd" };
    let reload = format!("sudo sshd -t && sudo systemctl try-reload-or-restart {unit}");
    let careful = "Stay logged in, and try a new login from a second window.";
    if drop_in {
        let mut lines: Vec<String> = set.iter().map(|s| format!("'{s}'")).collect();
        if !enough {
            lines.insert(0, "'Match all'".into());
        }
        let lines = lines.join(" ");
        let to = format!("sudo tee {DROP_INS}/{file} >/dev/null");
        let command = format!("printf '%s\\n' {lines} | {to} && {reload}");
        (command, careful.into())
    } else if enough {
        let lines = set.join("\\n");
        let command = format!("sudo sed -i '1i {lines}' {SSHD_CONFIG} && {reload}");
        (command, careful.into())
    } else {
        let note = format!(
            "It is set below a line that begins with `Match`. Make that: {}.\n{careful}",
            set.join(", ")
        );
        (format!("sudoedit {SSHD_CONFIG} && {reload}"), note)
    }
}

// --- programs that listen -------------------------------------------------------------

/// Whether somebody on the internet could have a way to it.
fn is_public(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => {
            let [x, y, ..] = a.octets();
            !(a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_multicast()
                || (x == 100 && (64..128).contains(&y)))
        }
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => is_public(v4.into()),
            None => {
                let first = a.segments()[0];
                !(a.is_loopback()
                    || a.is_multicast()
                    || (first & 0xffc0) == 0xfe80
                    || (first & 0xfe00) == 0xfc00)
            }
        },
    }
}

fn listeners(offered: &[Offered], ssh_ports: &[u16]) -> (Vec<Finding>, String) {
    let mut out = Vec::new();
    for o in offered {
        let meant_for_all = match o.udp {
            false => ssh_ports.contains(&o.port) || matches!(o.port, 80 | 443),
            // HTTP/3, and the answers to this host's own question for an address.
            true => matches!(o.port, 443 | 68 | 546),
        };
        // What Docker publishes is looked at on its own.
        let docker = o.programs.contains("docker-proxy");
        if meant_for_all || docker || !o.addrs.iter().any(|a| is_public(*a)) {
            continue;
        }
        let names: Vec<String> = (o.programs.iter())
            .map(|p| match p.as_str() {
                "?" => "A program without a name".to_string(),
                p => format!("`{}`", shown(p, 30)),
            })
            .collect();
        let now = match o.now {
            Some(Reach::Anyone) => "anyone can connect",
            Some(Reach::Some) => "the firewall lets some addresses in",
            Some(Reach::Nobody) => "only the firewall keeps strangers out",
            None => "it is not known whether the firewall keeps strangers out",
        };
        let from = if o.addrs.iter().any(IpAddr::is_unspecified) {
            "from everywhere"
        } else {
            "on a public address"
        };
        let (command, note) = make_private(o);
        out.push(finding(
            format!(
                "{} listens for connections {from} (port {}), and {now}.",
                names.join(" and "),
                o.name
            ),
            command,
            &note,
        ));
    }
    let fine = "only SSH and the web server can be reached from outside";
    (out, fine.into())
}

/// How to have it listen on 127.0.0.1 only. There is no way that works for all.
fn make_private(o: &Offered) -> (String, String) {
    let has = |names: &[&str]| {
        o.programs
            .iter()
            .any(|p| names.iter().any(|n| p.starts_with(n)))
    };
    if has(&["postgres"]) {
        return (
            "sudo -u postgres psql -c \"ALTER SYSTEM SET listen_addresses = 'localhost'\" && \
             sudo systemctl restart postgresql"
                .into(),
            "Programs on this server still reach it, at 127.0.0.1.".into(),
        );
    }
    if o.pids.contains(&1) {
        if let Some(socket) = socket_unit(o.port) {
            return (
                format!("sudo systemctl disable --now {socket}"),
                "systemd starts something when somebody connects. This turns it off.".into(),
            );
        }
    }
    let unit = o.pids.iter().find_map(|p| unit_of(*p));
    let restart = unit.as_ref().map_or("start it again".to_string(), |u| {
        format!("sudo systemctl restart {u}")
    });
    if let (Some(u), true) = (
        &unit,
        has(&["node", "MainThread", "next-server", "npm", "bun", "deno"]),
    ) {
        return (
            format!("sudo systemctl edit {u}"),
            format!(
                "Add the two lines `[Service]` and `Environment=HOST=127.0.0.1 \
                 HOSTNAME=127.0.0.1`,\nthen: {restart}\nMany frameworks read one of these. If yours \
                 does not, its code has to say so:\nlisten({}, '127.0.0.1')",
                o.port
            ),
        );
    }
    let look = match &unit {
        Some(u) => format!("sudo systemctl cat {u}"),
        None => format!("sudo ss -tulnp 'sport = :{}'", o.port),
    };
    let note = format!(
        "This shows what it is and how it is started. Set its address to 127.0.0.1, there or in\n\
         its settings (often called `bind`, `host` or `listen`), then: {restart}"
    );
    (look, note)
}

/// The service a process belongs to.
fn unit_of(pid: u32) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let path = text.lines().find_map(|l| l.strip_prefix("0::"))?;
    let unit = path.split('/').rfind(|p| p.ends_with(".service"))?;
    (!unit.starts_with("user@")).then(|| quoted(unit.trim_end_matches(".service")))
}

fn socket_unit(port: u16) -> Option<String> {
    let mut ask = Command::new("systemctl");
    ask.args(["list-sockets", "--no-legend", "--no-pager"]);
    let out = run_bounded(ask, Duration::from_secs(10)).ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let found = text.lines().find_map(|l| {
        let mut words = l.split_whitespace();
        let listens = words.next()?.rsplit_once(':')?.1 == port.to_string();
        listens.then(|| words.find(|w| w.ends_with(".socket")))?
    });
    found.map(quoted)
}

// --- Docker ---------------------------------------------------------------------------

fn docker() -> Look {
    // Asking can start it, where systemd listens in its place.
    let running = std::fs::read_dir("/proc").into_iter().flatten().flatten();
    let runs = running
        .map(|p| p.path().join("comm"))
        .any(|comm| std::fs::read_to_string(comm).is_ok_and(|name| name.trim() == "dockerd"));
    if !runs {
        return Ok((vec![], "it does not run here".into()));
    }
    let mut ask = Command::new("docker");
    ask.args(["ps", "--no-trunc", "--format"])
        .arg("{{.Names}}|{{.Ports}}|{{.Label \"com.docker.compose.project.config_files\"}}");
    let out = run_bounded(ask, Duration::from_secs(20)).map_err(|e| format!("docker: {e}"))?;
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr);
        return Err(why.lines().next().unwrap_or("docker ps failed").to_string());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok((
        text.lines().filter_map(published).collect(),
        "publishes nothing but web ports to the outside".into(),
    ))
}

/// A published port: `0.0.0.0:8000-8002->9000-9002/udp`.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Published {
    /// "8000-8002"
    outside: String,
    /// "9000-9002"
    inside: String,
    proto: String,
}

fn published(line: &str) -> Option<Finding> {
    let mut f = line.splitn(3, '|');
    let (name, ports, files) = (f.next()?, f.next()?, f.next().unwrap_or(""));
    let open: BTreeSet<Published> = ports
        .split(", ")
        .filter_map(|p| {
            let (from, to) = p.split_once("->")?;
            let (addr, outside) = from.rsplit_once(':')?;
            let addr: IpAddr = addr.trim_matches(['[', ']']).parse().ok()?;
            let (inside, proto) = to.split_once('/')?;
            let wanted = is_public(addr) && !["80", "443"].contains(&outside);
            wanted.then(|| Published {
                outside: outside.into(),
                inside: inside.into(),
                proto: proto.into(),
            })
        })
        .collect();
    if open.is_empty() {
        return None;
    }
    let list: Vec<String> = (open.iter())
        .map(|p| format!("{}/{}", p.outside, p.proto))
        .collect();
    let many = list.len() > 1 || list[0].contains('-');
    let sentence = format!(
        "Docker lets everyone reach port{} {} of the container `{}`, past this firewall and past \
         ufw.",
        if many { "s" } else { "" },
        list.join(", "),
        shown(name, 60)
    );
    let local = |p: &Published| format!("127.0.0.1:{}:{}", p.outside, p.inside);
    if files.is_empty() {
        let drops: Vec<String> = (open.iter())
            .map(|p| {
                format!(
                    "sudo iptables -I DOCKER-USER -p {} -m conntrack --ctorigdstport {} --ctdir \
                     ORIGINAL -j DROP",
                    quoted(&p.proto),
                    quoted(&p.outside.replace('-', ":"))
                )
            })
            .collect();
        let options: Vec<String> = open.iter().map(|p| format!("-p {}", local(p))).collect();
        return Some(finding(
            sentence,
            drops.join(" && "),
            &format!(
                "This lasts until the server is restarted. For good: create the container again\n\
                 with {}",
                shown(&options.join(" "), 200)
            ),
        ));
    }
    let files: Vec<String> = files.split(',').map(quoted).collect();
    let changes: Vec<String> = (open.iter())
        .map(|p| format!("`{}:{}` to `{}`", p.outside, p.inside, local(p)))
        .collect();
    Some(finding(
        sentence,
        format!(
            "sudoedit {} && sudo docker compose -f {} up -d",
            files.join(" "),
            files.join(" -f ")
        ),
        &format!("Under `ports:` change {}.", shown(&changes.join(", "), 300)),
    ))
}

// --- updates --------------------------------------------------------------------------

fn updates() -> Look {
    let mut found = Vec::new();
    if Path::new("/run/reboot-required").exists() {
        found.push(finding(
            "An update is installed that only works after a restart of the server.",
            "sudo systemctl reboot",
            "Until then the old program, often the kernel, goes on running with its known holes.",
        ));
    }
    let refresh = "sudo apt-get update";
    let unknown = |why: String| {
        finding(
            format!("Nobody knows which security updates are missing, because {why}."),
            refresh,
            "Then run the audit again.",
        )
    };
    let mut ask = Command::new("apt-get");
    // A rehearsal. Without the last two it would write its cache.
    ask.args(["-s", "-o", "Debug::NoLocking=true"])
        .args([
            "-o",
            "Dir::Cache::pkgcache=",
            "-o",
            "Dir::Cache::srcpkgcache=",
        ])
        .arg("dist-upgrade")
        .env("LC_ALL", "C");
    let out = match run_bounded(ask, Duration::from_secs(60)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err("there is no apt here, and this knows no other way to ask".into());
        }
        out => out.map_err(|e| format!("apt-get: {e}"))?,
    };
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr);
        return Err(why.lines().next().unwrap_or("apt-get failed").to_string());
    }
    let waiting = Waiting::read(&String::from_utf8_lossy(&out.stdout));

    let lists = std::fs::read_dir(APT_LISTS).into_iter().flatten().flatten();
    let fetched = (lists.map(|f| f.file_name().to_string_lossy().into_owned()))
        .any(|n| n.ends_with("Release") || n.ends_with("Packages"));
    // Fetching leaves a trace in one of these, also when there was nothing new.
    let partial = format!("{APT_LISTS}/partial");
    let traces = [
        APT_LISTS,
        partial.as_str(),
        "/var/lib/apt/periodic/update-success-stamp",
    ];
    let age = traces.iter().filter_map(|p| age_of(Path::new(p))).min();
    if !fetched {
        found.push(unknown("the list of updates has never been fetched".into()));
    } else if let Some(days) = age.map(|a| a / DAY).filter(|d| *d >= 7) {
        found.push(unknown(format!("the list of updates is {days} days old")));
    }
    if !waiting.security.is_empty() {
        let n = waiting.security.len();
        let names: Vec<String> = (waiting.security.iter().take(6))
            .map(|p| shown(p, 60))
            .collect();
        let more = if n > 6 {
            format!(" and {} more", n - 6)
        } else {
            String::new()
        };
        found.push(finding(
            format!(
                "{n} security update{} waiting: {}{more}.",
                if n == 1 { " is" } else { "s are" },
                names.join(", ")
            ),
            format!("{refresh} && sudo apt-get dist-upgrade"),
            "It shows what it will do and asks first. The package `unattended-upgrades` does\n\
             this by itself every day.",
        ));
    }
    let mut fine = "none is waiting".to_string();
    if waiting.others > 0 {
        fine.push_str(&format!(" ({} other updates are)", waiting.others));
    }
    if waiting.held > 0 {
        fine.push_str(&format!(
            "; {} packages are held back and were not looked at",
            waiting.held
        ));
    }
    Ok((found, fine))
}

/// What `apt-get -s dist-upgrade` would do.
#[derive(Debug, Default, PartialEq, Eq)]
struct Waiting {
    security: BTreeSet<String>,
    others: usize,
    held: usize,
}

impl Waiting {
    fn read(text: &str) -> Waiting {
        let mut w = Waiting::default();
        let mut held = false;
        for l in text.lines() {
            if let Some(rest) = l.strip_prefix("Inst ") {
                // `name [old] (new Origin:Release/suite, … [arch])`; no [old]: a new one
                // that another needs.
                let (name, from) = rest.split_once(" (").unwrap_or((rest, ""));
                if from.to_ascii_lowercase().contains("-security") {
                    let name = name.split_whitespace().next().unwrap_or_default();
                    w.security.insert(name.to_string());
                } else {
                    w.others += 1;
                }
            }
            if held && l.starts_with(' ') {
                w.held += l.split_whitespace().count();
            } else {
                held = l.ends_with("have been kept back:");
            }
        }
        w
    }
}

// --- backups --------------------------------------------------------------------------

fn backups(folder: &Path) -> (Vec<Finding>, String) {
    let name = shown(&folder.to_string_lossy(), 200);
    let place = quoted(&folder.to_string_lossy());
    let sentence = match newest(folder) {
        Err(_) => format!("There is no folder {name}."),
        Ok(None) => format!("There is no backup in {name}."),
        Ok(Some(age)) if age >= 2 * DAY => {
            format!("The newest backup in {name} is {} days old.", age / DAY)
        }
        Ok(Some(age)) => {
            let hours = age / 3600;
            return (vec![], format!("the newest in {name} is {hours} hours old"));
        }
    };
    let note = "Let a timer do this every night, keep a copy on another machine, and try once to\n\
                restore one.";
    let postgres = (std::fs::read_dir("/proc").into_iter().flatten().flatten()).any(|p| {
        std::fs::read_to_string(p.path().join("comm")).is_ok_and(|n| n.trim() == "postgres")
    });
    // Under another name until it is complete: a dump that fails must not look like one.
    let (what, file) = if postgres {
        (
            "runuser -u postgres -- pg_dumpall | gzip",
            "postgres-$(date +%F).sql.gz",
        )
    } else {
        ("tar -cz /etc /home", "files-$(date +%F).tar.gz")
    };
    let command = format!(
        "sudo bash -o pipefail -c 'umask 077; mkdir -p \"$0\" && cd \"$0\" && f={file} && {what} > $f.part && mv $f.part $f' {place}"
    );
    (vec![finding(sentence, command, note)], String::new())
}

/// Seconds since the newest file below `dir` was written. Empty ones do not count:
/// that is what a backup leaves that has failed.
fn newest(dir: &Path) -> std::io::Result<Option<u64>> {
    fn walk(dir: &Path, depth: u32) -> std::io::Result<Option<u64>> {
        let mut best: Option<u64> = None;
        for e in std::fs::read_dir(dir)?.flatten() {
            let Ok(meta) = e.metadata() else { continue };
            let age = if meta.is_dir() && depth > 0 {
                walk(&e.path(), depth - 1).ok().flatten()
            } else if meta.is_file() && meta.len() > 0 {
                age(&meta)
            } else {
                None
            };
            best = best.into_iter().chain(age).min();
        }
        Ok(best)
    }
    walk(dir, 16)
}

fn age(meta: &std::fs::Metadata) -> Option<u64> {
    let written = meta.modified().ok()?;
    let since = SystemTime::now().duration_since(written);
    Some(since.map_or(0, |d| d.as_secs()))
}

fn age_of(path: &Path) -> Option<u64> {
    age(&std::fs::metadata(path).ok()?)
}

// --- printing -------------------------------------------------------------------------

/// Names come from programs and containers, which can call themselves anything.
fn shown(s: &str, most: usize) -> String {
    let plain = s.chars().map(|c| if c.is_control() { '?' } else { c });
    plain.take(most).collect()
}

/// The same for a command that somebody is going to paste into a root shell.
fn quoted(s: &str) -> String {
    let s = shown(s, 400);
    let safe = |c: char| c.is_ascii_alphanumeric() || "/._-:@%+,=".contains(c);
    if !s.is_empty() && !s.starts_with('-') && s.chars().all(safe) {
        return s;
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_addresses_that_the_internet_can_reach_are_public() {
        for (addr, want) in [
            ("0.0.0.0", true),
            ("::", true),
            ("198.18.0.1", true),
            ("2a01:4f8::1", true),
            ("::ffff:8.8.8.8", true),
            ("127.0.0.53", false),
            ("::1", false),
            ("10.0.0.3", false),
            ("172.17.0.1", false),
            ("100.100.1.1", false), // Tailscale
            ("fd7a:115c::1", false),
            ("fe80::1", false),
            ("::ffff:127.0.0.1", false),
        ] {
            assert_eq!(is_public(addr.parse().unwrap()), want, "{addr}");
        }
    }

    /// From apt 2.8 on Ubuntu 24.04 and apt 2.6 on Debian 12.
    #[test]
    fn apt_says_which_updates_are_for_security() {
        let w = Waiting::read(
            "Reading package lists...\n\
             The following packages have been kept back:\n  docker-ce docker-ce-cli\n\
             The following packages will be upgraded:\n  libc6 vim\n\
             2 upgraded, 1 newly installed, 0 to remove and 2 not upgraded.\n\
             Inst libc6 [2.39-0ubuntu8.13] (2.39-0ubuntu8.14 Ubuntu:24.04/noble-updates, \
             Ubuntu:24.04/noble-security [amd64]) []\n\
             Inst vim [1] (2 Ubuntu:24.04/noble-updates [amd64])\n\
             Inst linux-image-6.1.0-32-amd64 (6.1.129-1 Debian-Security:12/stable-security [amd64])\n\
             Conf libc6 (2.39-0ubuntu8.14 Ubuntu:24.04/noble-security [amd64])\n",
        );
        let names: Vec<&str> = w.security.iter().map(String::as_str).collect();
        assert_eq!(names, ["libc6", "linux-image-6.1.0-32-amd64"]);
        assert_eq!((w.others, w.held), (1, 2));
    }

    /// What goes into a root shell must not be written by a container.
    #[test]
    fn a_name_cannot_put_something_into_the_command() {
        let f = published("db|0.0.0.0:5432->5432/tcp|/srv/$(reboot)/it's;a.yaml\u{1b}[2J").unwrap();
        assert!(
            f.command
                .starts_with("sudoedit '/srv/$(reboot)/it'\\''s;a.yaml?[2J' && "),
            "{}",
            f.command
        );
        let f = published("x\u{1b}]0;|0.0.0.0:1;reboot->2/tcp|").unwrap();
        assert!(!f.sentence.contains('\u{1b}'));
        assert!(
            f.command.contains("--ctorigdstport '1;reboot' "),
            "{}",
            f.command
        );
        assert_eq!(quoted("-rf"), "'-rf'");
    }
}
