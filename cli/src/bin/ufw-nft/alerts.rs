//! `ufw-nft alerts`: tells the operator, through a webhook, what they would want to
//! know and would not see: rules that something else changed, a service that
//! stopped, an SSH login from a new address, a wave of attacks.
//!
//! `check` looks once and is run every minute by a timer. What it knows from the
//! last time is in [`MEMORY`]. It reads numbers, names and addresses, never a
//! request, so no message can have the contents of one.
//!
//! Nothing here protects against somebody who already is root on this machine: they
//! can turn this off as well. It is for everything that happens before that.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{IsTerminal, Write};
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use ufw_shared::json::{self, Json, JsonWriter};
use ufw_shared::policy_types::Cidr;

use crate::dashboard::{bounded::run_bounded, ruleset};
use crate::drift::{self, Drift};
use crate::state::{self, now_unix, State};
use crate::{nft_pipe, ssh_guard, web};

pub const TIMER: &str = "ufw-alerts.timer";
const SETTINGS: &str = "/etc/unified-firewall/alerts.conf";
const WEBHOOK: &str = "/etc/unified-firewall/alerts-webhook";
const MEMORY: &str = "/var/lib/unified-firewall/alerts-state.json";
const STATE_DIR: &str = "/var/lib/unified-firewall";

/// Discord refuses more than 2000 characters.
const LONGEST: usize = 1900;
const MOST_PENDING: usize = 40;
/// For how long an address counts as known after the last login from it.
const KNOWN_FOR: u64 = 90 * 86_400;
const MOST_KNOWN: usize = 1000;
const WINDOW: u64 = 600;
const HOUR: u64 = 3600;

pub fn cmd_alerts(args: &[String]) -> Result<(), String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["check"] => check(),
        ["status"] => status(),
        ["test"] => test(),
        ["set-webhook"] => set_webhook(),
        ["set-webhook", ..] => Err(
            "the address is a secret, and what stands in a command can be read by every user of \
             this machine. Run `ufw-nft alerts set-webhook` without it; it asks"
                .into(),
        ),
        _ => Err("usage: ufw-nft alerts status | set-webhook | test | check".into()),
    }
}

// --- settings ------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct Settings {
    services: Vec<String>,
    ssh_logins: bool,
    waf_attacks: u64,
    blocked_packets: u64,
    messages_per_hour: u64,
    restore_rules: bool,
}

impl Settings {
    fn load() -> Result<Settings, String> {
        match std::fs::read_to_string(SETTINGS) {
            Ok(text) => Settings::parse(&text).map_err(|e| format!("{SETTINGS}: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Settings::parse(""),
            Err(e) => Err(format!("{SETTINGS}: {e}")),
        }
    }

    fn parse(text: &str) -> Result<Settings, String> {
        let mut s = Settings {
            services: Vec::new(),
            ssh_logins: true,
            waf_attacks: 20,
            blocked_packets: 5000,
            messages_per_hour: 10,
            restore_rules: false,
        };
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or(format!("`{line}` is not `name = value`"))?;
            let (key, value) = (key.trim(), value.trim().trim_matches('"'));
            let bad = |what: &str| format!("`{key} = {value}`: expected {what}");
            let yes = || match value {
                "yes" => Ok(true),
                "no" => Ok(false),
                _ => Err(bad("yes or no")),
            };
            let number = || value.parse::<u64>().map_err(|_| bad("a number"));
            match key {
                "services" => {
                    for name in value.split_whitespace() {
                        if !is_unit_name(name) {
                            return Err(bad("names of services"));
                        }
                        s.services.push(full_name(name));
                    }
                }
                "ssh_logins" => s.ssh_logins = yes()?,
                "restore_rules" => s.restore_rules = yes()?,
                "waf_attacks" => s.waf_attacks = number()?,
                "blocked_packets" => s.blocked_packets = number()?,
                "messages_per_hour" => {
                    s.messages_per_hour = number()?;
                    if !(1..=60).contains(&s.messages_per_hour) {
                        return Err(bad("1 to 60"));
                    }
                }
                _ => return Err(format!("unknown setting `{key}`")),
            }
        }
        Ok(s)
    }
}

fn is_unit_name(name: &str) -> bool {
    !name.starts_with('-')
        && (name.bytes()).all(|b| b.is_ascii_alphanumeric() || b"@._:\\-".contains(&b))
}

fn full_name(name: &str) -> String {
    if name.ends_with(".service") {
        name.into()
    } else {
        format!("{name}.service")
    }
}

// --- the webhook's address --------------------------------------------------------

/// `Ok(None)` if there is none. No error ever has the address in it.
fn webhook() -> Result<Option<String>, String> {
    let meta = match std::fs::metadata(WEBHOOK) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{WEBHOOK}: {e}")),
    };
    if meta.uid() != 0 || meta.mode() & 0o077 != 0 {
        return Err(format!(
            "{WEBHOOK} can be read by others than root, so nothing is sent. Create a new \
             webhook, because the address may be known, and run:\n  \
             sudo chown root:root {WEBHOOK} && sudo chmod 600 {WEBHOOK}"
        ));
    }
    let text = std::fs::read_to_string(WEBHOOK).map_err(|e| format!("{WEBHOOK}: {e}"))?;
    let url = text.trim();
    if is_webhook(url) {
        Ok(Some(url.to_string()))
    } else {
        Err(format!(
            "{WEBHOOK} has no https:// address in it. Set it again: sudo ufw-nft alerts set-webhook"
        ))
    }
}

fn is_webhook(url: &str) -> bool {
    url.strip_prefix("https://").is_some_and(|rest| {
        rest.split('/').next().is_some_and(|host| !host.is_empty())
            && rest
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"\"'\\<>`".contains(&b))
    })
}

fn is_discord(url: &str) -> bool {
    let host = web::host(url).to_ascii_lowercase();
    ["discord.com", "discordapp.com"]
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

fn set_webhook() -> Result<(), String> {
    let stdin = std::io::stdin();
    let terminal = stdin.is_terminal();
    let echo = |on: &str| {
        let _ = Command::new("stty").arg(on).status();
    };
    if terminal {
        print!("Address of the webhook (it is not shown while you paste it): ");
        let _ = std::io::stdout().flush();
        echo("-echo");
    }
    let mut line = String::new();
    let read = stdin.read_line(&mut line);
    if terminal {
        echo("echo");
        println!();
    }
    read.map_err(|e| format!("could not read the address: {e}"))?;
    let url = line.trim();
    if !is_webhook(url) {
        return Err("that is not an https:// address; nothing was changed".into());
    }
    private_file(WEBHOOK, url)?;
    println!("Stored in {WEBHOOK}, which only root can read.");
    println!("  send a test:  sudo ufw-nft alerts test");
    println!("  turn it on:   sudo systemctl enable --now {TIMER}");
    Ok(())
}

/// Write a file that only its owner can read, in one step.
fn private_file(path: &str, text: &str) -> Result<(), String> {
    let at = |e: std::io::Error| crate::with_root_hint(&format!("{path}: {e}"));
    let tmp = format!("{path}.tmp");
    if let Some(dir) = Path::new(path).parent() {
        std::fs::create_dir_all(dir).map_err(at)?;
    }
    let _ = std::fs::remove_file(&tmp);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&tmp, path));
    written.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        at(e)
    })
}

// --- what it remembers ------------------------------------------------------------

type Numbers = BTreeMap<String, u64>;

#[derive(Default)]
struct Memory {
    /// Whether anything has been looked at before.
    started: bool,
    checked_at: u64,
    /// Everything that is wrong and has been reported, with what it was.
    problems: BTreeMap<String, String>,
    /// When something that should not be repeated every minute was last reported.
    told: Numbers,
    /// Addresses of SSH logins, with the time of the last one.
    known: Numbers,
    /// The last values of counters that only go up, until their owner restarts.
    counters: Numbers,
    /// What the counters have gained: when, attacks, packets.
    recent: Vec<[u64; 3]>,
    /// The messages of the last hour.
    sent: Vec<u64>,
    pending: Vec<String>,
    left_out: u64,
    /// See [`drift::check_known`].
    rules_seen: String,
}

impl Memory {
    fn load() -> Memory {
        let text = std::fs::read_to_string(MEMORY).unwrap_or_default();
        Memory::parse(&text).unwrap_or_default()
    }

    fn parse(text: &str) -> Option<Memory> {
        let v = json::parse(text).ok()?;
        let pairs = |k: &str| match v.get(k) {
            Some(Json::Object(p)) => p.clone(),
            _ => BTreeMap::new(),
        };
        let numbers = |k: &str| -> Numbers {
            let pairs = pairs(k).into_iter();
            pairs.filter_map(|(k, n)| Some((k, n.as_u64()?))).collect()
        };
        let text = |k: &str| v.get(k).and_then(Json::as_str).unwrap_or("");
        let list =
            |k: &str| -> Vec<u64> { text(k).split(' ').filter_map(|n| n.parse().ok()).collect() };
        Some(Memory {
            started: true,
            checked_at: v.get("checked_at")?.as_u64()?,
            problems: pairs("problems")
                .into_iter()
                .filter_map(|(k, t)| Some((k, t.as_str()?.to_string())))
                .collect(),
            told: numbers("told"),
            known: numbers("known"),
            counters: numbers("counters"),
            recent: <[u64]>::chunks_exact(&list("recent"), 3)
                .map(|c| [c[0], c[1], c[2]])
                .collect(),
            sent: list("sent"),
            pending: v
                .get("pending")?
                .as_array()?
                .iter()
                .filter_map(|l| Some(l.as_str()?.to_string()))
                .collect(),
            left_out: v.get("left_out").and_then(Json::as_u64).unwrap_or(0),
            rules_seen: text("rules_seen").to_string(),
        })
    }

    fn save(&self) -> Result<(), String> {
        let mut w = JsonWriter::with_capacity(4096);
        w.begin_object();
        w.u64_field("checked_at", self.checked_at);
        w.begin_object_field("problems");
        for (k, t) in &self.problems {
            w.str_field(k, t);
        }
        w.end_object();
        for (name, map) in [
            ("told", &self.told),
            ("known", &self.known),
            ("counters", &self.counters),
        ] {
            w.begin_object_field(name);
            for (k, n) in map {
                w.u64_field(k, *n);
            }
            w.end_object();
        }
        let joined = |n: &mut dyn Iterator<Item = u64>| -> String {
            n.map(|n| n.to_string()).collect::<Vec<_>>().join(" ")
        };
        w.str_field(
            "recent",
            &joined(&mut self.recent.iter().flatten().copied()),
        );
        w.str_field("sent", &joined(&mut self.sent.iter().copied()));
        w.str_array_field("pending", self.pending.iter().map(String::as_str));
        w.u64_field("left_out", self.left_out);
        w.str_field("rules_seen", &self.rules_seen);
        w.end_object();
        private_file(MEMORY, &w.finish())
    }

    /// `bad` is what is wrong with `what` at the moment: a mark that tells one
    /// trouble from another, and the sentence. Said once, and once that it is over.
    fn turn(
        &mut self,
        news: &mut Vec<String>,
        what: &str,
        bad: Option<(&str, String)>,
        good: &str,
    ) {
        match bad {
            Some((mark, text)) => {
                if self.problems.insert(what.into(), mark.into()).as_deref() != Some(mark) {
                    news.push(text);
                }
            }
            None => {
                if self.problems.remove(what).is_some() {
                    news.push(good.into());
                }
            }
        }
    }

    /// Whether `what` may be said now: not if it was in the last hour.
    fn may_tell(&mut self, what: &str, now: u64) -> bool {
        let quiet = (self.told.get(what)).is_some_and(|t| now.saturating_sub(*t) < HOUR);
        if !quiet {
            self.told.insert(what.into(), now);
        }
        !quiet
    }

    /// By how much a counter has grown. One that is smaller than before has been
    /// started again from zero; one that is seen first has grown by nothing.
    fn gained(&mut self, counter: &str, now: u64) -> u64 {
        match self.counters.insert(counter.into(), now) {
            None => 0,
            Some(before) if now < before => now,
            Some(before) => now - before,
        }
    }
}

// --- one look ----------------------------------------------------------------------

fn check() -> Result<(), String> {
    let settings = Settings::load()?;
    let now = now_unix();
    let mut mem = Memory::load();
    let first = !std::mem::replace(&mut mem.started, true);

    let mut news = Vec::new();
    let rules = watch_rules(&settings, &mut mem, &mut news);
    let services = watch_services(&settings, &mut mem, &mut news, now);
    let logins = watch_logins(&settings, &mut mem, &mut news, now, first);
    watch_attacks(&settings, &mut mem, &mut news, now, first);
    if first {
        // Also so that a person can see what is taken for normal from now on.
        news.insert(0, format!("Alerts are on.\n{rules}\n{services}\n{logins}"));
    }
    mem.checked_at = now;

    for n in &news {
        println!("{n}");
    }
    let news = news.iter().map(|n| shorten(n, 700));
    mem.pending.extend(news);
    let too_many = mem.pending.len().saturating_sub(MOST_PENDING);
    mem.pending.drain(..too_many);
    mem.left_out += too_many as u64;
    deliver(&settings, &mut mem, now)
}

/// The rules: are they the ones that were applied?
fn watch_rules(settings: &Settings, mem: &mut Memory, news: &mut Vec<String>) -> String {
    let _lock = match state::Lock::take() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("the rules were not compared this time: {e}");
            return String::new();
        }
    };
    let applied = state::load().filter(|st| !st.ruleset.is_empty());
    let none = applied.is_none().then(|| {
        "No policy is in force any more, so this firewall stops nothing. Somebody took it back \
         (`firewall revert`), or a trial ended without `firewall confirm`."
            .to_string()
    });
    let had = mem
        .counters
        .insert("policy".into(), applied.is_some().into());
    if had == Some(1) || mem.problems.contains_key("policy") {
        let bad = none.map(|text| ("none", text));
        mem.turn(news, "policy", bad, "A policy is in force again.");
    }
    let Some(st) = applied else {
        mem.problems.remove("rules");
        return "Firewall rules: no policy is applied.".into();
    };

    let found = match drift::check_known(&st, &mut mem.rules_seen) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("the rules could not be compared: {e}");
            return String::new();
        }
    };
    let (mark, mut text) = match &found {
        Drift::None => {
            let good = "The firewall's rules are the ones that were applied again.";
            mem.turn(news, "rules", None, good);
            return format!("Firewall rules: as applied ({}).", st.policy_name);
        }
        Drift::Gone => (
            "gone".to_string(),
            "The firewall's rules have been removed by something other than this firewall.".into(),
        ),
        Drift::Changed { missing, added } => (
            format!("{missing:?} {added:?}"),
            format!(
                "The firewall's rules have been changed by something other than this firewall.{}{}",
                quote("Missing", missing),
                quote("Added", added)
            ),
        ),
    };
    if settings.restore_rules && !st.is_trial() {
        match put_back(&st) {
            Ok(()) => {
                mem.problems.remove("rules");
                news.push(format!("{text}\nThe applied rules have been put back."));
                return String::new();
            }
            Err(e) => text.push_str(&format!("\nThey could not be put back: {}", one_line(&e))),
        }
    } else {
        text.push_str("\nTo load the applied rules again: sudo systemctl restart firewall-policy");
    }
    let mark = ufw_shared::hash::hex(&ufw_shared::hash::sha256(mark.as_bytes()));
    mem.turn(news, "rules", Some((&mark, text)), "");
    String::new()
}

fn put_back(st: &State) -> Result<(), String> {
    nft_pipe(&st.ruleset, false)?;
    match drift::check(st)? {
        Drift::None => Ok(()),
        _ => Err("they were changed again at once".into()),
    }
}

/// Some lines of nftables, as code.
fn quote(title: &str, lines: &[String]) -> String {
    const SHOWN: usize = 3;
    if lines.is_empty() {
        return String::new();
    }
    let mut out = format!("\n{title}:");
    for l in lines.iter().take(SHOWN) {
        let l = without_middle(&one_line(l).replace('`', "'"));
        out.push_str(&format!("\n`{l}`"));
    }
    if lines.len() > SHOWN {
        out.push_str(&format!("\nand {} more", lines.len() - SHOWN));
    }
    out
}

/// A rule says at its end what it is called.
fn without_middle(rule: &str) -> String {
    let c: Vec<char> = rule.chars().collect();
    if c.len() <= 160 {
        return rule.to_string();
    }
    let part = |c: &[char]| c.iter().collect::<String>();
    format!("{} … {}", part(&c[..90]), part(&c[c.len() - 60..]))
}

/// What systemd says about one service.
#[derive(Default)]
struct Unit {
    name: String,
    loaded: bool,
    enabled: bool,
    /// Runs, does something and ends; it does not stay.
    one_shot: bool,
    active: String,
    sub: String,
    restarts: u64,
}

/// Our own: reported when they are turned on and do not run. The last two end by
/// themselves and only count when they fail.
const OWN: [&str; 6] = [
    "firewall-policy.service",
    "ufw-daemon.service",
    "ufw-nft.service",
    "ufw-waf.service",
    "ufw-cloudflare.service",
    "ufw-license-check.service",
];

fn watch_services(
    settings: &Settings,
    mem: &mut Memory,
    news: &mut Vec<String>,
    now: u64,
) -> String {
    let mut names: Vec<&str> = OWN.to_vec();
    names.extend(settings.services.iter().map(String::as_str));
    let mut ask = Command::new("systemctl");
    ask.args(["show", "--no-pager"])
        .arg("--property=Id,LoadState,UnitFileState,Type,RemainAfterExit")
        .arg("--property=ActiveState,SubState,NRestarts")
        .arg("--")
        .args(&names);
    let units = match run_bounded(ask, Duration::from_secs(10)) {
        Ok(out) if out.status.success() => parse_units(&String::from_utf8_lossy(&out.stdout)),
        _ => return "Services: systemd does not answer, so none is watched.".into(),
    };

    let mut watched = Vec::new();
    for (asked, u) in names.iter().zip(&units) {
        let named = settings.services.iter().any(|s| s == asked);
        let name = asked.trim_end_matches(".service");
        let what = format!("service:{name}");
        let bad = match u.verdict() {
            _ if !u.loaded && named => Some((
                "unknown",
                format!("There is no service `{name}` on this machine ({SETTINGS})."),
            )),
            _ if !u.loaded => continue,
            _ if !named && !u.enabled && !u.one_shot => {
                mem.problems.remove(&what);
                continue;
            }
            // On its way up or down: look again in a minute.
            None => continue,
            Some(true) => None,
            Some(false) => {
                let how = if u.sub == "auto-restart" {
                    "keeps stopping as soon as it is started"
                } else if u.active == "failed" {
                    "has failed"
                } else {
                    "is not running"
                };
                let more = format!("Why: sudo journalctl -u {name} -n 30");
                Some(("down", format!("The service `{name}` {how}. {more}")))
            }
        };
        let fine = bad.is_none();
        mem.turn(
            news,
            &what,
            bad,
            &format!("The service `{name}` is all right again."),
        );
        if !u.one_shot {
            watched.push(name);
            // One that dies and is started again looks fine at every look.
            let times = mem.gained(&format!("restarts:{name}"), u.restarts);
            if fine && times > 0 && mem.may_tell(&what, now) {
                news.push(format!(
                    "The service `{name}` stopped by itself and systemd has started it again \
                     ({times} times). Why: sudo journalctl -u {name} -n 30"
                ));
            }
        }
    }
    format!("Services: {}.", watched.join(", "))
}

impl Unit {
    /// Whether it is as it should be. `None`: it is just being started or stopped.
    fn verdict(&self) -> Option<bool> {
        match (self.active.as_str(), self.sub.as_str()) {
            ("failed", _) | ("activating", "auto-restart") => Some(false),
            ("inactive", _) => Some(self.one_shot),
            ("active" | "reloading", _) => Some(true),
            _ => None,
        }
    }
}

/// One block of `Name=value` lines for each unit, in the order they were asked for.
fn parse_units(text: &str) -> Vec<Unit> {
    let blocks = text.trim().split("\n\n");
    blocks
        .map(|block| {
            let mut u = Unit::default();
            let (mut once, mut stays) = (false, false);
            for (key, value) in block.lines().filter_map(|l| l.split_once('=')) {
                match key {
                    "Id" => u.name = value.into(),
                    "LoadState" => u.loaded = value != "not-found",
                    "UnitFileState" => u.enabled = value.starts_with("enabled"),
                    "Type" => once = value == "oneshot",
                    "RemainAfterExit" => stays = value == "yes",
                    "ActiveState" => u.active = value.into(),
                    "SubState" => u.sub = value.into(),
                    "NRestarts" => u.restarts = value.parse().unwrap_or(0),
                    _ => {}
                }
            }
            u.one_shot = once && !stays;
            u
        })
        .collect()
}

/// SSH logins: from the journal, and from the connections that are open now, which
/// also works where there is no journal.
fn watch_logins(
    settings: &Settings,
    mem: &mut Memory,
    news: &mut Vec<String>,
    now: u64,
    first: bool,
) -> String {
    if !settings.ssh_logins {
        return "SSH logins: not watched.".into();
    }
    let since = if first {
        "-30d".to_string()
    } else {
        // Overlapping, because a login that is seen twice does no harm.
        format!("@{}", mem.checked_at.saturating_sub(10))
    };
    let (mut logins, readable) = match journal(&since) {
        Some(text) => (text.lines().filter_map(parse_login).collect(), true),
        None => (Vec::new(), false),
    };
    logins.extend((ssh_guard::clients().into_iter()).map(|ip| (String::new(), ip)));

    mem.known
        .retain(|_, last| now.saturating_sub(*last) < KNOWN_FOR);
    for (user, ip) in logins {
        let new = mem.known.insert(home_of(ip), now).is_none();
        if new && !first {
            let who = if user.is_empty() {
                String::new()
            } else {
                format!(" as `{}`", shorten(&one_line(&user).replace('`', "'"), 40))
            };
            news.push(format!(
                "SSH login{who} from {ip}, where nobody has logged in from in the last 90 days."
            ));
        }
    }
    while mem.known.len() > MOST_KNOWN {
        let oldest = mem.known.iter().min_by_key(|(_, t)| **t);
        let Some(key) = oldest.map(|(k, _)| k.clone()) else {
            break;
        };
        mem.known.remove(&key);
    }

    let mut out = match mem.known.len() {
        0 => "SSH logins: none so far, so the first one is reported.".to_string(),
        n => {
            let some: Vec<&str> = mem.known.keys().take(10).map(String::as_str).collect();
            let more = if n > 10 { ", …" } else { "" };
            format!(
                "SSH logins: known addresses are {}{more}. Is one of them not yours?",
                some.join(", ")
            )
        }
    };
    if !readable {
        out.push_str(
            " The system's log cannot be read, so only logins that are open while this looks are \
             noticed.",
        );
    }
    out
}

/// The lines sshd wrote about successful logins. Selected by fields that journald
/// fills in itself: any user can write a line that says it is from sshd.
fn journal(since: &str) -> Option<String> {
    let ask = |grep: bool| {
        let mut c = Command::new("journalctl");
        c.args(["--quiet", "--no-pager", "--output=cat", "--since", since]);
        if grep {
            c.arg("--grep=^Accepted ");
        }
        c.args(["_UID=0", "_COMM=sshd", "_COMM=sshd-session"]);
        c.stdin(Stdio::null());
        run_bounded(c, Duration::from_secs(20)).ok()
    };
    // `--grep` is a build option, and ends with 1 when nothing was found.
    let out = ask(true)?;
    if out.status.success() || (out.status.code() == Some(1) && out.stderr.is_empty()) {
        return Some(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let out = ask(false)?;
    (out.status.success()).then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `Accepted publickey for alice from 198.51.100.7 port 50000 ssh2: …`
fn parse_login(line: &str) -> Option<(String, IpAddr)> {
    let rest = line.strip_prefix("Accepted ")?.split_once(" for ")?.1;
    let (user, rest) = rest.split_once(" from ")?;
    let ip: IpAddr = rest
        .split_once(" port ")?
        .0
        .split('%')
        .next()?
        .parse()
        .ok()?;
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    Some((user.to_string(), ip))
}

/// What counts as the same address: for IPv6 the network, because the rest changes
/// every day.
fn home_of(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(_) => ip.to_string(),
        IpAddr::V6(_) => Cidr::new(ip, 64).map_or(ip.to_string(), |c| c.to_string()),
    }
}

/// Numbers that the WAF and the kernel keep, over the last ten minutes.
fn watch_attacks(
    settings: &Settings,
    mem: &mut Memory,
    news: &mut Vec<String>,
    now: u64,
    first: bool,
) {
    let (mut attacks, mut blocks) = (0, false);
    for (file, v) in waf_reports() {
        let n = |k: &str| v.get(k).and_then(Json::as_u64).unwrap_or(0);
        let counter = format!("waf:{file}");
        let total = n("flagged") + n("limited");
        // One that was not there at the last look has counted since then.
        if !first && !mem.counters.contains_key(&counter) {
            attacks += total;
        }
        attacks += mem.gained(&counter, total);
        blocks |= v.get("mode").and_then(Json::as_str) == Some("block");
    }
    let dropped: u64 = ruleset::load()
        .chains
        .iter()
        .flat_map(|c| &c.rules)
        .filter(|r| r.verdict == "drop" || r.verdict == "reject")
        .map(|r| r.packets)
        .sum();
    let packets = mem.gained("dropped", dropped);

    mem.recent.retain(|[t, ..]| now.saturating_sub(*t) < WINDOW);
    mem.recent.push([now, attacks, packets]);
    let sum = |i: usize| mem.recent.iter().map(|r| r[i]).sum::<u64>();
    let (attacks, packets) = (sum(1), sum(2));
    let over = |n: u64, limit: u64| limit > 0 && n >= limit;
    if over(attacks, settings.waf_attacks) && mem.may_tell("attacks", now) {
        let done = if blocks {
            ""
        } else {
            " It only reports them, it does not block."
        };
        news.push(format!(
            "The WAF took {attacks} requests in the last 10 minutes for attacks or for too many \
             from one visitor.{done} See them: sudo journalctl -u ufw-waf"
        ));
    }
    if over(packets, settings.blocked_packets) && mem.may_tell("packets", now) {
        news.push(format!(
            "The firewall dropped {packets} packets in the last 10 minutes. See where from: \
             sudo firewall"
        ));
    }
}

/// The WAF's numbers; one file for each instance that runs here.
fn waf_reports() -> Vec<(String, Json)> {
    let files = std::fs::read_dir(STATE_DIR).into_iter().flatten().flatten();
    files
        .filter_map(|f| {
            let name = f.file_name().into_string().ok()?;
            if !name.starts_with("ufw-waf") || !name.ends_with("status.json") {
                return None;
            }
            let v = json::parse(&std::fs::read_to_string(f.path()).ok()?).ok()?;
            Some((name, v))
        })
        .collect()
}

// --- sending -----------------------------------------------------------------------

/// Send what is waiting, as one message, if the limit allows it.
fn deliver(settings: &Settings, mem: &mut Memory, now: u64) -> Result<(), String> {
    mem.sent.retain(|t| now.saturating_sub(*t) < HOUR);
    let room = settings
        .messages_per_hour
        .saturating_sub(mem.sent.len() as u64);
    let url = webhook();
    let (true, true, Ok(Some(url))) = (!mem.pending.is_empty(), room > 0, &url) else {
        if matches!(url, Ok(None)) {
            mem.pending.clear(); // printed, and that is all there is to do
        }
        mem.save()?;
        return url.map(drop);
    };

    let mut lines = std::mem::take(&mut mem.pending);
    let left_out = std::mem::take(&mut mem.left_out);
    if room == 1 {
        lines.push(format!(
            "This was message {} of this hour, which is the limit. What follows is collected and \
             comes later.",
            settings.messages_per_hour
        ));
    }
    let body = body_for(url, &lines, left_out);
    mem.sent.push(now);
    // First this, then the message: if the disk is full, it would be sent again
    // every minute.
    mem.save()?;
    let Err(e) = web::post_json(url, &body) else {
        return Ok(());
    };
    if room == 1 {
        lines.pop();
    }
    mem.pending = lines;
    mem.left_out = left_out;
    if !e.unsure {
        mem.sent.pop();
    }
    mem.save()?;
    Err(format!(
        "the message could not be sent and is kept: {}",
        e.why
    ))
}

/// As much as fits, the newest before the older.
fn body_for(url: &str, lines: &[String], left_out: u64) -> String {
    let discord = is_discord(url);
    let host = hostname();
    let mut out = if discord { format!("**{host}**") } else { host };
    let mut room = LONGEST.saturating_sub(out.chars().count() + 60);
    let mut fit = 0;
    for l in lines.iter().rev() {
        let n = l.chars().count() + 3;
        if n > room {
            break;
        }
        room -= n;
        fit += 1;
    }
    let left_out = left_out + (lines.len() - fit) as u64;
    if left_out > 0 {
        out.push_str(&format!(
            "\n{left_out} older ones are left out here; they are in the log."
        ));
    }
    for l in &lines[lines.len() - fit..] {
        out.push_str(&format!("\n• {l}"));
    }
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_object();
    if discord {
        w.str_field("content", &out);
        // A rule's comment or a user's name must not call everybody.
        w.begin_object_field("allowed_mentions");
        w.begin_array_field("parse");
        w.end_array();
        w.end_object();
    } else {
        w.str_field("text", &out);
    }
    w.end_object();
    w.finish()
}

fn hostname() -> String {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let plain = |c: &char| c.is_ascii_alphanumeric() || "-._".contains(*c);
    name.trim().chars().filter(plain).take(64).collect()
}

fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn shorten(s: &str, most: usize) -> String {
    if s.chars().count() <= most {
        return s.to_string();
    }
    let mut out: String = s.chars().take(most - 1).collect();
    out.push('…');
    out
}

fn test() -> Result<(), String> {
    let url = webhook()?.ok_or("there is no webhook yet: sudo ufw-nft alerts set-webhook")?;
    let line = "This is a test. Alerts from this firewall arrive here.".to_string();
    web::post_json(&url, &body_for(&url, &[line], 0))
        .map_err(|e| format!("the test was not delivered: {}", e.why))?;
    println!("Delivered. Look at the channel.");
    Ok(())
}

fn status() -> Result<(), String> {
    let settings = Settings::load()?;
    let on = (Command::new("systemctl")
        .args(["is-active", "--quiet", TIMER])
        .status())
    .is_ok_and(|s| s.success());
    println!(
        "Alerts are {}.",
        if on {
            "on: a look every minute".to_string()
        } else {
            format!("off. To turn them on: sudo systemctl enable --now {TIMER}")
        }
    );
    match webhook() {
        Ok(Some(url)) if is_discord(&url) => println!("  sent to      a Discord webhook"),
        Ok(Some(_)) => println!("  sent to      a webhook"),
        Ok(None) => println!("  sent to      nobody yet: sudo ufw-nft alerts set-webhook"),
        Err(e) => println!("  sent to      nobody: {e}"),
    }
    let yes = |b| if b { "yes" } else { "no" };
    let names: Vec<&str> = (settings.services.iter())
        .map(|s| s.trim_end_matches(".service"))
        .collect();
    println!("  services     this firewall's own {}", names.join(" "));
    println!("  SSH logins   {}", yes(settings.ssh_logins));
    println!("  WAF attacks  {} in 10 minutes", settings.waf_attacks);
    println!(
        "  packets      {} dropped in 10 minutes",
        settings.blocked_packets
    );
    println!(
        "  at most      {} messages an hour",
        settings.messages_per_hour
    );
    println!("  put changed rules back   {}", yes(settings.restore_rules));
    let mem = Memory::load();
    if mem.started {
        let ago = now_unix().saturating_sub(mem.checked_at);
        println!(
            "\nLast look: {ago} seconds ago. Messages waiting: {}.",
            mem.pending.len()
        );
        let open: BTreeSet<&str> = mem.problems.keys().map(String::as_str).collect();
        for p in open {
            println!("  not in order: {p}");
        }
        let known: Vec<&str> = mem.known.keys().map(String::as_str).collect();
        println!("Known SSH addresses: {}", known.join(", "));
    }
    println!("\nSettings: {SETTINGS}");
    Ok(())
}
