//! What a policy changes on this host, said before it is loaded.
//!
//! For every program that listens for connections: who can reach it now, and who
//! can once the policy is in force. "Reach" is the answer of this firewall and
//! of the distribution's `ufw` together, because a connection needs both. Other
//! firewalls are named but not judged. All of them are only read, never changed.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;

use ufw_policy_lang::compiler::linux::{NftMode, NftModel};
use ufw_shared::policy_types::{
    Action, Cidr, CompiledPolicy, Decision, Direction, FlowContext, PortMatch, Protocol, RatePer,
};

use crate::cloudflare;
use crate::dashboard::services;
use crate::outgoing::{self, GitRemote};
use crate::ssh_guard::route_towards;
use crate::{compile_ruleset, loaded_ruleset, nft_run, state, CompiledRuleset, LOCAL_RULES};

/// Ordinary public addresses, to stand for "somebody on the internet". The first
/// that the rules do not single out is used. Nothing is ever sent to them.
pub const STRANGERS_V4: [&str; 4] = [
    "45.33.32.156",
    "93.184.216.34",
    "185.199.108.153",
    "8.26.56.26",
];
const STRANGERS_V6: [&str; 3] = ["2a01:4f8::1", "2600:1406::1", "2a00:1450::1"];

/// The report on loading `new`, ready to print. `git`: see
/// [`outgoing::git_over_ssh`]; `None` if the operator named no folder.
pub fn report(new: &CompiledRuleset, git: Option<&BTreeSet<GitRemote>>) -> String {
    let ufw = Ufw::read();
    let after = Rules::of(&new.policy, mode_of(new.packet_only), ufw.as_ref());
    let loaded = loaded_now();
    let before = match &loaded {
        Loaded::Nothing => Some(Rules {
            own: None,
            ufw: ufw.as_ref(),
        }),
        Loaded::This(c) => Some(Rules::of(&c.policy, mode_of(c.packet_only), ufw.as_ref())),
        Loaded::Unknown => None,
    };
    let outside = Outside::new(
        [Some(&after), before.as_ref()].into_iter().flatten(),
        ufw.as_ref(),
    );

    let mut table = vec![["PORT", "PROGRAM", "NOW", "AFTER"].map(String::from)];
    let mut advice = String::new();
    for s in listening() {
        let docker = s.programs.contains("docker-proxy");
        let now = before.as_ref().map(|r| r.who(&s, &outside));
        let then = after.who(&s, &outside);
        // A policy that allows by default lets everything in, and not because
        // anybody wants the database reached from outside.
        if new.restrictive && then == (Who::Nobody { ufw: true }) && !docker {
            advice.push_str(&format!(
                "  {}: this policy lets connections in, ufw does not. To open it: sudo ufw allow {}\n",
                s.name(),
                s.name()
            ));
        }
        let programs: Vec<&str> = s.programs.iter().map(String::as_str).collect();
        table.push(if docker {
            let past = "not filtered here: Docker".to_string();
            [s.name(), programs.join(" "), past.clone(), past]
        } else {
            let now = now.map_or("not known".to_string(), |w| w.to_string());
            [s.name(), programs.join(" "), now, then.to_string()]
        });
    }

    let mut out = String::from("What this changes on this host");
    if new.own > 0 {
        out.push_str(&format!(",\nwith your own rules from {LOCAL_RULES}"));
    }
    out.push_str(":\n\n");
    for note in &new.own_notes {
        out.push_str(&format!("  note: {note}\n\n"));
    }
    if table.len() == 1 {
        out.push_str("  No program here listens for connections from other machines.\n");
    } else {
        out.push_str(&columns(&table));
        out.push_str(
            "\n  Programs that only this machine itself can reach (127.0.0.1) are not listed.\n",
        );
    }
    if before.is_none() {
        out.push_str(
            "  NOW is not known: the rules that are loaded come from a policy file that has\n  \
             changed since, or from another version.\n",
        );
    }
    out.push_str(&format!(
        "  Outgoing connections now: {}. Afterwards: {}.\n",
        before
            .as_ref()
            .map_or("not known".into(), |r| r.outgoing(&outside)),
        after.outgoing(&outside)
    ));
    out.push_str(&advice);
    out.push_str(&stopped_on_the_way_out(&after, &outside, git));
    if new.sources.is_some() {
        out.push_str(&format!(
            "\n  Cloudflare's addresses: the list is as of {}. {}\n",
            cloudflare::current().as_of,
            cloudflare::update_hint()
        ));
    }
    out.push_str(&other_firewalls(ufw.as_ref()));
    out
}

/// Who on the internet gets through to something, as the rules are now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    Anyone,
    Some,
    Nobody,
}

/// A program that listens on more than 127.0.0.1.
pub struct Offered {
    /// "5432/tcp"
    pub name: String,
    pub port: u16,
    pub udp: bool,
    pub programs: BTreeSet<String>,
    pub pids: BTreeSet<u32>,
    pub addrs: BTreeSet<IpAddr>,
    /// `None` if the loaded rules cannot be told.
    pub now: Option<Reach>,
}

pub fn offered() -> Vec<Offered> {
    let ufw = Ufw::read();
    let loaded = loaded_now();
    let rules = match &loaded {
        Loaded::Nothing => Some(Rules {
            own: None,
            ufw: ufw.as_ref(),
        }),
        Loaded::This(c) => Some(Rules::of(&c.policy, mode_of(c.packet_only), ufw.as_ref())),
        Loaded::Unknown => None,
    };
    let outside = Outside::new(rules.iter(), ufw.as_ref());
    let services = listening().into_iter();
    services
        .map(|s| Offered {
            now: rules.as_ref().map(|r| match r.who(&s, &outside) {
                Who::Anyone(_) => Reach::Anyone,
                Who::Only(..) => Reach::Some,
                Who::Nobody { .. } => Reach::Nobody,
            }),
            name: s.name(),
            port: s.port,
            udp: s.proto == Protocol::Udp,
            programs: s.programs,
            pids: s.pids,
            addrs: s.addrs,
        })
        .collect()
}

/// What leaves this host now, or would at the next deploy, and could no longer.
fn stopped_on_the_way_out(
    after: &Rules,
    outside: &Outside,
    git: Option<&BTreeSet<GitRemote>>,
) -> String {
    /// How many to print: a list nobody reads helps nobody.
    const SHOWN: usize = 15;
    let goes = |proto, p: &Peer, port, user: Option<u32>| {
        after
            .own_says(proto, Direction::Outbound, p, p.here, port, user)
            .is_some()
    };
    // Where a packet to somebody would leave, asked once per address.
    let mut ways: BTreeMap<IpAddr, Option<Peer>> = BTreeMap::new();
    let mut lines: BTreeSet<String> = BTreeSet::new();
    for c in outgoing::connections() {
        if ways.len() >= 500 {
            break;
        }
        let way = ways.entry(c.to).or_insert_with(|| Peer::new(c.to));
        let Some(peer) = way.as_ref() else { continue };
        let proto = if c.proto == "tcp" {
            Protocol::Tcp
        } else {
            Protocol::Udp
        };
        if !goes(proto, peer, c.port, Some(c.uid)) {
            lines.insert(format!(
                "    {} (user {})  to  {} port {}/{}\n",
                c.program, c.user, c.to, c.port, c.proto
            ));
        }
    }

    let mut out = String::new();
    if !lines.is_empty() {
        out.push_str(
            "\n  Open right now, and something this policy would stop the next time it connects:\n",
        );
        out.extend(lines.iter().take(SHOWN).map(String::as_str));
        if lines.len() > SHOWN {
            out.push_str(&format!("    and {} more\n", lines.len() - SHOWN));
        }
    }
    let to_anyone = |port, user| {
        outside
            .strangers
            .iter()
            .any(|p| goes(Protocol::Tcp, p, port, user))
    };
    let blocked: Vec<&GitRemote> = git
        .into_iter()
        .flatten()
        .filter(|r| {
            let known = outgoing::addresses_of(&r.host);
            let ways: Vec<Peer> = known.into_iter().filter_map(Peer::new).collect();
            // By the one it belongs to, which is who fetches into it.
            let by = Some(r.owner);
            !if ways.is_empty() {
                to_anyone(r.port, by)
            } else {
                ways.iter().any(|p| goes(Protocol::Tcp, p, r.port, by))
            }
        })
        .collect();
    if !blocked.is_empty() {
        out.push_str(
            "\n  Git over SSH, which this policy would stop. A deploy that fetches from there fails:\n",
        );
        for r in blocked.iter().take(SHOWN) {
            out.push_str(&format!(
                "    {}  {}  (port {})\n",
                r.folder.display(),
                r.url,
                r.port
            ));
        }
        if blocked.len() > SHOWN {
            out.push_str(&format!("    and {} more\n", blocked.len() - SHOWN));
        }
    } else if let Some(all) = git {
        out.push_str(&match all.len() {
            0 => "\n  No git repository that uses SSH was found in the folders you named.\n".into(),
            n => format!(
                "\n  Git over SSH: {n} found in the folders you named, all still reachable.\n"
            ),
        });
    } else if !outside.strangers.is_empty() && !to_anyone(22, None) {
        out.push_str(
            "\n  Does this server fetch its code with git over SSH (git@...)? This policy would\n  \
             stop that. To find out, name the folders:  --git-in /srv --git-in /home\n",
        );
    }
    if !lines.is_empty() || !blocked.is_empty() {
        out.push_str(&format!(
            "  For what is needed, add a rule to {LOCAL_RULES}\n  \
             (examples are in it; upgrades never change that file), and check again.\n"
        ));
    }
    out
}

/// Pad every column to its widest cell, header included.
fn columns(rows: &[[String; 4]]) -> String {
    let width = |c: usize| rows.iter().map(|r| r[c].chars().count()).max().unwrap_or(0);
    let w = [width(0), width(1), width(2)];
    rows.iter()
        .map(|[a, b, c, d]| {
            let (a, b, c) = (pad(a, w[0]), pad(b, w[1]), pad(c, w[2]));
            format!("  {a}  {b}  {c}  {d}\n")
        })
        .collect()
}

fn pad(s: &str, width: usize) -> String {
    format!("{s}{}", " ".repeat(width.saturating_sub(s.chars().count())))
}

fn mode_of(packet_only: bool) -> NftMode {
    if packet_only {
        NftMode::PacketOnly
    } else {
        NftMode::Exact
    }
}

// --- what is loaded now ------------------------------------------------------

enum Loaded {
    Nothing,
    This(Box<CompiledRuleset>),
    /// Rules are loaded, and which policy they are can no longer be told.
    Unknown,
}

fn loaded_now() -> Loaded {
    match loaded_ruleset(None) {
        Ok(text) if text.is_empty() => return Loaded::Nothing,
        Ok(_) => {}
        Err(_) => return Loaded::Unknown,
    }
    let Some(st) = state::load() else {
        return Loaded::Unknown;
    };
    match compile_ruleset(Path::new(&st.policy_path), mode_of(st.packet_only)) {
        Ok(c) if c.nft == st.ruleset => Loaded::This(Box::new(c)),
        _ => Loaded::Unknown,
    }
}

// --- who gets through --------------------------------------------------------

/// This firewall's rules and ufw's: a connection needs both.
struct Rules<'a> {
    own: Option<(&'a CompiledPolicy, NftModel)>,
    ufw: Option<&'a Ufw>,
}

#[derive(Debug, PartialEq, Eq)]
enum Who {
    Anyone(String),
    Only(Vec<String>, String),
    /// `ufw`: it is what stops connections that this firewall lets through.
    Nobody {
        ufw: bool,
    },
}

impl std::fmt::Display for Who {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Who::Anyone(limit) => write!(f, "anyone{limit}"),
            Who::Only(nets, limit) => {
                let shown = nets[..nets.len().min(2)].join(", ");
                match nets.len() {
                    0..=2 => write!(f, "only {shown}{limit}"),
                    n => write!(f, "only {shown} and {} more networks{limit}", n - 2),
                }
            }
            Who::Nobody { ufw: true } => write!(f, "nobody (ufw)"),
            Who::Nobody { ufw: false } => write!(f, "nobody"),
        }
    }
}

impl<'a> Rules<'a> {
    fn of(policy: &'a CompiledPolicy, mode: NftMode, ufw: Option<&'a Ufw>) -> Self {
        Rules {
            own: Some((policy, NftModel::new(policy, mode))),
            ufw,
        }
    }

    fn who(&self, s: &Service, outside: &Outside) -> Who {
        let mut ufw_blocks = false;
        let mut limit = String::new();
        let mut gets_in = |from: &Peer| {
            let Some(to) = s.address_for(from) else {
                return false;
            };
            let own = self.own_says(s.proto, Direction::Inbound, from, to, s.port, None);
            let ufw = self
                .ufw
                .map_or(true, |u| u.lets_in(s.proto, s.port, from, to));
            ufw_blocks |= own.is_some() && !ufw;
            if ufw {
                if let Some(l) = own.clone().filter(|l| !l.is_empty()) {
                    limit = l;
                }
            }
            own.is_some() && ufw
        };
        let v4 = outside.strangers.iter().filter(|p| gets_in(p)).count();
        if v4 > 0 {
            return Who::Anyone(limit);
        }
        let nets: Vec<String> = outside
            .networks
            .iter()
            .filter(|(_, p)| gets_in(p))
            .map(|(net, _)| net.clone())
            .collect();
        if nets.is_empty() {
            Who::Nobody { ufw: ufw_blocks }
        } else {
            Who::Only(nets, limit)
        }
    }

    /// Whether this firewall lets a usable connection through, and under what
    /// limit ("" if none).
    fn own_says(
        &self,
        proto: Protocol,
        direction: Direction,
        peer: &Peer,
        here: IpAddr,
        port: u16,
        user: Option<u32>,
    ) -> Option<String> {
        let Some((policy, model)) = &self.own else {
            return Some(String::new());
        };
        let (src, dst) = match direction {
            Direction::Outbound => ((here, 50_000), (peer.addr, port)),
            _ => ((peer.addr, 50_000), (here, port)),
        };
        let mut flow = FlowContext::new(&policy.network_profile, direction, proto, src, dst);
        flow.interface = peer.interface.as_deref();
        let user = user.map(|u| u.to_string());
        flow.user = user.as_deref();
        let d = model.decide(&flow);
        if !d.carries_a_session {
            return None;
        }
        let limit = d
            .rule
            .and_then(|name| policy.rules.iter().find(|r| r.name == name))
            .and_then(|r| r.rate_limit)
            // What exceeds a shared limit goes on to the next rule, and in the
            // end to the default. Only if that drops it is there a limit.
            .filter(|l| l.per_source || policy.default_action == Decision::Deny);
        Some(limit.map_or(String::new(), |l| {
            format!(
                ", at most {} new connections a {}{}",
                l.rate,
                match l.per {
                    RatePer::Second => "second",
                    RatePer::Minute => "minute",
                    RatePer::Hour => "hour",
                },
                if l.per_source { " per address" } else { "" }
            )
        }))
    }

    fn outgoing(&self, outside: &Outside) -> String {
        let Some((policy, _)) = &self.own else {
            return "anywhere".into();
        };
        let goes = |proto, port| {
            outside.strangers.iter().any(|p| {
                self.own_says(proto, Direction::Outbound, p, p.here, port, None)
                    .is_some()
            })
        };
        let accounts = outgoing::accounts();
        let own_rules: BTreeSet<String> = policy
            .rules
            .iter()
            .flat_map(|r| &r.users)
            .map(|u| {
                let a = u.parse().ok().and_then(|n: u32| accounts.get(&n));
                a.map_or_else(|| u.clone(), |a| a.name.clone())
            })
            .collect();
        let users = if own_rules.is_empty() {
            String::new()
        } else {
            let names: Vec<String> = own_rules.into_iter().collect();
            format!(" (with rules of their own: {})", names.join(", "))
        };
        // A port nobody names says what happens to everything that is not named.
        if goes(Protocol::Tcp, 49_999) {
            return format!("anywhere, except what a rule denies{users}");
        }
        let ports: BTreeSet<u16> = policy
            .rules
            .iter()
            .filter(|r| matches!(r.effective_action(), Action::Allow))
            .flat_map(|r| first_ports(&r.dest_ports))
            .filter(|p| goes(Protocol::Tcp, *p) || goes(Protocol::Udp, *p))
            .filter(|p| !matches!(p, 67 | 547)) // DHCP: part of having an address
            .collect();
        if ports.is_empty() {
            return format!("nowhere{users}");
        }
        let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
        format!("only to ports {}{users}", ports.join(" "))
    }
}

fn first_ports(m: &PortMatch) -> impl Iterator<Item = u16> + '_ {
    m.ranges
        .iter()
        .flat_map(|r| [r.lo, r.hi])
        .filter(|p| *p != 0 && *p != u16::MAX)
}

// --- the outside, as seen from here ------------------------------------------

/// An address somewhere else, and how packets to it leave this host.
struct Peer {
    addr: IpAddr,
    interface: Option<String>,
    here: IpAddr,
}

impl Peer {
    /// `None` if this host has no way to it, which for IPv6 is common.
    fn new(addr: IpAddr) -> Option<Peer> {
        let (interface, here) = route_towards(addr)?;
        Some(Peer {
            addr,
            interface: Some(interface),
            here,
        })
    }
}

struct Outside {
    /// One IPv4 and one IPv6 address of nobody in particular.
    strangers: Vec<Peer>,
    /// Every network some rule makes an exception for.
    networks: Vec<(String, Peer)>,
}

impl Outside {
    fn new<'r>(rules: impl Iterator<Item = &'r Rules<'r>>, ufw: Option<&Ufw>) -> Outside {
        let mut named: Vec<Cidr> = Vec::new();
        for (policy, _) in rules.filter_map(|r| r.own.as_ref()) {
            named.extend(policy.rules.iter().flat_map(|r| r.source.cidrs.iter()));
            named.extend(&policy.network_profile.internal);
        }
        named.extend(ufw.iter().flat_map(|u| &u.rules).filter_map(|r| r.from));
        named.retain(|c| !c.is_any());
        let mut networks: Vec<(String, Cidr)> = Vec::new();
        for c in named {
            if !networks.iter().any(|(_, known)| *known == c) {
                networks.push((c.to_string(), c));
            }
        }

        let pick = |candidates: &[&str]| {
            candidates
                .iter()
                .filter_map(|a| a.parse::<IpAddr>().ok())
                .find(|a| !networks.iter().any(|(_, c)| c.contains(*a)))
        };
        Outside {
            strangers: [pick(&STRANGERS_V4), pick(&STRANGERS_V6)]
                .into_iter()
                .flatten()
                .filter_map(Peer::new)
                .collect(),
            networks: networks
                .into_iter()
                .filter_map(|(name, c)| Some((name, Peer::new(first_host(c))?)))
                .collect(),
        }
    }
}

fn first_host(net: Cidr) -> IpAddr {
    match net.addr() {
        IpAddr::V4(a) if net.prefix() < 31 => IpAddr::V4((u32::from(a) + 1).into()),
        IpAddr::V6(a) if net.prefix() < 127 => IpAddr::V6((u128::from(a) + 1).into()),
        a => a,
    }
}

// --- what listens here -------------------------------------------------------

struct Service {
    proto: Protocol,
    port: u16,
    programs: BTreeSet<String>,
    pids: BTreeSet<u32>,
    /// The addresses it listens on; `0.0.0.0` and `::` for all of them.
    addrs: BTreeSet<IpAddr>,
}

impl Service {
    fn name(&self) -> String {
        let proto = if self.proto == Protocol::Tcp {
            "tcp"
        } else {
            "udp"
        };
        format!("{}/{proto}", self.port)
    }

    /// The address `from` would connect to, if this is offered to it at all.
    fn address_for(&self, from: &Peer) -> Option<IpAddr> {
        // `::` also takes IPv4 unless told otherwise, so it counts for both.
        if self.addrs.iter().any(|a| a.is_unspecified()) {
            let v6_only = self.addrs.iter().all(|a| a.is_unspecified() && a.is_ipv6());
            return (from.addr.is_ipv6() || !v6_only || dual_stack()).then_some(from.here);
        }
        self.addrs
            .iter()
            .find(|a| a.is_ipv4() == from.addr.is_ipv4())
            .copied()
    }
}

fn dual_stack() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv6/bindv6only").map_or(true, |v| v.trim() != "1")
}

fn listening() -> Vec<Service> {
    // Above this, a UDP socket is somebody's outgoing question, not a service.
    let ephemeral = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|r| r.split_whitespace().next()?.parse().ok())
        .unwrap_or(32_768u16);
    let mut found: BTreeMap<(u16, &str), Service> = BTreeMap::new();
    for l in services::snapshot().0 {
        let Ok(addr) = l.addr.parse::<IpAddr>() else {
            continue;
        };
        let (name, proto) = match l.proto.as_str() {
            "tcp" => ("tcp", Protocol::Tcp),
            _ => ("udp", Protocol::Udp),
        };
        if addr.is_loopback() || (proto == Protocol::Udp && l.port >= ephemeral) {
            continue;
        }
        let s = found.entry((l.port, name)).or_insert_with(|| Service {
            proto,
            port: l.port,
            programs: BTreeSet::new(),
            pids: BTreeSet::new(),
            addrs: BTreeSet::new(),
        });
        s.programs.insert(l.process.unwrap_or_else(|| "?".into()));
        s.pids.extend(l.pid);
        s.addrs.insert(addr);
    }
    found.into_values().collect()
}

// --- the distribution's ufw --------------------------------------------------

/// ufw's rules, from the machine-readable line it keeps above each one.
#[derive(Debug, Default)]
struct Ufw {
    drops_by_default: bool,
    rules: Vec<UfwRule>,
    /// Enabled, but its rules need root to read.
    unreadable: bool,
}

#[derive(Debug)]
struct UfwRule {
    lets_in: bool,
    proto: Option<Protocol>,
    /// Empty: every port.
    ports: Vec<(u16, u16)>,
    to: Option<Cidr>,
    from: Option<Cidr>,
    interface: Option<String>,
}

impl Ufw {
    /// `None` when it is not installed or not switched on.
    fn read() -> Option<Ufw> {
        let conf = std::fs::read_to_string("/etc/ufw/ufw.conf").ok()?;
        if setting(&conf, "ENABLED")? != "yes" {
            return None;
        }
        let defaults = std::fs::read_to_string("/etc/default/ufw").unwrap_or_default();
        let mut ufw = Ufw {
            drops_by_default: setting(&defaults, "DEFAULT_INPUT_POLICY")
                .map_or(true, |p| p != "accept"),
            ..Default::default()
        };
        for file in ["/etc/ufw/user.rules", "/etc/ufw/user6.rules"] {
            match std::fs::read_to_string(file) {
                Ok(text) => ufw.rules.extend(text.lines().filter_map(UfwRule::parse)),
                Err(e) => ufw.unreadable |= e.kind() == std::io::ErrorKind::PermissionDenied,
            }
        }
        Some(ufw)
    }

    fn lets_in(&self, proto: Protocol, port: u16, from: &Peer, to: IpAddr) -> bool {
        self.unreadable
            || self
                .rules
                .iter()
                .find(|r| r.matches(proto, port, from, to))
                .map_or(!self.drops_by_default, |r| r.lets_in)
    }
}

/// `KEY="Value"` → `value`.
fn setting(text: &str, key: &str) -> Option<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix(key)?.trim_start().strip_prefix('='))
        .next_back()
        .map(|v| v.trim().trim_matches(['"', '\'']).to_ascii_lowercase())
}

impl UfwRule {
    /// `### tuple ### allow tcp 80,443 0.0.0.0/0 any 0.0.0.0/0 [app app] in_eth0`:
    /// action, protocol, port, destination, source port, source, direction.
    fn parse(line: &str) -> Option<UfwRule> {
        let f: Vec<&str> = line
            .strip_prefix("### tuple ###")?
            .split_whitespace()
            .collect();
        let action = f.first()?.split('_').next()?;
        if action.starts_with("route:") || f.len() < 6 {
            return None;
        }
        let mut rest: Vec<&str> = f[6..].to_vec();
        rest.retain(|w| !w.starts_with("comment="));
        let direction = rest.last().copied().unwrap_or("in");
        let interface = direction.strip_prefix("in_").map(str::to_string);
        if direction != "in" && interface.is_none() {
            return None;
        }
        let ports = match f[2] {
            "any" => Vec::new(),
            list => list
                .split(',')
                .map(|p| {
                    let (a, b) = p.split_once(':').unwrap_or((p, p));
                    Some((a.parse().ok()?, b.parse().ok()?))
                })
                .collect::<Option<_>>()?,
        };
        Some(UfwRule {
            lets_in: matches!(action, "allow" | "limit"),
            proto: match f[1] {
                "tcp" => Some(Protocol::Tcp),
                "udp" => Some(Protocol::Udp),
                "any" => None,
                _ => return None, // esp, gre …: nothing a program listens on
            },
            ports,
            to: Some(Cidr::parse(f[3])?),
            from: Some(Cidr::parse(f[5])?),
            interface,
        })
    }

    fn matches(&self, proto: Protocol, port: u16, from: &Peer, to: IpAddr) -> bool {
        self.proto.map_or(true, |p| p == proto)
            && (self.ports.is_empty() || self.ports.iter().any(|(a, b)| (*a..=*b).contains(&port)))
            && self.to.map_or(true, |c| c.contains(to))
            && self.from.map_or(true, |c| c.contains(from.addr))
            && self
                .interface
                .as_ref()
                .map_or(true, |i| from.interface.as_ref() == Some(i))
    }
}

// --- everybody else ----------------------------------------------------------

fn other_firewalls(ufw: Option<&Ufw>) -> String {
    let barrier =
        nft_run(&["list", "table", "inet", "ufw_failsafe"]).is_ok_and(|o| o.status.success());
    let mut found = Vec::new();
    if let Some(u) = ufw {
        found.push(if u.unreadable {
            "ufw        on. Its rules can only be read by root, so they are NOT counted above."
                .to_string()
        } else {
            "ufw        on. Its rules are counted above.".to_string()
        });
    }
    let tables: Vec<String> = nft_run(&["list", "tables"])
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.strip_prefix("table "))
        .filter(|t| !is_ours(t))
        .map(str::to_string)
        .collect();
    if tables.iter().any(|t| t == "inet firewalld") {
        found
            .push("firewalld  on. Its rules are NOT counted above: firewall-cmd --list-all".into());
    }
    if Path::new("/run/fail2ban/fail2ban.sock").exists() {
        found.push("fail2ban   on. The addresses it bans stay banned.".into());
    }
    let legacy = ["/proc/net/ip_tables_names", "/proc/net/ip6_tables_names"]
        .iter()
        .any(|p| std::fs::read_to_string(p).is_ok_and(|t| !t.trim().is_empty()));
    if legacy {
        found.push("iptables   rules of the old kind are loaded: iptables-legacy -S".into());
    }
    if !tables.is_empty() {
        found.push(format!("nftables   other tables: {}", tables.join(", ")));
    }
    let mut out = String::new();
    if barrier {
        out.push_str(
            "\n  WARNING: the daemon's emergency barrier is up. It lets in SSH and nothing else,\n  \
             whatever is said above. To take it down: sudo nft delete table inet ufw_failsafe\n",
        );
    }
    if found.is_empty() {
        return out;
    }
    let translated = tables.iter().any(|t| {
        let mut args = vec!["-t", "list", "table"];
        args.extend(t.split_whitespace());
        nft_run(&args).is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("dnat"))
    });
    out.push_str("\n  Also at work here, and left exactly as they are:\n");
    for line in &found {
        out.push_str(&format!("    {line}\n"));
    }
    out.push_str(
        "  A connection needs all of them to let it through. Allowing a port here\n  \
         cannot open a port that another firewall drops: open it there, too.\n",
    );
    if translated {
        out.push_str(
            "  Some connections are forwarded to another machine or container (this is how\n  \
             Docker publishes ports). Those do not end on this host, and neither ufw nor\n  \
             this firewall filters them. Publish such a port on 127.0.0.1 instead.\n",
        );
    }
    out
}

/// The tables this project makes, all of them `inet ufw…`.
fn is_ours(table: &str) -> bool {
    table == "inet ufw" || table.starts_with("inet ufw_")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(addr: &str) -> Peer {
        Peer {
            addr: addr.parse().unwrap(),
            interface: Some("eth0".into()),
            here: "192.0.2.10".parse().unwrap(),
        }
    }

    #[test]
    fn ufw_rules_are_read_the_way_ufw_writes_them() {
        let parse = |t: &str| UfwRule::parse(&format!("### tuple ### {t}"));
        let ufw = Ufw {
            drops_by_default: true,
            rules: [
                "deny any any 0.0.0.0/0 any 198.51.100.0/24 in",
                "limit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
                "allow_log tcp 80,443 0.0.0.0/0 any 0.0.0.0/0 Nginx%20Full - in comment=776562",
                "allow udp 60000:61000 0.0.0.0/0 any 0.0.0.0/0 in_wg0",
                "allow tcp 22 ::/0 any ::/0 in",
            ]
            .iter()
            .map(|t| parse(t).unwrap())
            .collect(),
            unreadable: false,
        };
        let here = "192.0.2.10".parse().unwrap();
        let says = |proto, port, from: &str| ufw.lets_in(proto, port, &peer(from), here);
        assert!(says(Protocol::Tcp, 22, "45.33.32.156"));
        assert!(says(Protocol::Tcp, 443, "45.33.32.156"));
        assert!(
            !says(Protocol::Tcp, 443, "198.51.100.9"),
            "first match wins"
        );
        assert!(!says(Protocol::Udp, 443, "45.33.32.156"));
        assert!(!says(Protocol::Tcp, 5432, "45.33.32.156"));
        assert!(
            !says(Protocol::Udp, 60_500, "45.33.32.156"),
            "other interface"
        );

        assert!(parse("route:allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 in").is_none());
        assert!(parse("allow tcp 25 0.0.0.0/0 any 0.0.0.0/0 out").is_none());
        assert!(parse("allow tcp 25 0.0.0.0/0 any 0.0.0.0/0 out_eth0").is_none());
    }

    #[test]
    fn only_our_own_tables_are_ours() {
        for t in ["inet ufw", "inet ufw_contain", "inet ufw_failsafe"] {
            assert!(is_ours(t), "{t}");
        }
        for t in [
            "ip filter",
            "inet ufwish",
            "ip ufw_contain",
            "inet f2b-table",
        ] {
            assert!(!is_ours(t), "{t}");
        }
    }
}
