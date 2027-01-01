//! How often one visitor may ask for an address, and for how long a visitor is
//! refused who keeps attacking.
//!
//! Everything here is about *visitors*, whose address the web server or Cloudflare
//! named. It ends in an answer from the WAF and never in a firewall rule: the
//! packets come from the proxy, and blocking that would block everybody.
//!
//! What is remembered has a fixed size. Someone with very many addresses can make
//! it forget other visitors early, but not make it grow.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::waf_text::percent_decode;

/// How many visitors are remembered per table.
const ROOM: usize = 64 * 1024;
/// Attacks longer apart than this do not add up.
const WINDOW: Duration = Duration::from_secs(600);

/// `[METHOD ]/path COUNT/SECONDS`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limit {
    method: Option<String>,
    path: Vec<u8>,
    count: u32,
    seconds: u32,
}

impl Limit {
    pub fn parse(s: &str) -> Result<Self, String> {
        let wrong = || {
            format!(
                "rate limit `{s}`: expected a path and how many requests in how many seconds, \
                 such as `POST /login 10/60`"
            )
        };
        let words: Vec<&str> = s.split_whitespace().collect();
        let (method, path, rate) = match words[..] {
            [path, rate] => (None, path, rate),
            [method, path, rate] => (Some(method), path, rate),
            _ => return Err(wrong()),
        };
        let (count, seconds) = rate.split_once('/').ok_or_else(wrong)?;
        let number = |s: &str| s.parse().ok().filter(|n| (1..=1_000_000).contains(n));
        let is_method = |m: &str| m.bytes().all(|b| b.is_ascii_uppercase());
        if !path.starts_with('/') || path.contains('?') || !method.map_or(true, is_method) {
            return Err(wrong());
        }
        Ok(Limit {
            method: method.map(str::to_string),
            path: normal(path.as_bytes()),
            count: number(count).ok_or_else(wrong)?,
            seconds: number(seconds).filter(|s| *s <= 86_400).ok_or_else(wrong)?,
        })
    }

    /// `path` is [`normal`].
    fn applies(&self, method: &str, path: &[u8]) -> bool {
        self.method.as_deref().map_or(true, |m| m == method)
            && path
                .strip_prefix(&self.path[..])
                .is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
    }

    /// The time one request uses up, in microseconds.
    fn cost(&self) -> u64 {
        (u64::from(self.seconds) * 1_000_000 / u64::from(self.count)).max(1)
    }
}

/// The path of an address as the most lenient application would read it: `/LOGIN/`,
/// `//login`, `/%6Cogin`, `/a/../login` and `/login;x` are all `/login`. To count
/// too much costs a visitor nothing, to overlook one way of writing it would make
/// the limit useless.
fn normal(target: &[u8]) -> Vec<u8> {
    let path = target.split(|b| *b == b'?').next().unwrap_or_default();
    let mut path = path.to_vec();
    for _ in 0..3 {
        path = percent_decode(&path);
    }
    path.make_ascii_lowercase();
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in path.split(|b| matches!(b, b'/' | b'\\')) {
        let part = part.split(|b| *b == b';').next().unwrap_or_default();
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.iter().flat_map(|p| [b"/", *p].concat()).collect()
}

/// Whoever has an IPv6 address usually has 2^64 of them.
fn household(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let s = v6.segments();
            Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0).into()
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct Settings {
    pub rates: Vec<Limit>,
    /// Block a visitor after this many attacks. 0 is never.
    pub after: u32,
    pub block_for: Duration,
}

/// Why a request is refused.
#[derive(Debug, PartialEq, Eq)]
pub struct Over {
    pub status: u16,
    /// In seconds.
    pub retry_after: u64,
    pub why: String,
    /// Whether this is the beginning and worth a line in the log.
    pub is_news: bool,
}

pub struct Limits {
    settings: Settings,
    /// Otherwise a blocked visitor carries on, and what they do is still counted.
    enforced: bool,
    start: Instant,
    tables: Mutex<Tables>,
}

struct Tables {
    /// By limit and visitor.
    rates: Table<(usize, IpAddr), Debt>,
    attacks: Table<IpAddr, Attacks>,
    /// Until when.
    blocked: Table<IpAddr, u64>,
}

/// A visitor may be ahead of the allowed rate by `count` requests.
#[derive(Default)]
struct Debt {
    /// When all requests so far would be paid for.
    paid: u64,
    told: bool,
}

#[derive(Default)]
struct Attacks {
    count: u32,
    forgotten: u64,
}

impl Limits {
    pub fn new(settings: Settings, enforced: bool) -> Self {
        Self::with_room(settings, enforced, ROOM)
    }

    fn with_room(settings: Settings, enforced: bool, room: usize) -> Self {
        Limits {
            settings,
            enforced,
            start: Instant::now(),
            tables: Mutex::new(Tables {
                rates: Table::new(room),
                attacks: Table::new(room),
                blocked: Table::new(room),
            }),
        }
    }

    /// Whether there is anything to limit.
    pub fn is_on(&self) -> bool {
        !self.settings.rates.is_empty() || self.settings.after > 0
    }

    /// Count a request. Says so if it is one too many.
    pub fn ask(&self, visitor: IpAddr, method: &str, target: &[u8]) -> Option<Over> {
        self.ask_at(self.now(), visitor, method, target)
    }

    /// Count an attack. Returns what to report if the visitor is blocked from now on.
    pub fn attacked(&self, visitor: IpAddr) -> Option<String> {
        self.attacked_at(self.now(), visitor)
    }

    fn now(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    fn ask_at(&self, now: u64, visitor: IpAddr, method: &str, target: &[u8]) -> Option<Over> {
        if !self.is_on() {
            return None;
        }
        let who = household(visitor);
        let mut tables = self.tables.lock().unwrap_or_else(|e| e.into_inner());
        let blocked = tables.blocked.get(&who).filter(|t| **t > now);
        if let Some(until) = blocked.filter(|_| self.enforced) {
            return Some(Over {
                status: 403,
                retry_after: seconds(until - now),
                why: "blocked after repeated attacks".into(),
                is_news: false,
            });
        }
        if self.settings.rates.is_empty() {
            return None;
        }
        let path = normal(target);
        for (i, limit) in self.settings.rates.iter().enumerate() {
            if !limit.applies(method, &path) {
                continue;
            }
            let debt = tables.rates.entry((i, who), now);
            if debt.paid <= now {
                *debt = Debt {
                    paid: now,
                    told: false,
                };
            }
            let ahead = debt.paid - now + limit.cost();
            let most = limit.cost() * u64::from(limit.count);
            if ahead > most {
                return Some(Over {
                    status: 429,
                    retry_after: seconds(ahead - most),
                    why: format!(
                        "more than {} requests in {} seconds",
                        limit.count, limit.seconds
                    ),
                    is_news: !std::mem::replace(&mut debt.told, true),
                });
            }
            debt.paid += limit.cost();
        }
        None
    }

    fn attacked_at(&self, now: u64, visitor: IpAddr) -> Option<String> {
        if self.settings.after == 0 {
            return None;
        }
        let who = household(visitor);
        let mut tables = self.tables.lock().unwrap_or_else(|e| e.into_inner());
        // In log mode a visitor carries on. Once is enough to say so.
        if tables.blocked.get(&who).is_some_and(|t| *t > now) {
            return None;
        }
        let attacks = tables.attacks.entry(who, now);
        if attacks.forgotten <= now {
            *attacks = Attacks {
                count: 0,
                forgotten: now + micros(WINDOW),
            };
        }
        attacks.count += 1;
        if attacks.count < self.settings.after {
            return None;
        }
        *attacks = Attacks::default();
        *tables.blocked.entry(who, now) = now + micros(self.settings.block_for);
        Some(format!(
            "for {} minutes, after {} attacks",
            self.settings.block_for.as_secs() / 60,
            self.settings.after
        ))
    }
}

fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

fn seconds(micros: u64) -> u64 {
    micros.div_ceil(1_000_000)
}

/// Something that means nothing any more after some time.
trait Ends {
    fn end(&self) -> u64;
}
impl Ends for Debt {
    fn end(&self) -> u64 {
        self.paid
    }
}
impl Ends for Attacks {
    fn end(&self) -> u64 {
        self.forgotten
    }
}
impl Ends for u64 {
    fn end(&self) -> u64 {
        *self
    }
}

/// A map that stays below a size.
struct Table<K, V> {
    map: HashMap<K, V>,
    room: usize,
}

impl<K: Hash + Eq, V: Ends + Default> Table<K, V> {
    fn new(room: usize) -> Self {
        Table {
            map: HashMap::new(),
            room,
        }
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    fn entry(&mut self, key: K, now: u64) -> &mut V {
        if self.map.len() >= self.room && !self.map.contains_key(&key) {
            self.make_room(now);
        }
        self.map.entry(key).or_default()
    }

    /// Everything that has ended goes, and if that is not enough, the half that ends
    /// first: those who did the least. This looks at every entry, so it makes room
    /// for many at once.
    fn make_room(&mut self, now: u64) {
        self.map.retain(|_, v| v.end() > now);
        if self.map.len() <= self.room / 4 * 3 {
            return;
        }
        let mut ends: Vec<u64> = self.map.values().map(Ends::end).collect();
        let mut surplus = ends.len() / 2;
        let (_, middle, _) = ends.select_nth_unstable(surplus);
        let middle = *middle;
        self.map.retain(|_, v| {
            let goes = surplus > 0 && v.end() <= middle;
            surplus -= usize::from(goes);
            !goes
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: u64 = 1_000_000;

    fn limits(rates: &[&str], after: u32, room: usize) -> Limits {
        let settings = Settings {
            rates: rates.iter().map(|r| Limit::parse(r).unwrap()).collect(),
            after,
            block_for: Duration::from_secs(600),
        };
        Limits::with_room(settings, true, room)
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_limit_lets_through_what_it_says_and_recovers() {
        let l = limits(&["POST /login 10/60"], 0, 100);
        let ask = |t: u64| l.ask_at(t, ip("203.0.113.9"), "POST", b"/login");
        let passed = (0..300).filter(|_| ask(5).is_none()).count();
        assert_eq!(passed, 10);
        assert_eq!(ask(5).unwrap().retry_after, 6);
        // One of them after the time it says, and not two.
        assert!(ask(5 + 6 * SEC).is_none());
        let over = ask(5 + 6 * SEC).unwrap();
        assert_eq!((over.status, over.is_news), (429, false));
        // A minute of silence, and it is as before.
        let passed = (0..300).filter(|_| ask(70 * SEC).is_none()).count();
        assert_eq!(passed, 10);
    }

    #[test]
    fn only_the_first_refusal_is_news() {
        let l = limits(&["/login 1/10"], 0, 100);
        let ask = |t: u64| l.ask_at(t, ip("203.0.113.9"), "GET", b"/login");
        assert!(ask(0).is_none());
        let news: Vec<bool> = (0..5).map(|_| ask(1).unwrap().is_news).collect();
        assert_eq!(news, [true, false, false, false, false]);
        assert!(ask(20 * SEC).is_none());
        assert!(ask(20 * SEC).unwrap().is_news);
    }

    #[test]
    fn every_way_to_write_a_path_counts() {
        for path in [
            "/login",
            "/login/",
            "/LOGIN",
            "//login",
            "/%6cogin",
            "/%256cogin",
            "/./login",
            "/x/../login",
            "/login?a=b",
            "/login;s=1",
            "/login/reset",
            "/%2flogin",
            "/..\\login",
        ] {
            assert!(
                Limit::parse("/login 1/1")
                    .unwrap()
                    .applies("GET", &normal(path.as_bytes())),
                "{path}"
            );
        }
        for path in ["/", "/logins", "/a/login", "/?/login", "*"] {
            assert!(
                !Limit::parse("/login 1/1")
                    .unwrap()
                    .applies("GET", &normal(path.as_bytes())),
                "{path}"
            );
        }
        let all = Limit::parse("/ 1/1").unwrap();
        assert!(all.applies("GET", &normal(b"/")) && all.applies("PUT", &normal(b"/a/b")));
        let post = Limit::parse("POST /a 1/1").unwrap();
        assert!(post.applies("POST", b"/a") && !post.applies("GET", b"/a"));
    }

    #[test]
    fn a_visitor_is_a_whole_ipv6_network_and_nobody_else() {
        let l = limits(&["/ 1/60"], 0, 100);
        let ask = |who: &str| l.ask_at(0, ip(who), "GET", b"/").is_none();
        assert!(ask("2001:db8:1:1::1") && !ask("2001:db8:1:1:ffff::2"));
        assert!(ask("2001:db8:1:2::1") && ask("203.0.113.1") && ask("203.0.113.2"));
    }

    #[test]
    fn repeated_attacks_block_for_a_while() {
        let l = limits(&[], 3, 100);
        let (bad, good) = (ip("203.0.113.9"), ip("203.0.113.10"));
        let ask = |t: u64, who| {
            l.ask_at(t, who, "GET", b"/")
                .map(|o| (o.status, o.retry_after))
        };
        assert!(l.attacked_at(0, bad).is_none() && l.attacked_at(1, bad).is_none());
        // Two more a long time later are not four.
        assert!(l.attacked_at(601 * SEC, bad).is_none() && l.attacked_at(602 * SEC, bad).is_none());
        assert_eq!(ask(602 * SEC, bad), None);
        assert!(l
            .attacked_at(603 * SEC, bad)
            .unwrap()
            .contains("10 minutes"));
        assert!(l.attacked_at(604 * SEC, bad).is_none()); // said already
        assert_eq!(ask(603 * SEC, bad), Some((403, 600)));
        assert_eq!(ask(603 * SEC, good), None);
        assert_eq!(ask(1203 * SEC, bad), None);
    }

    /// Whatever anybody does, it does not grow, and who did the most is remembered.
    #[test]
    fn it_remembers_a_fixed_number() {
        let l = limits(&["/ 10/60"], 1, 1000);
        let bad = ip("203.0.113.9");
        while l.ask_at(1, bad, "GET", b"/").is_none() {}
        l.attacked_at(1, bad);
        for n in 0..20_000u32 {
            let who = Ipv6Addr::from((u128::from(n) + 1) << 64 | 0x2001 << 112).into();
            l.ask_at(2, who, "GET", b"/");
            l.attacked_at(2 + u64::from(n), who);
            let t = l.tables.lock().unwrap();
            assert!(t.rates.map.len() <= 1000 && t.blocked.map.len() <= 1000);
            assert!(t.attacks.map.len() <= 1000);
        }
        let t = l.tables.lock().unwrap();
        assert!(t.rates.get(&(0, bad)).is_some());
    }

    #[test]
    fn mistakes_in_a_limit_are_refused() {
        for bad in [
            "",
            "/login",
            "login 10/60",
            "/login 10",
            "/login 0/60",
            "/login 10/0",
            "/login 10/m",
            "post /login 10/60",
            "/login?x 10/60",
            "POST /login 10/60 x",
            "/login 10/90000",
            "/login -1/60",
        ] {
            assert!(Limit::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(
            Limit::parse("POST /Login/ 10/60").unwrap(),
            Limit::parse("POST /login 10/60").unwrap()
        );
    }
}
