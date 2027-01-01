//! Cloudflare's address ranges: one list for the policy, the WAF and the blocker.
//!
//! Each of the three says [`NAME`] instead of carrying the ranges. Whoever is on
//! this list may open connections to the web server and is believed when it names
//! a visitor, so a wrong list either shuts visitors out or lets anybody in. That
//! is why everything that reads one goes through [`List::parse`] or
//! [`List::from_api`], and why a list that differs a lot from the one before needs
//! a person ([`List::accepts`]).

use std::net::IpAddr;

use crate::json::{self, Json};
use crate::policy_types::Cidr;

/// What a policy, `waf.toml` and `never-block.conf` write.
pub const NAME: &str = "cloudflare-ips";
/// Where the last good list from Cloudflare is kept.
pub const UPDATED: &str = "/var/lib/unified-firewall/cloudflare-ips.conf";
/// Needs no account and answers with both families at once.
pub const URL: &str = "https://api.cloudflare.com/client/v4/ips";

const SHIPPED: &str = include_str!("cloudflare-ips.conf");
const AS_OF: &str = "# as of ";

/// Nobody hands out more than this to one company's proxies. The widest ranges
/// Cloudflare ever had on the list are a /12 and a /29.
const WIDEST: (u8, u8) = (12, 28);
/// Today there are 15 and 7.
const MOST: usize = 200;

/// Never the address of a proxy on the internet.
const NOT_PUBLIC: [&str; 15] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
    "2001:db8::/32",
    "2002::/16",
];

/// A list that passed every check that can be made without another one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List {
    /// The day it was last compared with Cloudflare, as `2027-01-01`.
    pub as_of: String,
    pub ranges: Vec<Cidr>,
}

impl List {
    /// The one this version was built with.
    pub fn shipped() -> List {
        List::parse(SHIPPED).expect("checked by a test")
    }

    /// The one to use: `updated` is the text of [`UPDATED`], if there is one. An
    /// update that is damaged, or older than this version, is not used; for a
    /// damaged one the second value says why.
    pub fn current(updated: Option<&str>) -> (List, Option<String>) {
        let shipped = List::shipped();
        match updated.map(List::parse) {
            Some(Ok(list)) if list.as_of >= shipped.as_of => (list, None),
            Some(Err(e)) => (shipped, Some(format!("{UPDATED} is not used: {e}"))),
            _ => (shipped, None),
        }
    }

    /// Our own file: a range a line, and a comment with the date.
    pub fn parse(text: &str) -> Result<List, String> {
        let as_of = text
            .lines()
            .find_map(|l| l.strip_prefix(AS_OF))
            .map(str::trim)
            .filter(|d| is_date(d))
            .ok_or("it has no date")?;
        let lines = text.lines().map(str::trim);
        let entries: Vec<&str> = lines
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        List::checked(as_of, &entries)
    }

    /// The answer of [`URL`].
    pub fn from_api(body: &str, today: &str) -> Result<List, String> {
        let v = json::parse(body).map_err(|e| format!("the answer is not JSON: {e}"))?;
        if v.get("success").and_then(Json::as_bool) != Some(true) {
            return Err("the answer does not say `success`".into());
        }
        let mut entries = Vec::new();
        for (family, v4) in [("ipv4_cidrs", true), ("ipv6_cidrs", false)] {
            let part = v
                .get("result")
                .and_then(|r| r.get(family))
                .and_then(Json::as_array)
                .ok_or(format!("the answer has no `{family}`"))?;
            for e in part {
                let e = e
                    .as_str()
                    .ok_or(format!("`{family}` has a strange entry"))?;
                if e.contains(':') == v4 {
                    return Err(format!("`{e}` does not belong in `{family}`"));
                }
                entries.push(e);
            }
        }
        List::checked(today, &entries)
    }

    fn checked(as_of: &str, entries: &[&str]) -> Result<List, String> {
        let mut ranges = Vec::new();
        for e in entries {
            let range = Cidr::parse(e)
                // `10.1.2.3/8` is a mistake by whoever wrote it, and of a kind that
                // makes a range wider than it looks.
                .filter(|r| e.split('/').next().and_then(|a| a.parse().ok()) == Some(r.addr()))
                .ok_or(format!("`{}` is not a range", shorten(e)))?;
            let widest = if range.is_v4() { WIDEST.0 } else { WIDEST.1 };
            if range.prefix() < widest {
                return Err(format!("{range} is too wide to be a proxy's"));
            }
            if !is_public(&range) {
                return Err(format!("{range} is not on the public internet"));
            }
            ranges.push(range);
        }
        for (family, v4) in [("IPv4", true), ("IPv6", false)] {
            match ranges.iter().filter(|r| r.is_v4() == v4).count() {
                0 => return Err(format!("it has no {family} range")),
                n if n > MOST => return Err(format!("it has {n} {family} ranges")),
                _ => {}
            }
        }
        Ok(List {
            as_of: as_of.to_string(),
            ranges,
        })
    }

    /// Whether `next` can follow this list without anybody looking at it. Most
    /// changes add or drop one range. A list that lost a quarter of the addresses,
    /// or has half as many again, is more likely a mistake.
    pub fn accepts(&self, next: &List) -> Result<(), String> {
        for (family, v4) in [("IPv4", true), ("IPv6", false)] {
            let (old, new) = (apart(&self.ranges, v4), apart(&next.ranges, v4));
            let kept: u128 = old
                .iter()
                .flat_map(|o| new.iter().map(move |n| (o, n)))
                .map(|(o, n)| match (o.covers(n), n.covers(o)) {
                    (true, _) => size(n),
                    (_, true) => size(o),
                    _ => 0,
                })
                .sum();
            let before: u128 = old.iter().map(size).sum();
            let after: u128 = new.iter().map(size).sum();
            let of = |part: u128| part.saturating_mul(100) / before.max(1);
            if of(kept) < 75 {
                return Err(format!(
                    "only {}% of the {family} addresses known so far are still on it",
                    of(kept)
                ));
            }
            if of(after) > 150 {
                return Err(format!(
                    "it has {}% of the {family} addresses known so far",
                    of(after)
                ));
            }
        }
        Ok(())
    }

    pub fn to_text(&self) -> String {
        let mut out = format!(
            "# Cloudflare's address ranges, written by `ufw-nft cloudflare update`.\n{AS_OF}{}\n",
            self.as_of
        );
        for r in &self.ranges {
            out.push_str(&format!("{r}\n"));
        }
        out
    }

    /// The ranges only one of the two lists has: `(new ones, dropped ones)`.
    pub fn changes_to(&self, next: &List) -> (Vec<Cidr>, Vec<Cidr>) {
        let only = |a: &List, b: &List| {
            let missing = a.ranges.iter().filter(|r| !b.ranges.contains(r));
            missing.copied().collect()
        };
        (only(next, self), only(self, next))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.ranges.iter().any(|r| r.contains(ip))
    }
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
}

fn is_public(range: &Cidr) -> bool {
    let global = Cidr::parse("2000::/3").expect("constant");
    (range.is_v4() || global.covers(range))
        && !NOT_PUBLIC
            .iter()
            .filter_map(|n| Cidr::parse(n))
            .any(|n| n.covers(range) || range.covers(&n))
}

/// One family's ranges, without those that lie inside another.
fn apart(ranges: &[Cidr], v4: bool) -> Vec<Cidr> {
    let mut out: Vec<Cidr> = Vec::new();
    for r in ranges.iter().filter(|r| r.is_v4() == v4) {
        if !out.iter().any(|o| o.covers(r)) {
            out.retain(|o| !r.covers(o));
            out.push(*r);
        }
    }
    out
}

fn size(r: &Cidr) -> u128 {
    1 << (if r.is_v4() { 32 } else { 128 } - u32::from(r.prefix()))
}

/// Text from outside ends up in a log.
fn shorten(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(50).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api(v4: &[&str], v6: &[&str]) -> String {
        let list = |l: &[&str]| {
            let quoted: Vec<String> = l.iter().map(|e| format!("\"{e}\"")).collect();
            quoted.join(",")
        };
        format!(
            "{{\"result\":{{\"ipv4_cidrs\":[{}],\"ipv6_cidrs\":[{}],\"etag\":\"x\"}},\
             \"success\":true,\"errors\":[],\"messages\":[]}}",
            list(v4),
            list(v6)
        )
    }

    #[test]
    fn the_shipped_list_is_good_and_survives_being_written() {
        let l = List::shipped();
        assert_eq!(l.ranges.len(), 22);
        assert_eq!(List::parse(&l.to_text()).unwrap(), l);
        assert!(l.accepts(&l).is_ok());
    }

    #[test]
    fn a_list_that_cannot_be_right_is_refused() {
        let v6 = ["2400:cb00::/32"];
        for (v4, v6) in [
            (&[][..], &v6[..]),
            (&["104.16.0.0/13"], &[]),
            (&["0.0.0.0/0"], &v6),
            (&["104.0.0.0/8"], &v6),
            (&["104.16.0.0/13", "10.0.0.0/12"], &v6),
            (&["127.0.0.1"], &v6),
            (&["192.160.0.0/12"], &v6), // has 192.168.0.0/16 in it
            (&["104.16.0.1/13"], &v6),
            (&["104.16.0.0/33"], &v6),
            (&["104.16.0.0/13; flush ruleset"], &v6),
            (&["cloudflare-ips"], &v6),
            (&["2400:cb00::/32"], &v6), // in the wrong place
            (&["104.16.0.0/13"], &["::/0"]),
            (&["104.16.0.0/13"], &["2000::/3"]),
            (&["104.16.0.0/13"], &["fe80::/64"]),
            (&["104.16.0.0/13"], &["::ffff:0.0.0.0/96"]),
        ] {
            let got = List::from_api(&api(v4, v6), "2027-01-02");
            assert!(got.is_err(), "{v4:?} {v6:?}");
        }
        let many: Vec<String> = (0..201).map(|i| format!("104.16.{i}.0/24")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(List::from_api(&api(&many, &v6), "2027-01-02").is_err());
        for body in [
            "",
            "<html>",
            "{\"success\":true}",
            "{\"success\":true,\"result\":{\"ipv4_cidrs\":[\"104.16.0.0/13\"]}}",
        ] {
            assert!(List::from_api(body, "2027-01-02").is_err(), "{body}");
        }
        let good = api(&["104.16.0.0/13"], &v6);
        assert!(List::from_api(&good, "2027-01-02").is_ok());
        let failed = good.replace("true", "false");
        assert!(List::from_api(&failed, "2027-01-02").is_err());
        assert!(List::from_api(&good[..good.len() - 1], "2027-01-02").is_err());
    }

    #[test]
    fn a_small_change_passes_and_a_large_one_needs_a_person() {
        let now = List::shipped();
        let with = |f: &dyn Fn(&mut Vec<Cidr>)| {
            let mut l = now.clone();
            f(&mut l.ranges);
            l
        };
        let c = |s: &str| Cidr::parse(s).unwrap();
        // What Cloudflare did in 2021: a /12 became a /13 and a /14.
        let before = with(&|r| {
            r.retain(|x| *x != c("104.16.0.0/13") && *x != c("104.24.0.0/14"));
            r.push(c("104.16.0.0/12"));
        });
        assert!(before.accepts(&now).is_ok());
        assert!(now.accepts(&with(&|r| r.push(c("185.193.0.0/20")))).is_ok());
        assert!(now
            .accepts(&with(&|r| r.retain(|x| *x != c("131.0.72.0/22"))))
            .is_ok());
        // The same addresses, cut differently, are no change at all.
        let cut = with(&|r| {
            r.retain(|x| *x != c("104.16.0.0/13"));
            r.extend([c("104.16.0.0/14"), c("104.20.0.0/14")]);
        });
        assert!(now.accepts(&cut).is_ok() && cut.accepts(&now).is_ok());

        assert!(now.accepts(&with(&|r| r.truncate(20))).is_err());
        assert!(now
            .accepts(&with(&|r| r.retain(|x| *x != c("172.64.0.0/13"))))
            .is_err());
        assert!(now
            .accepts(&with(&|r| r.extend([c("8.0.0.0/12"), c("9.0.0.0/12")])))
            .is_err());
    }

    #[test]
    fn a_damaged_or_older_update_is_not_used() {
        let shipped = List::shipped();
        assert_eq!(List::current(None), (shipped.clone(), None));
        let mut newer = shipped.clone();
        newer.as_of = "2099-01-01".into();
        newer.ranges.pop();
        newer.ranges.push(Cidr::parse("2620:7::/32").unwrap());
        let text = newer.to_text();
        assert_eq!(List::current(Some(&text)).0, newer);
        let old = text.replace("2099", "2001");
        assert_eq!(List::current(Some(&old)), (shipped.clone(), None));
        for bad in ["", "# as of 2099-01-01\n", &format!("{text}0.0.0.0/0\n")] {
            let (list, why) = List::current(Some(bad));
            assert_eq!(list, shipped);
            assert!(why.is_some(), "{bad}");
        }
    }
}
