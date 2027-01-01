//! `ufw-waf` and visitors who ask too often or attack again and again.

#[path = "waf_parts/mod.rs"]
mod parts;

use std::net::SocketAddr;

use parts::*;

/// What Caddy sends: the address it saw, after whatever the visitor wrote.
fn from(visitor: &str, request: &str) -> String {
    request.replacen("\r\n", &format!("\r\nX-Forwarded-For: {visitor}\r\n"), 1)
}

fn login(n: usize) -> String {
    post("/login", FORM, &format!("user=admin&password=guess{n}"))
}

fn status(waf: &Waf, request: &str) -> u16 {
    waf.once(request).status
}

const ATTACK: &str = "/?q=1%27%20or%201=1--";
const TRUST: &str = "trusted_proxies = [\"127.0.0.1\", \"173.245.48.0/20\"]\n";

fn start(backend: SocketAddr, mode: &str, more: &str) -> Waf {
    Waf::start(backend, &format!("mode = \"{mode}\"\n{TRUST}{more}"))
}

const LOGIN: &str = "rate_limits = [\"POST /login 10/60\"]";

#[test]
fn of_300_login_attempts_ten_reach_the_application() {
    let (backend, seen) = echo();
    let waf = start(backend, "block", LOGIN);
    let mut refused = 0;
    for n in 0..300 {
        let r = waf.once(&from("203.0.113.9", &login(n)));
        if r.status == 200 {
            continue;
        }
        assert_eq!(r.status, 429);
        let wait: u32 = r.header("retry-after").unwrap().parse().unwrap();
        assert!((1..=6).contains(&wait), "{wait}");
        refused += 1;
    }
    // One more for every six seconds this test has taken.
    let reached = seen.lock().unwrap().len();
    assert!((10..=13).contains(&reached), "{reached}");
    assert_eq!(reached + refused, 300);
    // Everybody else, and everything else, is as before.
    assert_eq!(status(&waf, &from("203.0.113.10", &login(0))), 200);
    assert_eq!(status(&waf, &from("203.0.113.9", &get("/login"))), 200);
    assert_eq!(status(&waf, &from("203.0.113.9", &get("/"))), 200);
    // One line, without what was sent.
    let log = waf.log();
    let lines: Vec<&str> = log.lines().filter(|l| l.contains("/login")).collect();
    assert_eq!(lines.len(), 1, "{log}");
    assert!(lines[0].contains("refused 203.0.113.9") && lines[0].contains("more than 10"));
    assert!(!log.contains("guess") && !log.contains("admin"), "{log}");
    let s = waf.status(|s| s.contains(&format!("\"limited\":{refused}")));
    assert!(s.contains(&format!("\"limited\":{refused}")), "{s}");
}

#[test]
fn a_visitor_cannot_pass_for_many() {
    let (backend, seen) = echo();
    let waf = start(backend, "block", LOGIN);
    for n in 0..40 {
        // Behind Caddy alone, in the order Caddy and Cloudflare write it.
        let lies = format!("198.51.100.{n}, 203.0.113.9");
        let header = format!("\r\nCF-Connecting-IP: 198.51.100.{n}\r\n");
        waf.once(&from(&lies, &login(n)).replacen("\r\n", &header, 1));
        // Another path, and another address of the same household.
        let paths = ["/Login", "//login", "/%6Cogin", "/login/"];
        let r = login(n).replacen("/login", paths[n % 4], 1);
        waf.once(&from(&format!("2001:db8:1:1::{n:x}"), &r));
    }
    let reached = seen.lock().unwrap().len();
    assert!((20..=24).contains(&reached), "{reached}");
}

#[test]
fn the_visitor_behind_cloudflare_is_counted_and_not_cloudflare() {
    let (backend, _) = echo();
    let waf = start(backend, "block", "rate_limits = [\"/ 3/600\"]");
    let named = |who: &str| {
        from("173.245.48.5", &get("/")).replacen(
            "\r\n",
            &format!("\r\nCF-Connecting-IP: {who}\r\n"),
            1,
        )
    };
    let passed = |r: &str| (0..9).filter(|_| status(&waf, r) == 200).count();
    assert_eq!(passed(&named("203.0.113.9")), 3);
    assert_eq!(passed(&named("203.0.113.10")), 3);
    // Nobody says who these are from. To count them together would lock out every
    // visitor of the site, so they pass, and the log says so once.
    assert_eq!(passed(&from("173.245.48.5", &get("/"))), 9);
    assert_eq!(passed(&get("/")), 9);
    let log = waf.log();
    assert_eq!(log.matches("does not say").count(), 1, "{log}");
}

#[test]
fn a_visitor_who_keeps_attacking_is_blocked_for_a_while() {
    let (backend, seen) = echo();
    let waf = start(backend, "block", "block_visitor_after_attacks = 3");
    for _ in 0..2 {
        assert_eq!(status(&waf, &from("203.0.113.9", &get(ATTACK))), 403);
    }
    assert_eq!(status(&waf, &from("203.0.113.9", &get("/"))), 200);
    assert_eq!(status(&waf, &from("203.0.113.9", &get(ATTACK))), 403);
    let r = waf.once(&from("203.0.113.9", &get("/")));
    assert_eq!(r.status, 403, "{}", r.text());
    assert!(r.header("retry-after").is_some() && r.text().contains("repeated attacks"));
    assert_eq!(status(&waf, &from("203.0.113.10", &get("/"))), 200);
    // The web server itself is never blocked, whatever comes through it.
    for _ in 0..5 {
        assert_eq!(status(&waf, &get(ATTACK)), 403);
    }
    assert_eq!(status(&waf, &get("/")), 200);
    assert_eq!(seen.lock().unwrap().len(), 3);
    assert!(
        waf.log().contains("blocked 203.0.113.9 for 10 minutes"),
        "{}",
        waf.log()
    );
}

#[test]
fn nothing_is_refused_by_default_or_in_log_mode() {
    let (backend, seen) = echo();
    let quiet = start(backend, "block", "");
    let log = start(
        backend,
        "log",
        "rate_limits = [\"/ 3/60\"]\nblock_visitor_after_attacks = 2",
    );
    for _ in 0..20 {
        assert_eq!(status(&quiet, &from("203.0.113.9", &login(0))), 200);
        assert_eq!(status(&quiet, &from("203.0.113.9", &get(ATTACK))), 403);
        assert_eq!(status(&log, &from("203.0.113.9", &get(ATTACK))), 200);
        assert_eq!(status(&log, &from("203.0.113.9", &get("/"))), 200);
    }
    assert_eq!(seen.lock().unwrap().len(), 60);
    let said = log.log();
    for what in [
        "would refuse 203.0.113.9",
        "would block 203.0.113.9 for 10 minutes",
    ] {
        assert_eq!(said.matches(what).count(), 1, "{said}");
    }
}

/// The refusal comes before the body, so a flood of large forms costs little.
#[test]
fn a_refused_request_does_not_have_to_be_sent_first() {
    let (backend, _) = echo();
    let waf = start(backend, "block", "rate_limits = [\"/login 1/600\"]");
    assert_eq!(status(&waf, &from("203.0.113.9", &login(0))), 200);
    let mut c = waf.client();
    c.send(
        from(
            "203.0.113.9",
            "POST /login HTTP/1.1\r\nHost: a\r\nContent-Length: 50000\r\n\r\n",
        )
        .as_bytes(),
    );
    assert_eq!(c.reply().status, 429);
}
