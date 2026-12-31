//! Is this request really from the console's own page?
//!
//! A service on loopback is reachable from every web page open in a browser on
//! the same machine, or at the near end of an SSH tunnel. Two tricks matter. A
//! page can simply send requests to `http://127.0.0.1:8787` (cross-site request
//! forgery), and it can point its own host name at 127.0.0.1 so that the browser
//! believes both are the same site (DNS rebinding). Browsers label the first with
//! `Origin` and `Sec-Fetch-Site`, and cannot hide the second from `Host`.
//!
//! Nothing here authenticates anyone: a program that is not a browser can send
//! whatever headers it likes. That is what the console token is for.

use std::net::Ipv6Addr;

/// The headers of a request that this decision depends on.
#[derive(Debug, Default, Clone, Copy)]
pub struct Browser<'a> {
    pub host: Option<&'a str>,
    pub origin: Option<&'a str>,
    pub fetch_site: Option<&'a str>,
    /// The request only opens a page, as following a link does.
    pub opens_page: bool,
}

/// `Err` says why the request must be refused. `own_names` are host names the
/// operator has declared to be this service's own.
pub fn check(b: &Browser, own_names: &[String]) -> Result<(), &'static str> {
    if let Some(host) = b.host {
        let name = host_name(host);
        let is_address = name.parse::<std::net::Ipv4Addr>().is_ok()
            || name
                .strip_prefix('[')
                .and_then(|n| n.strip_suffix(']'))
                .is_some_and(|n| n.parse::<Ipv6Addr>().is_ok());
        // An attacker controls what a name resolves to, never what an address is.
        let ours = is_address
            || name.eq_ignore_ascii_case("localhost")
            || own_names.iter().any(|n| n.eq_ignore_ascii_case(name));
        if !ours {
            return Err("the Host header names an unknown site");
        }
    }
    if let Some(origin) = b.origin {
        let from = origin.split_once("://").map(|(_, authority)| authority);
        if from.is_none() || from != b.host {
            return Err("the request was sent by a page of another site");
        }
    }
    if matches!(b.fetch_site, Some("cross-site" | "same-site")) && !b.opens_page {
        return Err("the request was sent by a page of another site");
    }
    Ok(())
}

/// `example.org:80` → `example.org`, `[::1]:80` → `[::1]`.
fn host_name(host: &str) -> &str {
    if let Some(end) = host.find(']') {
        return &host[..=end];
    }
    host.split(':').next().unwrap_or(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from(host: &str, origin: Option<&str>, fetch_site: Option<&str>) -> bool {
        let b = Browser {
            host: Some(host),
            origin,
            fetch_site,
            opens_page: false,
        };
        check(&b, &["fw.example".to_string()]).is_ok()
    }

    #[test]
    fn addresses_and_declared_names_are_ours_and_other_names_are_not() {
        for ok in [
            "127.0.0.1:8787",
            "[::1]:8787",
            "[::1]",
            "localhost:9999",
            "192.0.2.7",
            "FW.example:443",
        ] {
            assert!(from(ok, None, None), "{ok}");
        }
        for bad in [
            "evil.example",
            "evil.example:8787",
            "127.0.0.1.evil.example",
            "127.0.0.1@evil.example",
            "localhost.evil.example",
            "[evil]",
            "",
        ] {
            assert!(!from(bad, None, None), "{bad}");
        }
    }

    #[test]
    fn only_the_same_origin_may_send_an_origin() {
        let h = "127.0.0.1:8787";
        assert!(from(h, Some("http://127.0.0.1:8787"), Some("same-origin")));
        for other in [
            "null",
            "https://evil.example",
            "http://127.0.0.1:3000",
            "http://127.0.0.1:8787.evil.example",
            "http://localhost:8787",
        ] {
            assert!(!from(h, Some(other), None), "{other}");
        }
    }

    #[test]
    fn another_site_may_link_here_and_nothing_more() {
        let link = Browser {
            host: Some("127.0.0.1:8787"),
            fetch_site: Some("cross-site"),
            opens_page: true,
            ..Browser::default()
        };
        assert!(check(&link, &[]).is_ok());
        assert!(!from("127.0.0.1:8787", None, Some("cross-site")));
        assert!(!from("127.0.0.1:8787", None, Some("same-site")));
        assert!(from("127.0.0.1:8787", None, Some("none")), "typed by hand");
    }

    #[test]
    fn a_program_without_these_headers_is_not_a_browser() {
        assert!(check(&Browser::default(), &[]).is_ok());
    }
}
