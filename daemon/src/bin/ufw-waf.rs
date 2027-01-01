//! `ufw-waf` — a web application firewall between a web server and an application.
//!
//! The DPI layer inspects HTTP on the wire, so it is blind to an HTTPS payload.
//! This program sees requests after they have been decrypted, either because it
//! stands behind the web server (Caddy, nginx) that terminates TLS, or because it
//! terminates TLS itself (`--features tls`). It runs the shipped signatures
//! ([`ufw_daemon::waf`]) against each request and passes it on
//! ([`ufw_daemon::waf_proxy`]).
//!
//! It only **reports** by default. `mode = "block"` answers what it recognises
//! with 403. No signature set is free of mistakes, so watch the log on your own
//! site before you let it refuse visitors.
//!
//! It is a host-layer WAF to place beside a dedicated edge WAF and CDN, not a
//! replacement for one.
//!
//! ```text
//! ufw-waf --config /etc/unified-firewall/waf.toml
//! ufw-waf --listen 127.0.0.1:8443 --backend 127.0.0.1:3000
//! ```

use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use ufw_daemon::config::Toml;
use ufw_daemon::signatures::{load_dir, Severity};
use ufw_daemon::telemetry::{atomic_write, WAF_STATUS_PATH};
use ufw_daemon::tls::{MaybeTls, TlsAcceptor, TlsConfig};
use ufw_daemon::waf::WafEngine;
use ufw_daemon::waf_limits::{self, Limit};
use ufw_daemon::waf_proxy::{now_unix, Config, Exception, Proxy};
use ufw_shared::cloudflare::{List, NAME as CLOUDFLARE, UPDATED};
use ufw_shared::policy_types::Cidr;

/// Enough for the buffers and the parsers; 2 MB for each idle connection is not
/// needed.
const STACK: usize = 512 * 1024;

struct Options {
    listen: String,
    sig_dir: PathBuf,
    status_file: String,
    tls: Option<TlsConfig>,
    block_at: Severity,
    /// The trusted proxies that the configuration writes out, if it names
    /// Cloudflare's list besides them: that one can change while this runs.
    beside_cloudflare: Option<Vec<Cidr>>,
    proxy: Config,
}

/// Cloudflare's ranges, read again whenever `ufw-nft cloudflare update` has written
/// new ones.
struct CloudflareList(Option<String>);

impl CloudflareList {
    /// The ranges, and what is wrong with the file if it cannot be used.
    fn ranges(&self) -> (Vec<Cidr>, Option<String>) {
        let (list, problem) = List::current(self.0.as_deref());
        (list.ranges, problem)
    }

    fn read() -> Self {
        CloudflareList(std::fs::read_to_string(UPDATED).ok())
    }

    /// The new ranges, if the file has changed and is good. A damaged one changes
    /// nothing.
    fn news(&mut self) -> Option<Vec<Cidr>> {
        let now = CloudflareList::read();
        if now.0 == self.0 {
            return None;
        }
        *self = now;
        match self.ranges() {
            (ranges, None) => Some(ranges),
            (_, Some(problem)) => {
                eprintln!("ufw-waf: {problem}. The ranges stay as they are.");
                None
            }
        }
    }
}

fn write_status(path: &str, proxy: &Proxy, block: bool, signatures: usize) -> std::io::Result<()> {
    let c = &proxy.counters;
    let mut w = ufw_shared::json::JsonWriter::with_capacity(256);
    w.begin_object();
    w.str_field("schema", "ufw-waf-status/1");
    w.u64_field("updated_at", now_unix());
    w.str_field("mode", if block { "block" } else { "log" });
    w.u64_field("signatures", signatures as u64);
    w.u64_field("requests", c.requests.load(Ordering::Relaxed));
    w.u64_field("flagged", c.flagged.load(Ordering::Relaxed));
    w.u64_field("blocked", c.blocked.load(Ordering::Relaxed));
    w.u64_field("uninspected", c.uninspected.load(Ordering::Relaxed));
    w.u64_field("limited", c.limited.load(Ordering::Relaxed));
    w.u64_field(
        "visitors_blocked",
        c.visitors_blocked.load(Ordering::Relaxed),
    );
    w.u64_field("refused", c.refused.load(Ordering::Relaxed));
    w.u64_field("last_visitor_at", c.last_visitor_at.load(Ordering::Relaxed));
    w.end_object();
    atomic_write(path, &w.finish())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return;
    }
    let opts = match options(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ufw-waf: {e}\n\n{USAGE}");
            std::process::exit(2);
        }
    };

    let (set, errors) = load_dir(&opts.sig_dir);
    for e in &errors {
        eprintln!("ufw-waf: signature: {e}");
    }
    let signatures = set.signatures.len();
    if signatures == 0 {
        // Still start: it stands in the way of the site, and a site without a
        // WAF is better than no site. But nobody may believe it is working.
        eprintln!(
            "ufw-waf: WARNING: no signatures in {}. Requests are passed on WITHOUT being \
             inspected.",
            opts.sig_dir.display()
        );
    }
    let engine = WafEngine::new(Arc::new(set)).with_block_threshold(opts.block_at);

    let acceptor = opts.tls.as_ref().map(|cfg| {
        TlsAcceptor::from_config(cfg)
            .map(Arc::new)
            .unwrap_or_else(|e| fail(&format!("TLS: {e}")))
    });
    let listener = TcpListener::bind(&opts.listen)
        .unwrap_or_else(|e| fail(&format!("cannot bind {}: {e}", opts.listen)));

    let block = opts.proxy.block;
    eprintln!(
        "ufw-waf: {} → {} ({}), {} {} and above, {signatures} signatures",
        opts.listen,
        opts.proxy.backend[0],
        if acceptor.is_some() {
            "TLS"
        } else {
            "plaintext"
        },
        if block {
            "blocking at"
        } else {
            "only reporting"
        },
        opts.block_at.as_str(),
    );

    // It runs for as long as the process does.
    let proxy: &'static Proxy = Box::leak(Box::new(Proxy::new(opts.proxy, engine)));

    let status_file = opts.status_file;
    let beside_cloudflare = opts.beside_cloudflare;
    std::thread::spawn(move || {
        let mut told = false;
        let mut cloudflare = CloudflareList::read();
        loop {
            if let Some(own) = &beside_cloudflare {
                if let Some(ranges) = cloudflare.news() {
                    eprintln!(
                        "ufw-waf: trusting Cloudflare's new ranges ({})",
                        ranges.len()
                    );
                    proxy.trust([own.as_slice(), &ranges].concat());
                }
            }
            if let Err(e) = write_status(&status_file, proxy, block, signatures) {
                if !std::mem::replace(&mut told, true) {
                    eprintln!("ufw-waf: the console will not see this: {status_file}: {e}");
                }
            }
            std::thread::sleep(Duration::from_secs(3));
        }
    });

    for conn in listener.incoming() {
        let Ok(stream) = conn else {
            // Out of file descriptors, for example. Do not spin.
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        let Some(slot) = proxy.admit() else {
            proxy.turn_away(stream);
            continue;
        };
        let acceptor = acceptor.clone();
        // If there is no thread to be had, the closure is dropped, and with it
        // the connection and its slot.
        let _ = std::thread::Builder::new()
            .stack_size(STACK)
            .spawn(move || {
                let stream = match &acceptor {
                    Some(a) => match a.accept(stream) {
                        Ok(s) => s,
                        Err(e) => return eprintln!("ufw-waf: TLS: {e}"),
                    },
                    None => MaybeTls::Plain(stream),
                };
                proxy.serve(stream, &slot);
            });
    }
}

fn fail(why: &str) -> ! {
    eprintln!("ufw-waf: {why}");
    std::process::exit(1);
}

const USAGE: &str = "\
ufw-waf --config <FILE> | --listen <ADDR> --backend <ADDR> [OPTIONS]

Stand between a web server and an application, check each HTTP request against
the shipped signatures, and pass it on. Reports by default; `--mode block` also
refuses what it recognises.

OPTIONS (they win over the configuration file):
    --config <FILE>       Read settings from a file; see /etc/unified-firewall/waf.toml
    --listen <ADDR>       Address to accept connections on
    --backend <ADDR>      The application to pass requests to
    --mode <M>            log | block (default: log)
    --block-severity <S>  What counts: this severity and above, one of
                          low|medium|high|critical (default: medium)
    --sig-dir <DIR>       Signature directory (default: ./sig-rules)
    --tls-cert <FILE>     PEM certificate; terminates TLS here (needs the `tls` build)
    --tls-key <FILE>      PEM private key

ONLY IN THE FILE:
    trusted_proxies, exceptions, max_connections, header_timeout_seconds,
    inspect_kilobytes, inspect_form_kilobytes, uninspected_forms, rate_limits,
    block_visitor_after_attacks, block_visitor_minutes, status_file
";

const FLAGS: &[&str] = &[
    "listen",
    "backend",
    "mode",
    "block-severity",
    "sig-dir",
    "tls-cert",
    "tls-key",
    "config",
];
const KEYS: &[&str] = &[
    "listen",
    "backend",
    "mode",
    "block_severity",
    "sig_dir",
    "tls_cert",
    "tls_key",
    "trusted_proxies",
    "exceptions",
    "max_connections",
    "header_timeout_seconds",
    "inspect_kilobytes",
    "inspect_form_kilobytes",
    "uninspected_forms",
    "rate_limits",
    "block_visitor_after_attacks",
    "block_visitor_minutes",
    "status_file",
];

fn options(args: &[String]) -> Result<Options, String> {
    let mut flags = std::collections::BTreeMap::new();
    let mut rest = args.iter();
    while let Some(a) = rest.next() {
        let name = a
            .strip_prefix("--")
            .filter(|n| FLAGS.contains(n))
            .ok_or(format!("unknown option `{a}`"))?;
        let value = rest.next().ok_or(format!("--{name} needs a value"))?;
        flags.insert(name.to_string(), value.clone());
    }
    let file = match flags.get("config") {
        Some(path) => read_config(Path::new(path))?,
        None => Toml::default(),
    };
    from_settings(&flags, &file)
}

fn read_config(path: &Path) -> Result<Toml, String> {
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let text = std::fs::read_to_string(path).map_err(|e| at(&e))?;
    let file = Toml::parse(&text).map_err(|e| at(&e))?;
    // A misspelt `mode` would leave a site unprotected without a word.
    if let Some((key, line)) = file.unknown_keys(KEYS).first() {
        return Err(at(&format!("line {line}: unknown setting `{key}`")));
    }
    Ok(file)
}

fn from_settings(
    flags: &std::collections::BTreeMap<String, String>,
    file: &Toml,
) -> Result<Options, String> {
    let get = |flag: &str| -> Result<Option<String>, String> {
        match flags.get(flag) {
            Some(v) => Ok(Some(v.clone())),
            None => file
                .string(&flag.replace('-', "_"))
                .map_err(|e| e.to_string()),
        }
    };
    let number = |key: &str, default: u64, range: std::ops::RangeInclusive<u64>| {
        let n = file.u64(key).map_err(|e| e.to_string())?.unwrap_or(default);
        if range.contains(&n) {
            Ok(n)
        } else {
            Err(format!(
                "`{key}` must be between {} and {}, found {n}",
                range.start(),
                range.end()
            ))
        }
    };

    let listen = get("listen")?.ok_or("`listen` is not set")?;
    let to = get("backend")?.ok_or("`backend` is not set")?;
    let backend: Vec<SocketAddr> = to
        .to_socket_addrs()
        .map_err(|e| format!("backend `{to}`: {e}"))?
        .collect();
    if backend.is_empty() {
        return Err(format!("backend `{to}` has no address"));
    }
    let block = match get("mode")?.as_deref() {
        None | Some("log") => false,
        Some("block") => true,
        Some(other) => return Err(format!("unknown mode `{other}`: expected `log` or `block`")),
    };
    let block_at = match get("block-severity")? {
        None => Severity::Medium,
        Some(s) => Severity::parse(&s).ok_or(format!("unknown severity `{s}`"))?,
    };
    let tls = match (get("tls-cert")?, get("tls-key")?) {
        (Some(cert), Some(key)) => Some(TlsConfig {
            cert_path: Some(PathBuf::from(cert)),
            key_path: Some(PathBuf::from(key)),
            ..Default::default()
        }),
        (None, None) => None,
        _ => return Err("the TLS certificate and its key must be given together".into()),
    };
    let inspect = number("inspect_kilobytes", 64, 4..=1024)?;
    let refuse_uninspected = match file
        .string("uninspected_forms")
        .map_err(|e| e.to_string())?
        .as_deref()
    {
        None | Some("pass") => false,
        Some("refuse") => true,
        Some(other) => {
            return Err(format!(
                "unknown `uninspected_forms = \"{other}\"`: expected `pass` or `refuse`"
            ))
        }
    };
    let list = |key: &str| file.string_array(key).map_err(|e| e.to_string());
    let named = list("trusted_proxies")?;
    let mut trusted_proxies = (named.iter().filter(|s| *s != CLOUDFLARE))
        .map(|s| {
            let range = Cidr::parse(s).ok_or(format!("trusted_proxies: `{s}` is not a range"))?;
            if range.prefix() == 0 {
                // Then the visitor's own claim about their address would count.
                return Err(format!("trusted_proxies: `{s}` is everybody"));
            }
            Ok(range)
        })
        .collect::<Result<Vec<_>, String>>()?;
    let follows = named.iter().any(|s| s == CLOUDFLARE);
    let beside_cloudflare = follows.then(|| trusted_proxies.clone());
    if follows {
        let (ranges, problem) = CloudflareList::read().ranges();
        trusted_proxies.extend(ranges);
        if let Some(p) = problem {
            eprintln!("ufw-waf: {p}. The ranges that came with this version are.");
        }
    }

    Ok(Options {
        listen,
        sig_dir: get("sig-dir")?.map_or_else(|| PathBuf::from("sig-rules"), PathBuf::from),
        status_file: file
            .string("status_file")
            .map_err(|e| e.to_string())?
            .unwrap_or_else(|| WAF_STATUS_PATH.to_string()),
        block_at,
        beside_cloudflare,
        proxy: Config {
            backend,
            block,
            trusted_proxies,
            exceptions: list("exceptions")?
                .iter()
                .map(|s| Exception::parse(s))
                .collect::<Result<_, _>>()?,
            inspect_bytes: inspect as usize * 1024,
            inspect_form_bytes: number("inspect_form_kilobytes", inspect, 4..=8192)? as usize
                * 1024,
            refuse_uninspected,
            limits: waf_limits::Settings {
                rates: list("rate_limits")?
                    .iter()
                    .map(|s| Limit::parse(s))
                    .collect::<Result<_, _>>()?,
                after: number("block_visitor_after_attacks", 0, 0..=1000)? as u32,
                block_for: Duration::from_secs(60 * number("block_visitor_minutes", 10, 1..=1440)?),
            },
            max_connections: number("max_connections", 1024, 1..=100_000)? as usize,
            header_timeout: Duration::from_secs(number("header_timeout_seconds", 10, 1..=300)?),
            tls: tls.is_some(),
        },
        tls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Result<Options, String> {
        let base = "listen = \"127.0.0.1:8443\"\nbackend = \"127.0.0.1:3000\"\n";
        let file = Toml::parse(&format!("{base}{text}")).map_err(|e| e.to_string())?;
        from_settings(&Default::default(), &file)
    }

    #[test]
    fn it_only_reports_unless_told_otherwise() {
        assert!(!read("").unwrap().proxy.block);
        assert!(!read("mode = \"log\"").unwrap().proxy.block);
        assert!(read("mode = \"block\"").unwrap().proxy.block);
        assert!(read("mode = \"Block\"").is_err());
    }

    #[test]
    fn settings_that_would_undo_the_protection_are_refused() {
        for bad in [
            "trusted_proxies = [\"0.0.0.0/0\"]",
            "trusted_proxies = [\"::/0\"]",
            "trusted_proxies = [\"cloudflare\"]",
            "exceptions = [\"/\"]",
            "exceptions = [\"admin\"]",
            "exceptions = [\"/a/../b\"]",
            "max_connections = 0",
            "uninspected_forms = \"block\"",
            "rate_limits = [\"/login\"]",
            "block_visitor_minutes = 0",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_shipped_configuration_is_valid_and_only_reports() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../build/linux/waf.toml");
        let file = read_config(Path::new(path)).unwrap();
        let o = from_settings(&Default::default(), &file).unwrap();
        assert!(!o.proxy.block);
        assert!(o.proxy.limits.rates.is_empty() && o.proxy.limits.after == 0);
        assert!(o.listen.starts_with("127.0.0.1:"), "{}", o.listen);
        // Itself and Cloudflare, whose ranges are the ones everybody here uses.
        let own = ["127.0.0.1", "::1"].map(|a| Cidr::parse(a).unwrap());
        let all = [&own[..], &List::shipped().ranges].concat();
        assert_eq!(o.proxy.trusted_proxies, all);
        assert_eq!(all.len(), 2 + 22);
        assert_eq!(o.beside_cloudflare.as_deref(), Some(&own[..]));
    }

    #[test]
    fn without_cloudflare_only_what_is_written_is_trusted() {
        let o = read("trusted_proxies = [\"127.0.0.1\"]").unwrap();
        assert_eq!(o.proxy.trusted_proxies.len(), 1);
        assert!(o.beside_cloudflare.is_none());
    }
}
