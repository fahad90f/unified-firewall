//! A pretend VPS for tests that load real rules and send real packets.
//!
//! See `tests/netns/lab.sh`: every call gets its own server, its own internet
//! and its own /etc, /run and /var/lib, so nothing can reach the machine running
//! the tests. Without root or one of the tools a test says it was skipped;
//! `UFW_NETNS_REQUIRE=1` (set in CI) turns that into a failure.
#![allow(dead_code)] // each test binary uses its own part of this

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Build the probe helper once per test run; `Err` says what is missing.
fn netprobe() -> &'static Result<PathBuf, String> {
    static PROBE: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    PROBE.get_or_init(|| {
        let uid = Command::new("id").arg("-u").output();
        if !matches!(uid, Ok(o) if o.stdout == b"0\n") {
            return Err("not root".into());
        }
        for tool in ["nft", "ip", "unshare", "cc", "python3"] {
            let found = Command::new("sh")
                .args(["-c", &format!("command -v {tool}")])
                .output()
                .is_ok_and(|o| o.status.success());
            if !found {
                return Err(format!("`{tool}` not found"));
            }
        }
        let bin = std::env::temp_dir().join(format!("ufw-lab-netprobe-{}", std::process::id()));
        let built = Command::new("cc")
            .arg("-O2")
            .arg("-o")
            .arg(&bin)
            .arg(repo().join("tests/netns/netprobe.c"))
            .status();
        match built {
            Ok(s) if s.success() => Ok(bin),
            _ => Err("could not compile netprobe.c".into()),
        }
    })
}

/// What a lab script printed: `key=value` lines, plus everything verbatim.
pub struct Seen {
    pub values: BTreeMap<String, String>,
    pub all: String,
}

impl Seen {
    #[track_caller]
    pub fn is(&self, key: &str, want: &str) {
        let got = self.values.get(key).map(String::as_str);
        assert_eq!(got, Some(want), "`{key}`\n--- lab output ---\n{}", self.all);
    }
    #[track_caller]
    pub fn says(&self, needle: &str) {
        assert!(
            self.all.contains(needle),
            "expected {needle:?} in:\n{}",
            self.all
        );
    }
}

/// How a test reaches the pretend server: [`lab`] or [`lab6`].
pub type Lab = fn(&str) -> Option<Seen>;

/// Run `script` on the pretend server. `None` means the lab cannot run here.
#[track_caller]
pub fn lab(script: &str) -> Option<Seen> {
    run(script, false)
}

/// The same, where `$S`, `$VISITOR` and the others are IPv6 addresses.
#[track_caller]
pub fn lab6(script: &str) -> Option<Seen> {
    run(script, true)
}

/// Every test in here once over IPv4, under its own name, and once over IPv6, in
/// `ipv6::`. What works for one family and not for the other is how a server ends
/// up open, or unreachable, for half of its visitors.
#[macro_export]
macro_rules! over_both_families {
    ($($(#[$doc:meta])* fn $name:ident($lab:ident) $body:block)*) => {
        mod both {
            #[allow(unused_imports)]
            use super::*;
            $($(#[$doc])* pub fn $name($lab: lab::Lab) $body)*
        }
        $(#[test] fn $name() { both::$name(lab::lab) })*
        mod ipv6 {
            use super::{both, lab};
            $(#[test] fn $name() { both::$name(lab::lab6) })*
        }
    };
}

#[track_caller]
fn run(script: &str, v6: bool) -> Option<Seen> {
    let has_v6 = || std::path::Path::new("/proc/net/if_inet6").exists();
    let ready = match netprobe() {
        Ok(_) if v6 && !has_v6() => Err("this kernel has no IPv6".to_string()),
        other => other.clone(),
    };
    let probe = match ready {
        Ok(p) => p,
        Err(why) => {
            if std::env::var("UFW_NETNS_REQUIRE").as_deref() == Ok("1") {
                panic!("UFW_NETNS_REQUIRE=1 but the lab cannot run: {why}");
            }
            eprintln!("skipping (UFW_NETNS_REQUIRE unset): {why}");
            return None;
        }
    };
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let file = std::env::temp_dir().join(format!(
        "ufw-lab-{}-{}.sh",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let who = if v6 { OVER_IPV6 } else { OVER_IPV4 };
    std::fs::write(&file, format!("{who}{PRELUDE}\n{script}")).unwrap();
    // A lab that hangs is a failure, soon.
    let out = Command::new("timeout")
        .args(["--kill-after=5", "60"])
        .arg(repo().join("tests/netns/lab.sh"))
        .arg(&probe)
        .env("UFW_LAB_V6", if v6 { "1" } else { "0" })
        .arg(&file)
        // Whichever of them the crate under test builds.
        .env(
            "NFT",
            option_env!("CARGO_BIN_EXE_ufw-nft").unwrap_or_default(),
        )
        .env(
            "UFWD",
            option_env!("CARGO_BIN_EXE_ufwd").unwrap_or_default(),
        )
        .env(
            "WAF",
            option_env!("CARGO_BIN_EXE_ufw-waf").unwrap_or_default(),
        )
        .env("POLICIES", repo().join("policies"))
        .env_remove("SSH_CONNECTION")
        .output()
        .expect("running the lab");
    let _ = std::fs::remove_file(&file);
    let all = format!(
        "{}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_ne!(
        out.status.code(),
        Some(70),
        "the lab itself failed to start:\n{all}"
    );
    assert_ne!(out.status.code(), Some(124), "the lab hung:\n{all}");
    let values = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Some(Seen { values, all })
}

const OVER_IPV4: &str = "
S=192.0.2.10; CLOUDFLARE=173.245.48.10; VISITOR=203.0.113.50; OWNER=198.51.100.7
DNS=1.1.1.1; UP=9.9.9.9; LO=127.0.0.1; FAMILY=2
";
const OVER_IPV6: &str = "
S=2001:db8::10; CLOUDFLARE=2400:cb00::10; VISITOR=2001:db8:50::50; OWNER=2001:db8:7::7
DNS=2606:4700:4700::1111; UP=2620:fe::9; LO=::1; FAMILY=10
";

/// Services on the pretend server and on the internet, and short names for the
/// questions the tests ask.
const PRELUDE: &str = r#"
for p in 22 80 443 5432; do serve tcp $S $p; done
serve tcp $LO 5432
inet "$NETPROBE" serve udp $DNS 53 &
inet "$NETPROBE" serve udp $UP 123 &
inet "$NETPROBE" serve tcp $UP 443 &
sleep 0.3
# A real sshd on the pretend server, and `login <cmd>` to run a command over it.
real_sshd() {
  pkill -f "serve tcp $S 22"; sleep 0.2
  mkdir -p /run/sshd /run/k; chmod 700 /run/k
  ssh-keygen -q -t ed25519 -N '' -f /run/k/host; ssh-keygen -q -t ed25519 -N '' -f /run/k/me
  cp /run/k/me.pub /run/k/authorized; chmod 600 /run/k/authorized
  "$(command -v sshd)" -h /run/k/host -p 22 -o ListenAddress=$S -o PidFile=/run/sshd.pid \
    -o AuthorizedKeysFile=/run/k/authorized -o StrictModes=no -o PermitRootLogin=yes -E /run/sshd.log
  sleep 0.3
}
login() { inet timeout "${T:-10}" ssh -n -i /run/k/me -b $OWNER -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@$S "$@"; }
rules() { nft list table inet ufw 2>/dev/null | grep -c counter || true; }
loaded() { if nft list table inet ufw >/dev/null 2>&1; then echo yes; else echo no; fi; }
"#;

/// Whether the lab can run a real SSH login. CI installs both programs.
#[track_caller]
pub fn have_ssh() -> bool {
    let found = Command::new("sh")
        .args(["-c", "command -v sshd && command -v ssh"])
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(
        found || std::env::var("UFW_NETNS_REQUIRE").as_deref() != Ok("1"),
        "UFW_NETNS_REQUIRE=1 but ssh and sshd are not installed"
    );
    found
}

/// Whether a lab's rules can write to the kernel log, for tests of what reads it.
#[track_caller]
pub fn kernel_log_is_readable() -> bool {
    let allowed = std::fs::read_to_string("/proc/sys/net/netfilter/nf_log_all_netns")
        .is_ok_and(|v| v.trim() == "1");
    assert!(
        allowed || std::env::var("UFW_NETNS_REQUIRE").as_deref() != Ok("1"),
        "needs `sysctl -w net.netfilter.nf_log_all_netns=1` on a disposable machine"
    );
    if !allowed {
        eprintln!("skipping: net.netfilter.nf_log_all_netns is not 1");
    }
    allowed
}
