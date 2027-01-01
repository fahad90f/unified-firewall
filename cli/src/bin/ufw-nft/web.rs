//! HTTPS, with the system's `curl`.
//!
//! The package depends on it, it knows the system's certificates and proxy, and
//! gets its security fixes from the distribution. Building TLS in would mean the
//! first dependency of the default build.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

const MAX_ANSWER: u64 = 256 * 1024;

fn curl() -> Command {
    let mut c = Command::new("curl");
    // First, so that root's own ~/.curlrc cannot switch the checks off.
    c.arg("-q")
        .args(["--silent", "--proto", "=https", "--tlsv1.2", "--globoff"])
        .args(["--connect-timeout", "10", "--max-time", "30"])
        .args(["--user-agent", "unified-firewall"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

/// The body at `url`. Anything but a complete answer with a good certificate and
/// status 200 is an error.
pub fn get(url: &str) -> Result<String, String> {
    let mut child = curl()
        .args(["--show-error", "--write-out", "\n%{http_code}", url])
        .spawn()
        .map_err(|e| format!("could not run curl (is it installed?): {e}"))?;
    let mut out = Vec::new();
    let read = (child.stdout.take().expect("piped"))
        .take(MAX_ANSWER + 1)
        .read_to_end(&mut out);
    if out.len() as u64 > MAX_ANSWER {
        let _ = child.kill();
        let _ = child.wait();
        return Err("the answer is far too long".into());
    }
    let end = child
        .wait_with_output()
        .map_err(|e| format!("curl did not finish: {e}"))?;
    if !end.status.success() || read.is_err() {
        let why = String::from_utf8_lossy(&end.stderr);
        return Err(why.trim().to_string());
    }
    let text = String::from_utf8(out).map_err(|_| "the answer is not text")?;
    match text.rsplit_once('\n') {
        Some((body, "200")) => Ok(body.to_string()),
        Some((_, n)) => Err(format!("{} answered with status {n}", host(url))),
        None => Err("there was no answer".into()),
    }
}

pub struct Undelivered {
    /// Never has the address in it.
    pub why: String,
    /// It may have arrived all the same.
    pub unsure: bool,
}

/// Send `body` to `url`, which is a secret: whoever has it can write to that
/// channel. So it goes to curl over its standard input, not as an argument that
/// every user of this machine can see, and curl's own error texts are not passed on.
pub fn post_json(url: &str, body: &str) -> Result<(), Undelivered> {
    let failed = |why: &str, unsure| Undelivered {
        why: why.to_string(),
        unsure,
    };
    let quoted = |s: &str| {
        let s = s.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{}\"", s.replace('\n', "\\n"))
    };
    let config = format!(
        "url = {}\ndata-raw = {}\nheader = \"Content-Type: application/json\"\n",
        quoted(url),
        quoted(body)
    );
    let mut child = curl()
        .args(["--output", "/dev/null", "--write-out", "%{http_code}"])
        .args(["--config", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failed("curl could not be started (is it installed?)", false))?;
    let sent = (child.stdin.take().expect("piped")).write_all(config.as_bytes());
    let end = child.wait_with_output();
    let (Ok(()), Ok(end)) = (sent, end) else {
        return Err(failed("curl did not finish", true));
    };
    let status: u16 = String::from_utf8_lossy(&end.stdout).parse().unwrap_or(0);
    match (end.status.code(), status) {
        (Some(0), 200..=299) => Ok(()),
        (Some(0), n) => Err(failed(
            &format!("the webhook's server answered with status {n}"),
            n >= 500,
        )),
        (Some(5 | 6), _) => Err(failed("the webhook's server was not found", false)),
        (Some(7), _) => Err(failed("the webhook's server cannot be reached", false)),
        (Some(35 | 60), _) => Err(failed(
            "the webhook's server has no valid certificate",
            false,
        )),
        (Some(28), _) => Err(failed("the webhook's server took too long", true)),
        (code, _) => Err(failed(
            &format!("curl ended with code {}", code.unwrap_or(-1)),
            true,
        )),
    }
}

/// The name in an `https://` address.
pub fn host(url: &str) -> &str {
    url.split('/').nth(2).unwrap_or_default()
}
